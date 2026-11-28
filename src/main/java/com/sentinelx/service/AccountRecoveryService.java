package com.sentinelx.service;

import static com.sentinelx.entity.Constants.REALM_PORTAL;
import static com.sentinelx.entity.Constants.REALM_SOC;

import com.sentinelx.entity.PasswordResetCode;
import com.sentinelx.repository.PasswordResetCodeRepository;
import com.sentinelx.repository.PortalUserRepository;
import com.sentinelx.repository.UserRepository;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.HexFormat;
import java.util.Optional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Forgot-username and forgot-password for both SentinelX accounts and demo portal accounts.
 * Responses never reveal whether an account exists. Codes are 6 digits, stored only as BCrypt
 * hashes, valid for 15 minutes, single use and limited to 5 tries. Wrong codes become live events.
 */
@Service
public class AccountRecoveryService {
    public static final int CODE_MINUTES = 15;
    public static final int MAX_ATTEMPTS = 5;
    public static final int MAX_REQUESTS_PER_WINDOW = 3;

    public enum Result { OK, MISMATCH, WEAK, INVALID }

    record Account(Long id, String username, String email) {}

    private final UserRepository socUsers;
    private final PortalUserRepository portalUsers;
    private final PasswordResetCodeRepository codes;
    private final PasswordEncoder encoder;
    private final MailService mail;
    private final AuditService audit;
    private final LiveMonitorService live;
    private final SecureRandom random = new SecureRandom();

    public AccountRecoveryService(UserRepository socUsers, PortalUserRepository portalUsers, PasswordResetCodeRepository codes,
                                  PasswordEncoder encoder, MailService mail, AuditService audit, LiveMonitorService live) {
        this.socUsers = socUsers;
        this.portalUsers = portalUsers;
        this.codes = codes;
        this.encoder = encoder;
        this.mail = mail;
        this.audit = audit;
        this.live = live;
    }

    public static String realm(String r) {
        return REALM_PORTAL.equalsIgnoreCase(r) ? REALM_PORTAL : REALM_SOC;
    }

    private Optional<Account> byEmail(String realm, String email) {
        if (email == null || email.isBlank()) return Optional.empty();
        String e = email.trim();
        return REALM_PORTAL.equals(realm)
                ? portalUsers.findByEmailIgnoreCase(e).filter(u -> u.isEnabled()).map(u -> new Account(u.getId(), u.getUsername(), u.getEmail()))
                : socUsers.findByEmailIgnoreCase(e).filter(u -> u.isEnabled()).map(u -> new Account(u.getId(), u.getUsername(), u.getEmail()));
    }

    private Optional<Account> byIdentifier(String realm, String identifier) {
        if (identifier == null || identifier.isBlank()) return Optional.empty();
        String id = identifier.trim();
        if (id.contains("@")) return byEmail(realm, id);
        return REALM_PORTAL.equals(realm)
                ? portalUsers.findByUsername(id).filter(u -> u.isEnabled()).map(u -> new Account(u.getId(), u.getUsername(), u.getEmail()))
                : socUsers.findByUsername(id).filter(u -> u.isEnabled()).map(u -> new Account(u.getId(), u.getUsername(), u.getEmail()));
    }

    /** Emails the username to the address if an account uses it. Always behaves the same for the caller. */
    @Transactional
    public void sendUsername(String realmIn, String email, String ip) {
        String realm = realm(realmIn);
        audit.log("anonymous", "USERNAME_REMINDER_REQUESTED", LiveMonitorService.siteName(realm) + " from " + ip);
        byEmail(realm, email).ifPresent(a -> mail.send(a.email(),
                LiveMonitorService.siteName(realm) + " - your username",
                "Hello,\n\nSomeone (hopefully you) asked for the username of the " + LiveMonitorService.siteName(realm)
                        + " account linked to this email.\n\nYour username is: " + a.username()
                        + "\n\nIf you did not ask for this, you can ignore this email.\n\n- SentinelX"));
    }

    /** Starts a reset and returns an opaque request id. The id is returned even when no account matches. */
    @Transactional
    public String startReset(String realmIn, String identifier, String ip) {
        String realm = realm(realmIn);
        byte[] b = new byte[16];
        random.nextBytes(b);
        String rid = HexFormat.of().formatHex(b);
        audit.log("anonymous", "PASSWORD_RESET_REQUESTED", LiveMonitorService.siteName(realm) + " from " + ip);
        Optional<Account> acc = byIdentifier(realm, identifier);
        if (acc.isEmpty() || acc.get().email() == null) return rid;
        Account a = acc.get();
        LocalDateTime now = LocalDateTime.now();
        if (codes.countByRealmAndAccountIdAndCreatedAtAfter(realm, a.id(), now.minusMinutes(CODE_MINUTES)) >= MAX_REQUESTS_PER_WINDOW) {
            return rid; // too many requests: silently do nothing, so the response looks the same
        }
        codes.findByRealmAndAccountIdAndUsedFalse(realm, a.id()).forEach(c -> c.setUsed(true)); // only the newest code works
        String code = String.format("%06d", random.nextInt(1_000_000));
        PasswordResetCode c = new PasswordResetCode();
        c.setRequestId(rid);
        c.setRealm(realm);
        c.setAccountId(a.id());
        c.setCodeHash(encoder.encode(code));
        c.setExpiresAt(now.plusMinutes(CODE_MINUTES));
        c.setRequestedIp(ip);
        codes.save(c);
        mail.send(a.email(), LiveMonitorService.siteName(realm) + " - password reset code",
                "Hello " + a.username() + ",\n\nYour password reset code is: " + code
                        + "\n\nIt expires in " + CODE_MINUTES + " minutes and can be used once."
                        + "\n\nIf you did not ask to reset your password, ignore this email; your password stays the same.\n\n- SentinelX");
        return rid;
    }

    public static boolean strong(String p) {
        return p != null && p.length() >= 8 && p.length() <= 200 && p.chars().anyMatch(Character::isLetter) && p.chars().anyMatch(Character::isDigit);
    }

    @Transactional
    public Result completeReset(String realmIn, String rid, String code, String password, String confirm, String ip) {
        String realm = realm(realmIn);
        if (password == null || !password.equals(confirm)) return Result.MISMATCH;
        if (!strong(password)) return Result.WEAK;
        LocalDateTime now = LocalDateTime.now();
        PasswordResetCode c = rid == null ? null : codes.findByRequestId(rid).orElse(null);
        boolean usable = c != null && c.getRealm().equals(realm) && !c.isUsed() && c.getExpiresAt().isAfter(now) && c.getAttempts() < MAX_ATTEMPTS;
        boolean match = usable && code != null && code.trim().matches("\\d{6}") && encoder.matches(code.trim(), c.getCodeHash());
        if (!match) {
            if (c != null && !c.isUsed()) {
                c.setAttempts(c.getAttempts() + 1);
                if (c.getAttempts() >= MAX_ATTEMPTS) c.setUsed(true);
                codes.save(c);
            }
            live.recordResetFailure(realm, ip);
            return Result.INVALID;
        }
        String hash = encoder.encode(password);
        String username;
        String email;
        if (REALM_PORTAL.equals(realm)) {
            var u = portalUsers.findById(c.getAccountId()).orElseThrow(() -> new NotFoundException("Account not found"));
            u.setPassword(hash);
            portalUsers.save(u);
            username = u.getUsername();
            email = u.getEmail();
        } else {
            var u = socUsers.findById(c.getAccountId()).orElseThrow(() -> new NotFoundException("Account not found"));
            u.setPassword(hash);
            socUsers.save(u);
            username = u.getUsername();
            email = u.getEmail();
        }
        c.setUsed(true);
        codes.save(c);
        codes.findByRealmAndAccountIdAndUsedFalse(realm, c.getAccountId()).forEach(x -> x.setUsed(true));
        audit.log(username, "PASSWORD_RESET_COMPLETED", LiveMonitorService.siteName(realm) + " password changed from " + ip);
        if (email != null) {
            mail.send(email, LiveMonitorService.siteName(realm) + " - your password was changed",
                    "Hello " + username + ",\n\nThe password for your " + LiveMonitorService.siteName(realm)
                            + " account was just changed.\n\nIf this was not you, contact your administrator immediately.\n\n- SentinelX");
        }
        return Result.OK;
    }
}
