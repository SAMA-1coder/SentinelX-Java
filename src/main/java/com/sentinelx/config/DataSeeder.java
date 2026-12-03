package com.sentinelx.config;

import com.sentinelx.entity.User;
import com.sentinelx.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/** Seeds admin and analyst accounts only if missing. Passwords come from local config, never from source. */
@Component
public class DataSeeder implements ApplicationRunner {
    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);
    private final UserRepository users;
    private final PasswordEncoder encoder;
    @Value("${sentinelx.seed.admin-username:admin}") String adminUser;
    @Value("${sentinelx.seed.admin-password:}") String adminPass;
    @Value("${sentinelx.seed.analyst-username:analyst}") String analystUser;
    @Value("${sentinelx.seed.analyst-password:}") String analystPass;
    @Value("${sentinelx.seed.admin-email:}") String adminEmail;
    @Value("${sentinelx.seed.analyst-email:}") String analystEmail;
    @Value("${sentinelx.seed.portal-username:employee}") String portalUser;
    @Value("${sentinelx.seed.portal-password:}") String portalPass;
    @Value("${sentinelx.seed.portal-email:}") String portalEmail;
    @org.springframework.beans.factory.annotation.Autowired com.sentinelx.repository.PortalUserRepository portalUsers;

    public DataSeeder(UserRepository users, PasswordEncoder encoder) {
        this.users = users;
        this.encoder = encoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        seed(adminUser, adminPass, "ADMIN", "Administrator");
        seed(analystUser, analystPass, "ANALYST", "SOC Analyst");
        setEmailIfMissing(adminUser, adminEmail);
        setEmailIfMissing(analystUser, analystEmail);
        seedPortalUser();
    }

    /** Adds an email address (used for account recovery) to an existing account if it has none. */
    private void setEmailIfMissing(String username, String email) {
        if (email == null || email.isBlank()) return;
        String e = email.trim().toLowerCase();
        users.findByUsername(username).ifPresent(u -> {
            if (u.getEmail() == null && users.findByEmailIgnoreCase(e).isEmpty()) {
                u.setEmail(e);
                users.save(u);
                log.info("Set recovery email for '{}'", username);
            }
        });
    }

    /** Creates the demo portal account once, from local configuration. */
    private void seedPortalUser() {
        if (portalUsers.existsByUsername(portalUser)) return;
        if (portalPass == null || portalPass.isBlank()) {
            log.warn("No sentinelx.seed.portal-password configured; demo portal user not created.");
            return;
        }
        com.sentinelx.entity.PortalUser p = new com.sentinelx.entity.PortalUser();
        p.setUsername(portalUser);
        p.setPassword(encoder.encode(portalPass));
        p.setDisplayName("Demo Employee");
        if (portalEmail != null && !portalEmail.isBlank()) p.setEmail(portalEmail.trim().toLowerCase());
        portalUsers.save(p);
        log.info("Seeded demo portal account '{}'", portalUser);
    }

    private void seed(String username, String password, String role, String display) {
        if (users.existsByUsername(username)) return;
        if (password == null || password.isBlank()) {
            log.warn("No seed password configured for '{}'; account not created (see config/sentinelx-local.properties).", username);
            return;
        }
        User u = new User();
        u.setUsername(username);
        u.setPassword(encoder.encode(password));
        u.setRole(role);
        u.setDisplayName(display);
        users.save(u);
        log.info("Seeded {} account '{}'", role, username);
    }
}
