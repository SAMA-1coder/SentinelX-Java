package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.SecurityEventRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Turns real activity on websites we own (the SentinelX login and the demo portal) into
 * live security events and runs the detection engine straight away. Nothing here is simulated.
 */
@Service
public class LiveMonitorService {
    private final SecurityEventRepository events;
    private final DetectionEngine engine;

    public LiveMonitorService(SecurityEventRepository events, DetectionEngine engine) {
        this.events = events;
        this.engine = engine;
    }

    /** The address the request really came from (no proxy headers are trusted). */
    public static String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }

    public static String siteName(String realm) {
        return REALM_PORTAL.equals(realm) ? "Nimbus Corp portal" : "SentinelX";
    }

    private static String clean(String s) {
        if (s == null) return null;
        String t = s.chars().filter(c -> !Character.isISOControl(c)).collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString().trim();
        if (t.isEmpty()) return null;
        return t.length() > 100 ? t.substring(0, 100) : t;
    }

    private SecurityEvent save(String type, String ip, String user, String severity, String description) {
        SecurityEvent e = new SecurityEvent();
        e.setEventType(type);
        e.setSourceIp(ip);
        e.setUsername(clean(user));
        e.setSeverity(severity);
        e.setDescription("[LIVE] " + description);
        e.setSimulated(false);
        return events.save(e);
    }

    /** Records a real login attempt and runs detection. */
    @Transactional
    public void recordLogin(String realm, String username, String ip, boolean success) {
        String who = clean(username) == null ? "(empty username)" : "'" + clean(username) + "'";
        if (success) {
            save(SUCCESSFUL_LOGIN, ip, username, "LOW", "Successful login to " + siteName(realm) + " as " + who);
        } else {
            save(FAILED_LOGIN, ip, username, "MEDIUM", "Failed login to " + siteName(realm) + " for " + who);
        }
        engine.runAll();
    }

    /** Records a request that was refused because the IP is blocked. */
    @Transactional
    public void recordBlocked(String realm, String ip, String path) {
        save(UNAUTHORIZED_ACCESS, ip, null, "HIGH", "Request from blocked IP refused on " + siteName(realm) + " (" + path + ")");
    }

    private static String shorten(String s) {
        String c = clean(s);
        return c == null ? "(empty)" : c;
    }

    /** Records an SQL injection attempt typed into one of our forms and runs detection. */
    @Transactional
    public void recordSqlInjection(String realm, String ip, String field, String payload) {
        save(SQL_INJECTION, ip, null, "HIGH", "SQL injection attempt on " + siteName(realm) + " in field '" + shorten(field) + "': " + shorten(payload));
        engine.runAll();
    }

    /** Records a script injection (XSS) attempt and runs detection. */
    @Transactional
    public void recordXss(String realm, String ip, String field, String payload) {
        save(XSS_ATTEMPT, ip, null, "MEDIUM", "Script injection attempt on " + siteName(realm) + " in field '" + shorten(field) + "': " + shorten(payload));
        engine.runAll();
    }

    /** Records a request for a sensitive address and runs detection. */
    @Transactional
    public void recordPathProbe(String realm, String ip, String path) {
        save(PATH_PROBE, ip, null, "MEDIUM", "Probe for sensitive path " + shorten(path) + " on " + siteName(realm));
        engine.runAll();
    }

    /** Records a wrong password-reset code and runs detection. */
    @Transactional
    public void recordResetFailure(String realm, String ip) {
        save(FAILED_PASSWORD_RESET, ip, null, "MEDIUM", "Wrong password-reset code on " + siteName(realm));
        engine.runAll();
    }
}
