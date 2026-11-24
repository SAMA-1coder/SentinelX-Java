package com.sentinelx.service;

import com.sentinelx.dto.Requests;
import com.sentinelx.entity.User;
import com.sentinelx.repository.UserRepository;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SettingsService {
    private final UserRepository users;
    private final StatsService stats;
    private final AuditService audit;
    private final Environment env;

    public SettingsService(UserRepository users, StatsService stats, AuditService audit, Environment env) {
        this.users = users;
        this.stats = stats;
        this.audit = audit;
        this.env = env;
    }

    public User current() {
        return users.findByUsername(AuditService.currentUsername()).orElseThrow(() -> new NotFoundException("User not found"));
    }

    /** Profile and preferences only - never the password hash. */
    public Map<String, Object> profile() {
        User u = current();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("username", u.getUsername());
        m.put("displayName", u.getDisplayName());
        m.put("role", u.getRole());
        m.put("lastLoginAt", u.getLastLoginAt());
        m.put("createdAt", u.getCreatedAt());
        m.put("refreshIntervalSeconds", u.getRefreshIntervalSeconds());
        m.put("theme", u.getTheme());
        return m;
    }

    @Transactional
    public Map<String, Object> update(Requests.Settings s) {
        User u = current();
        u.setDisplayName(s.displayName() == null || s.displayName().isBlank() ? null : s.displayName().trim());
        u.setRefreshIntervalSeconds(s.refreshIntervalSeconds());
        u.setTheme(s.theme());
        users.save(u);
        audit.log("SETTINGS_CHANGED", "Refresh " + s.refreshIntervalSeconds() + "s, theme " + s.theme());
        return profile();
    }

    public Map<String, Object> system() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("application", "SentinelX SOC Dashboard");
        m.put("version", "1.0.0");
        m.put("mode", "Educational simulation - events are generated locally, no external threat feeds");
        m.put("javaVersion", System.getProperty("java.version"));
        m.put("springBoot", org.springframework.boot.SpringBootVersion.getVersion());
        m.put("database", stats.databaseUp() ? "CONNECTED" : "DISCONNECTED");
        m.put("databaseHost", dbHost());
        return m;
    }

    /** Host and schema only, never credentials. */
    private String dbHost() {
        String url = env.getProperty("spring.datasource.url", "");
        int q = url.indexOf('?');
        String s = q > 0 ? url.substring(0, q) : url;
        return s.replace("jdbc:", "");
    }
}
