package com.sentinelx.service;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Simple signature (pattern) detection for attack attempts against our own websites.
 * It is deliberately basic and educational: it recognises common payloads, it is not a
 * web application firewall, and a determined attacker could evade it.
 */
public final class AttackSignatures {
    private AttackSignatures() {}

    private static final List<Pattern> SQL = List.of(
            // ' OR '1'='1   ' and 1=1
            Pattern.compile("'\\s*(or|and)\\s+['\"]?\\w*['\"]?\\s*=", Pattern.CASE_INSENSITIVE),
            // or 1=1
            Pattern.compile("\\b(or|and)\\s+(\\d+)\\s*=\\s*\\2\\b", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\bunion\\b(\\s+all)?\\s+\\bselect\\b", Pattern.CASE_INSENSITIVE),
            Pattern.compile("['\\d]\\s*;\\s*(drop|delete|insert|update|alter)\\b", Pattern.CASE_INSENSITIVE),
            // admin'--
            Pattern.compile("'\\s*(--|#)"),
            Pattern.compile("\\b(sleep|benchmark)\\s*\\(\\s*\\d", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\binformation_schema\\b", Pattern.CASE_INSENSITIVE));

    private static final List<Pattern> XSS = List.of(
            Pattern.compile("<\\s*/?\\s*script\\b", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*(iframe|svg|object|embed)\\b", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<[^>]+\\bon\\w+\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("javascript\\s*:", Pattern.CASE_INSENSITIVE));

    /** Addresses attackers commonly try. None of them is a real page of this application. */
    private static final Set<String> SENSITIVE_PATHS = Set.of(
            "/admin", "/administrator", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/.env", "/.git/config",
            "/.htaccess", "/web.config", "/config.php", "/backup.zip", "/backup.sql", "/db.sql", "/server-status",
            "/actuator/env");

    /** Phone keyboards often type curly quotes; treat them like straight quotes. */
    static String normalise(String s) {
        return s.replace('‘', '\'').replace('’', '\'').replace('“', '"').replace('”', '"');
    }

    private static boolean matches(List<Pattern> patterns, String value) {
        if (value == null || value.isEmpty()) return false;
        String v = normalise(value.length() > 2000 ? value.substring(0, 2000) : value);
        return patterns.stream().anyMatch(p -> p.matcher(v).find());
    }

    public static boolean isSqlInjection(String value) {
        return matches(SQL, value);
    }

    public static boolean isXss(String value) {
        return matches(XSS, value);
    }

    /** Returns the sensitive path being probed, also when asked under the demo portal (/portal/admin). */
    public static Optional<String> probedPath(String path) {
        if (path == null) return Optional.empty();
        String p = path.toLowerCase();
        while (p.length() > 1 && p.endsWith("/")) p = p.substring(0, p.length() - 1);
        if (p.startsWith("/portal/")) p = p.substring("/portal".length());
        return SENSITIVE_PATHS.contains(p) ? Optional.of(p) : Optional.empty();
    }
}
