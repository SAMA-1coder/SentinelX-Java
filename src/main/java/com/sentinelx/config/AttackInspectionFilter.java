package com.sentinelx.config;

import static com.sentinelx.entity.Constants.REALM_PORTAL;
import static com.sentinelx.entity.Constants.REALM_SOC;

import com.sentinelx.service.AttackSignatures;
import com.sentinelx.service.LiveMonitorService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Optional;
import java.util.Set;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Looks for attack attempts on our public pages: SQL injection and script (XSS) payloads in the
 * form fields of the portal, SentinelX login and recovery pages, and requests for sensitive paths.
 * Passwords, reset codes and CSRF tokens are never inspected or stored.
 */
public class AttackInspectionFilter extends OncePerRequestFilter {
    private static final Set<String> NEVER_READ = Set.of("password", "confirm", "code", "_csrf");

    private final LiveMonitorService live;

    public AttackInspectionFilter(LiveMonitorService live) {
        this.live = live;
    }

    static boolean isPortal(String path) {
        return path.equals("/portal") || path.startsWith("/portal/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String path = req.getRequestURI().substring(req.getContextPath().length());

        Optional<String> probe = AttackSignatures.probedPath(path);
        if (probe.isPresent()) {
            live.recordPathProbe(isPortal(path) ? REALM_PORTAL : REALM_SOC, LiveMonitorService.clientIp(req), probe.get());
            res.setStatus(HttpServletResponse.SC_NOT_FOUND);
            res.setContentType("text/plain;charset=UTF-8");
            res.getWriter().write("Not found");
            return;
        }

        if (isPortal(path) || path.equals("/login") || path.startsWith("/forgot")) {
            inspectFields(req, path);
        }
        chain.doFilter(req, res);
    }

    /** At most one event per attack kind per request. */
    private void inspectFields(HttpServletRequest req, String path) {
        String sqlField = null, sqlValue = null, xssField = null, xssValue = null;
        for (var entry : req.getParameterMap().entrySet()) {
            if (NEVER_READ.contains(entry.getKey().toLowerCase())) continue;
            for (String value : entry.getValue()) {
                if (sqlValue == null && AttackSignatures.isSqlInjection(value)) {
                    sqlField = entry.getKey();
                    sqlValue = value;
                }
                if (xssValue == null && AttackSignatures.isXss(value)) {
                    xssField = entry.getKey();
                    xssValue = value;
                }
            }
        }
        if (sqlValue == null && xssValue == null) return;
        boolean portal = isPortal(path) || REALM_PORTAL.equalsIgnoreCase(req.getParameter("realm"));
        String realm = portal ? REALM_PORTAL : REALM_SOC;
        String ip = LiveMonitorService.clientIp(req);
        if (sqlValue != null) live.recordSqlInjection(realm, ip, sqlField, sqlValue);
        if (xssValue != null) live.recordXss(realm, ip, xssField, xssValue);
    }
}
