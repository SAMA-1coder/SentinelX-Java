package com.sentinelx.config;

import static com.sentinelx.entity.Constants.REALM_PORTAL;
import static com.sentinelx.entity.Constants.REALM_SOC;

import com.sentinelx.service.BlockedIpService;
import com.sentinelx.service.LiveMonitorService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces admin IP blocks: a blocked IP cannot use the demo portal, the password/username
 * recovery pages, or submit the SentinelX login form. Signed-in admins are not affected,
 * so an admin can always unblock. Every refused request is recorded as a live event.
 */
public class BlockedIpFilter extends OncePerRequestFilter {
    private final BlockedIpService blocks;
    private final LiveMonitorService live;

    public BlockedIpFilter(BlockedIpService blocks, LiveMonitorService live) {
        this.blocks = blocks;
        this.live = live;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String path = req.getRequestURI().substring(req.getContextPath().length());
        boolean portal = path.equals("/portal") || path.startsWith("/portal/");
        boolean socLogin = "POST".equalsIgnoreCase(req.getMethod()) && path.equals("/login");
        boolean recovery = path.startsWith("/forgot");
        boolean probe = com.sentinelx.service.AttackSignatures.probedPath(path).isPresent();
        if (portal || socLogin || recovery || probe) {
            String ip = LiveMonitorService.clientIp(req);
            if (blocks.isBlocked(ip)) {
                boolean portalRealm = portal || REALM_PORTAL.equalsIgnoreCase(req.getParameter("realm"));
                live.recordBlocked(portalRealm ? REALM_PORTAL : REALM_SOC, ip, path);
                if (socLogin) {
                    res.sendRedirect(req.getContextPath() + "/login?blocked");
                    return;
                }
                res.setStatus(HttpServletResponse.SC_FORBIDDEN);
                res.setContentType("text/html;charset=UTF-8");
                res.getWriter().write("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>Access blocked</title></head>"
                        + "<body style=\"font-family:Segoe UI,Arial,sans-serif;background:#0b0b0b;color:#f5f5f5;display:grid;place-items:center;min-height:100vh;margin:0\">"
                        + "<div style=\"text-align:center;max-width:460px;padding:24px\"><h1 style=\"color:#FF263F\">Access blocked</h1>"
                        + "<p>Your IP address has been blocked by the security team after suspicious activity.</p>"
                        + "<p style=\"color:#929292\">Contact your administrator if you think this is a mistake.</p></div></body></html>");
                return;
            }
        }
        chain.doFilter(req, res);
    }
}
