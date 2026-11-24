package com.sentinelx.service;

import com.sentinelx.entity.AuditLog;
import com.sentinelx.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class AuditService {
    private final AuditLogRepository repo;

    public AuditService(AuditLogRepository repo) { this.repo = repo; }

    public static String currentUsername() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return (a == null || !a.isAuthenticated() || "anonymousUser".equals(a.getName())) ? "system" : a.getName();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void log(String username, String action, String details) {
        AuditLog l = new AuditLog();
        l.setUsername(username);
        l.setAction(action);
        l.setDetails(details);
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes sra) {
            HttpServletRequest r = sra.getRequest();
            l.setIpAddress(r.getRemoteAddr());
        }
        repo.save(l);
    }

    public void log(String action, String details) { log(currentUsername(), action, details); }
}
