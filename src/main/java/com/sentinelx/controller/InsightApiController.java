package com.sentinelx.controller;

import com.sentinelx.dto.PageResponse;
import com.sentinelx.dto.Requests;
import com.sentinelx.entity.AuditLog;
import com.sentinelx.repository.AuditLogRepository;
import com.sentinelx.service.SettingsService;
import com.sentinelx.service.StatsService;
import jakarta.validation.Valid;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Dashboard, analytics, threat intelligence, audit trail and settings endpoints. */
@RestController
@RequestMapping("/api")
public class InsightApiController {
    private final StatsService stats;
    private final SettingsService settings;
    private final AuditLogRepository auditLogs;

    public InsightApiController(StatsService stats, SettingsService settings, AuditLogRepository auditLogs) {
        this.stats = stats;
        this.settings = settings;
        this.auditLogs = auditLogs;
    }

    @GetMapping("/dashboard")
    public Map<String, Object> dashboard() { return stats.dashboard(); }

    @GetMapping("/analytics")
    public Map<String, Object> analytics(@RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from,
                                         @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate to) {
        return stats.analytics(from, to);
    }

    @GetMapping("/threat-intel")
    public Map<String, Object> threatIntel(@RequestParam(required = false) String q) {
        return Map.of("source", "LOCAL_SIMULATED", "notice",
                "Derived only from locally stored simulated events. No external threat intelligence provider is connected.",
                "indicators", stats.threatIntel(q));
    }

    @GetMapping("/threat-intel/detail")
    public Map<String, Object> threatDetail(@RequestParam String ip) {
        return Map.of("ip", ip, "events", stats.eventsForIp(ip), "alerts", stats.alertsForIp(ip));
    }

    @GetMapping("/audit")
    public PageResponse<AuditLog> audit(@RequestParam(required = false) String action,
                                        @RequestParam(required = false) String q,
                                        @RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "20") int size) {
        String qq = "%" + (q == null ? "" : q.trim().toLowerCase()) + "%";
        return PageResponse.of(auditLogs.search(action == null || action.isBlank() ? null : action, qq,
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100),
                        Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by(Sort.Direction.DESC, "id")))));
    }

    @GetMapping("/audit/actions")
    public List<String> auditActions() { return auditLogs.distinctActions(); }

    @GetMapping("/settings")
    public Map<String, Object> getSettings() { return Map.of("profile", settings.profile(), "system", settings.system()); }

    @PutMapping("/settings")
    public Map<String, Object> putSettings(@Valid @RequestBody Requests.Settings s) { return settings.update(s); }
}
