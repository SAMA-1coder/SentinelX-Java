package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.AuditLogRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.IncidentRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

/** Read-only aggregation for the overview page, analytics page and local threat intelligence. */
@Service
public class StatsService {
    private final SecurityEventRepository events;
    private final AlertRepository alerts;
    private final IncidentRepository incidents;
    private final DetectionRuleRepository rules;
    private final AuditLogRepository auditLogs;
    private final DataSource dataSource;

    public StatsService(SecurityEventRepository events, AlertRepository alerts, IncidentRepository incidents,
                        DetectionRuleRepository rules, AuditLogRepository auditLogs, DataSource dataSource) {
        this.events = events;
        this.alerts = alerts;
        this.incidents = incidents;
        this.rules = rules;
        this.auditLogs = auditLogs;
        this.dataSource = dataSource;
    }

    public boolean databaseUp() {
        try (var c = dataSource.getConnection()) {
            return c.isValid(2);
        } catch (Exception e) {
            return false;
        }
    }

    private static Map<String, Long> toMap(List<Object[]> rows, List<String> order) {
        Map<String, Long> m = new LinkedHashMap<>();
        if (order != null) order.forEach(k -> m.put(k, 0L));
        for (Object[] r : rows) m.put(String.valueOf(r[0]), ((Number) r[1]).longValue());
        return m;
    }

    public Map<String, Object> dashboard() {
        Map<String, Object> m = new LinkedHashMap<>();
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalEvents", events.count());
        stats.put("openAlerts", alerts.countByStatus(OPEN));
        stats.put("criticalAlerts", alerts.countBySeverityAndStatusNot("CRITICAL", RESOLVED));
        stats.put("highAlerts", alerts.countBySeverityAndStatusNot("HIGH", RESOLVED));
        stats.put("acknowledgedAlerts", alerts.countByStatus(ACKNOWLEDGED));
        stats.put("resolvedIncidents", incidents.countByStatus(RESOLVED));
        m.put("stats", stats);

        List<DetectionRule> all = rules.findAllByOrderByIdAsc();
        Map<String, Object> sys = new LinkedHashMap<>();
        boolean db = databaseUp();
        sys.put("database", db ? "ONLINE" : "OFFLINE");
        sys.put("detectionEngine", all.stream().anyMatch(DetectionRule::isEnabled) ? "ACTIVE" : "IDLE");
        sys.put("rulesEnabled", all.stream().filter(DetectionRule::isEnabled).count());
        sys.put("rulesTotal", all.size());
        sys.put("mode", "SIMULATION");
        m.put("system", sys);

        m.put("threatActivity", threatActivity(12));
        m.put("recentAlerts", alerts.findTop8ByOrderByCreatedAtDescIdDesc());
        m.put("recentEvents", events.findTop8ByOrderByCreatedAtDescIdDesc());
        m.put("rules", all);
        m.put("severityDistribution", toMap(alerts.countBySeverityGroup(), SEVERITIES));
        m.put("latestActivity", auditLogs.findTop8ByOrderByCreatedAtDescIdDesc());
        m.put("generatedAt", LocalDateTime.now());
        return m;
    }

    /** Events and alerts per hour for the last N hours. */
    private Map<String, Object> threatActivity(int hours) {
        LocalDateTime end = LocalDateTime.now().truncatedTo(ChronoUnit.HOURS).plusHours(1);
        LocalDateTime start = end.minusHours(hours);
        DateTimeFormatter f = DateTimeFormatter.ofPattern("HH:mm");
        List<String> labels = new ArrayList<>();
        long[] ev = new long[hours];
        long[] al = new long[hours];
        for (int i = 0; i < hours; i++) labels.add(start.plusHours(i).format(f));
        for (SecurityEvent e : events.findByCreatedAtBetweenOrderByCreatedAtAsc(start, end)) {
            int idx = (int) Duration.between(start, e.getCreatedAt()).toHours();
            if (idx >= 0 && idx < hours) ev[idx]++;
        }
        for (Alert a : alerts.findByCreatedAtBetweenOrderByCreatedAtAsc(start, end)) {
            int idx = (int) Duration.between(start, a.getCreatedAt()).toHours();
            if (idx >= 0 && idx < hours) al[idx]++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("labels", labels);
        m.put("events", ev);
        m.put("alerts", al);
        return m;
    }

    public Map<String, Object> analytics(LocalDate from, LocalDate to) {
        LocalDate t = to == null ? LocalDate.now() : to;
        LocalDate f = from == null ? t.minusDays(6) : from;
        if (f.isAfter(t)) throw new BadRequestException("'from' must not be after 'to'");
        if (ChronoUnit.DAYS.between(f, t) > 366) throw new BadRequestException("Range cannot exceed one year");
        LocalDateTime start = f.atStartOfDay();
        LocalDateTime end = t.plusDays(1).atStartOfDay();
        boolean hourly = ChronoUnit.DAYS.between(f, t) <= 1;

        List<SecurityEvent> evs = events.findByCreatedAtBetweenOrderByCreatedAtAsc(start, end);
        List<Alert> als = alerts.findByCreatedAtBetweenOrderByCreatedAtAsc(start, end);

        DateTimeFormatter fmt = DateTimeFormatter.ofPattern(hourly ? "MM-dd HH:00" : "yyyy-MM-dd");
        Map<String, Long> over = new LinkedHashMap<>();
        for (LocalDateTime c = start; c.isBefore(end); c = hourly ? c.plusHours(1) : c.plusDays(1)) over.put(c.format(fmt), 0L);
        evs.forEach(e -> over.merge(e.getCreatedAt().format(fmt), 1L, Long::sum));

        Map<String, Long> sev = new LinkedHashMap<>();
        SEVERITIES.forEach(s -> sev.put(s, 0L));
        als.forEach(a -> sev.merge(a.getSeverity(), 1L, Long::sum));

        Map<String, Long> cat = new LinkedHashMap<>();
        evs.forEach(e -> cat.merge(String.valueOf(e.getEventType()), 1L, Long::sum));

        long resolved = als.stream().filter(a -> RESOLVED.equals(a.getStatus())).count();
        Map<String, Long> openVsResolved = new LinkedHashMap<>();
        openVsResolved.put("Open / active", (long) als.size() - resolved);
        openVsResolved.put("Resolved", resolved);

        Map<String, Long> ruleAct = new LinkedHashMap<>();
        Map<String, String> names = rules.findAllByOrderByIdAsc().stream()
                .collect(Collectors.toMap(DetectionRule::getMitreId, r -> r.getMitreId() + " " + r.getRuleName(), (a, b) -> a, LinkedHashMap::new));
        names.values().forEach(n -> ruleAct.put(n, 0L));
        als.forEach(a -> ruleAct.merge(names.getOrDefault(a.getMitreId(), String.valueOf(a.getMitreId())), 1L, Long::sum));

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("from", f);
        m.put("to", t);
        m.put("eventsOverTime", over);
        m.put("alertsBySeverity", sev);
        m.put("eventsByCategory", cat);
        m.put("openVsResolved", openVsResolved);
        m.put("ruleActivity", ruleAct);
        m.put("incidentsByStatus", toMap(incidents.countByStatusGroup(), INCIDENT_STATUSES));
        m.put("incidentsBySeverity", toMap(incidents.countBySeverityGroup(), SEVERITIES));
        m.put("totalEvents", evs.size());
        m.put("totalAlerts", als.size());
        return m;
    }

    /** Suspicious IPs derived solely from locally stored (simulated) events - no external feeds. */
    public List<Map<String, Object>> threatIntel(String q) {
        String needle = q == null ? "" : q.trim().toLowerCase();
        Map<String, List<Alert>> alertsByIp = alerts.findAll().stream().filter(a -> a.getSourceIp() != null)
                .collect(Collectors.groupingBy(Alert::getSourceIp));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : events.ipSummary()) {
            String ip = (String) r[0];
            List<Alert> as = alertsByIp.getOrDefault(ip, List.of());
            String country = (String) r[3];
            if (!needle.isEmpty() && !ip.toLowerCase().contains(needle) && (country == null || !country.toLowerCase().contains(needle))) continue;
            long freq = ((Number) r[1]).longValue();
            String topSeverity = as.stream().map(Alert::getSeverity).filter(s -> s != null)
                    .max(java.util.Comparator.comparingInt(SEVERITIES::indexOf)).orElse(null);
            String risk = topSeverity != null ? topSeverity : freq >= 10 ? "MEDIUM" : "LOW";
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ip", ip);
            m.put("eventCount", freq);
            m.put("alertCount", as.size());
            m.put("lastSeen", r[2]);
            m.put("country", country);
            m.put("risk", risk);
            m.put("context", as.isEmpty() ? "Seen " + freq + " time(s) in local events; no alerts raised."
                    : "Linked to " + as.size() + " local alert(s), highest severity " + topSeverity + ".");
            out.add(m);
        }
        return out;
    }

    public List<SecurityEvent> eventsForIp(String ip) {
        return events.findBySourceIpOrderByCreatedAtDesc(ip, PageRequest.of(0, 25));
    }

    public List<Alert> alertsForIp(String ip) {
        return alerts.findBySourceIpOrderByCreatedAtDesc(ip);
    }
}
