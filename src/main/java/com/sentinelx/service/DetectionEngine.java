package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.AlertEvent;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertEventRepository;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Educational, simulated detection engine. Reads rules from the database and evaluates
 * each enabled rule against locally stored events. Keyed by MITRE technique id so new
 * detections can be added as additional {@link Detector} entries.
 */
@Service
public class DetectionEngine {

    /** A group of events that crossed a rule threshold. */
    record Finding(String entityKey, String ip, String username, List<SecurityEvent> events, String detail) {}

    /** One detection strategy. */
    interface Detector {
        List<Finding> detect(DetectionRule rule, LocalDateTime since);
    }

    private final SecurityEventRepository events;
    private final AlertRepository alerts;
    private final AlertEventRepository alertEvents;
    private final DetectionRuleRepository rules;
    private final AuditService audit;
    private final Map<String, Detector> detectors = new LinkedHashMap<>();

    public DetectionEngine(SecurityEventRepository events, AlertRepository alerts, AlertEventRepository alertEvents,
                           DetectionRuleRepository rules, AuditService audit) {
        this.events = events;
        this.alerts = alerts;
        this.alertEvents = alertEvents;
        this.rules = rules;
        this.audit = audit;
        // R1: N failed logins from the same IP
        detectors.put("T1110.001", (r, since) -> groupByIp(FAILED_LOGIN, r, since, "failed logins"));
        // R2: N successful logins for the same user from different countries
        detectors.put("T1078", this::accountCompromise);
        // R3: N firewall blocks from the same IP
        detectors.put("T1562.004", (r, since) -> groupByIp(FIREWALL_BLOCKED, r, since, "firewall blocks"));
        // R4: N suspicious endpoint executions from the same IP
        detectors.put("T1204.002", (r, since) -> groupByIp(SUSPICIOUS_ENDPOINT, r, since, "suspicious endpoint events"));
        // R5: N wrong password-reset codes from the same IP
        detectors.put("T1110", (r, since) -> groupByIp(FAILED_PASSWORD_RESET, r, since, "wrong password-reset codes"));
        // R6-R7: injection payloads typed into our forms
        detectors.put("T1190", (r, since) -> groupByIp(SQL_INJECTION, r, since, "SQL injection attempt(s)"));
        detectors.put("T1059.007", (r, since) -> groupByIp(XSS_ATTEMPT, r, since, "script injection attempt(s)"));
        // R8: failed logins for many different usernames from the same IP
        detectors.put("T1110.003", this::passwordSpraying);
        // R9: requests for sensitive paths from the same IP
        detectors.put("T1595.003", (r, since) -> groupByIp(PATH_PROBE, r, since, "requests for sensitive paths"));
    }

    private List<Finding> groupByIp(String type, DetectionRule rule, LocalDateTime since, String label) {
        List<Finding> out = new ArrayList<>();
        Map<String, List<SecurityEvent>> byIp = events.findByEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(type, since)
                .stream().filter(e -> e.getSourceIp() != null)
                .collect(Collectors.groupingBy(SecurityEvent::getSourceIp, LinkedHashMap::new, Collectors.toList()));
        byIp.forEach((ip, list) -> {
            if (list.size() >= rule.getThresholdCount()) {
                out.add(new Finding("ip:" + ip, ip, null, list, list.size() + " " + label + " from " + ip
                        + " within " + rule.getTimeWindowMinutes() + " min"));
            }
        });
        return out;
    }

    /** The threshold counts different usernames, not attempts. */
    private List<Finding> passwordSpraying(DetectionRule rule, LocalDateTime since) {
        List<Finding> out = new ArrayList<>();
        Map<String, List<SecurityEvent>> byIp = events.findByEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(FAILED_LOGIN, since)
                .stream().filter(e -> e.getSourceIp() != null && e.getUsername() != null)
                .collect(Collectors.groupingBy(SecurityEvent::getSourceIp, LinkedHashMap::new, Collectors.toList()));
        byIp.forEach((ip, list) -> {
            long names = list.stream().map(e -> e.getUsername().toLowerCase()).distinct().count();
            if (names >= rule.getThresholdCount()) {
                out.add(new Finding("ip:" + ip, ip, null, list, "Failed logins for " + names + " different usernames from " + ip
                        + " within " + rule.getTimeWindowMinutes() + " min"));
            }
        });
        return out;
    }

    private List<Finding> accountCompromise(DetectionRule rule, LocalDateTime since) {
        List<Finding> out = new ArrayList<>();
        Map<String, List<SecurityEvent>> byUser = events
                .findByEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(SUCCESSFUL_LOGIN, since).stream()
                .filter(e -> e.getUsername() != null && e.getCountry() != null)
                .collect(Collectors.groupingBy(SecurityEvent::getUsername, LinkedHashMap::new, Collectors.toList()));
        byUser.forEach((user, list) -> {
            Set<String> countries = list.stream().map(SecurityEvent::getCountry).collect(Collectors.toSet());
            if (countries.size() >= rule.getThresholdCount()) {
                SecurityEvent last = list.get(list.size() - 1);
                out.add(new Finding("user:" + user, last.getSourceIp(), user, list,
                        "User " + user + " logged in from " + countries.size() + " different countries ("
                                + String.join(", ", countries.stream().sorted().toList()) + ") within "
                                + rule.getTimeWindowMinutes() + " min"));
            }
        });
        return out;
    }

    /** Evaluate all enabled rules; returns the newly created alerts. */
    @Transactional
    public List<Alert> runAll() {
        List<Alert> created = new ArrayList<>();
        LocalDateTime now = LocalDateTime.now();
        for (DetectionRule rule : rules.findByEnabledTrue()) {
            Detector d = detectors.get(rule.getMitreId());
            if (d == null || rule.getThresholdCount() <= 0 || rule.getTimeWindowMinutes() <= 0) continue;
            LocalDateTime since = now.minusMinutes(rule.getTimeWindowMinutes());
            for (Finding f : d.detect(rule, since)) {
                var open = alerts.findFirstByRuleIdAndEntityKeyAndStatusNotAndCreatedAtAfterOrderByCreatedAtDesc(rule.getId(), f.entityKey(), RESOLVED, since);
                if (open.isPresent()) {
                    addNewEvents(open.get(), f); // deduplicated: the open alert grows instead of a new alert
                    continue;
                }
                boolean live = f.events().stream().anyMatch(e -> !e.isSimulated());
                Alert a = new Alert();
                a.setRuleId(rule.getId());
                a.setTitle(rule.getRuleName() + " - " + (f.username() != null ? f.username() : f.ip()));
                a.setSourceIp(f.ip());
                a.setUsername(f.username());
                a.setSeverity(rule.getSeverity() == null ? "HIGH" : rule.getSeverity());
                a.setMitreId(rule.getMitreId());
                a.setStatus(OPEN);
                a.setEntityKey(f.entityKey());
                a.setEventCount(f.events().size());
                a.setLive(live);
                a.setDescription((live ? "[LIVE detection] " : "[Simulated detection] ") + f.detail());
                a = alerts.save(a);
                final Long alertId = a.getId();
                alertEvents.saveAll(f.events().stream().map(e -> new AlertEvent(alertId, e.getId())).toList());
                rule.setLastTriggeredAt(LocalDateTime.now());
                rules.save(rule);
                audit.log("system", "ALERT_CREATED", "Rule " + rule.getMitreId() + " raised " + (live ? "LIVE " : "") + "alert #" + alertId + ": " + f.detail());
                created.add(a);
            }
        }
        return created;
    }

    /** Links events that are not yet on the open alert and refreshes its count, so watched alerts show new attempts. */
    private void addNewEvents(Alert a, Finding f) {
        boolean changed = false;
        for (SecurityEvent e : f.events()) {
            AlertEvent.Key key = new AlertEvent.Key(a.getId(), e.getId());
            if (!alertEvents.existsById(key)) {
                alertEvents.save(new AlertEvent(a.getId(), e.getId()));
                changed = true;
                if (!e.isSimulated()) a.setLive(true);
            }
        }
        if (changed) {
            a.setEventCount(alertEvents.findByAlertId(a.getId()).size());
            a.setDescription((a.isLive() ? "[LIVE detection] " : "[Simulated detection] ") + f.detail());
            alerts.save(a);
        }
    }
}
