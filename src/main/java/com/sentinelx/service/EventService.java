package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertEventRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Event listing and the clearly-labelled simulated event generator. */
@Service
public class EventService {
    public static final List<String> SCENARIOS = List.of("RANDOM", "BRUTE_FORCE", "ACCOUNT_COMPROMISE", "FIREWALL_FLOOD", "ENDPOINT_BURST");

    private static final String[] IPS = {"203.0.113.10", "203.0.113.45", "198.51.100.23", "198.51.100.77", "192.0.2.14", "192.0.2.201", "203.0.113.150"};
    private static final String[] USERS = {"alice", "bob", "carol", "dave", "erin", "svc-backup", "admin"};
    private static final String[] COUNTRIES = {"United States", "Germany", "Brazil", "India", "Japan", "Russia", "Nigeria", "Australia"};
    private static final String[] HOSTS = {"WS-0142", "WS-0377", "SRV-DB-01", "SRV-WEB-02", "LAPTOP-HR-07"};

    private final SecurityEventRepository events;
    private final DetectionRuleRepository rules;
    private final DetectionEngine engine;
    private final AuditService audit;

    public EventService(SecurityEventRepository events, DetectionRuleRepository rules, DetectionEngine engine, AuditService audit) {
        this.events = events;
        this.rules = rules;
        this.engine = engine;
        this.audit = audit;
    }

    public Page<SecurityEvent> search(String type, String severity, String ip, String q, int page, int size, String sort, boolean asc) {
        Sort s = Sort.by(asc ? Sort.Direction.ASC : Sort.Direction.DESC, safeSort(sort)).and(Sort.by(Sort.Direction.DESC, "id"));
        String qq = "%" + (q == null ? "" : q.trim().toLowerCase()) + "%";
        String ipp = blank(ip) ? null : "%" + ip.trim() + "%";
        return events.search(blank(type) ? null : type, blank(severity) ? null : severity, ipp, qq,
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100), s));
    }

    public SecurityEvent get(Long id) {
        return events.findById(id).orElseThrow(() -> new NotFoundException("Event " + id + " not found"));
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    private static String safeSort(String s) {
        return switch (s == null ? "" : s) {
            case "eventType", "sourceIp", "username", "country", "severity", "id" -> s;
            default -> "createdAt";
        };
    }

    /** Generates simulated events, runs the detection engine and returns a summary. */
    @Transactional
    public Map<String, Object> generate(String scenario) {
        String sc = scenario == null ? "RANDOM" : scenario.toUpperCase();
        if (!SCENARIOS.contains(sc)) throw new BadRequestException("Unknown scenario: " + scenario);
        ThreadLocalRandom r = ThreadLocalRandom.current();
        List<SecurityEvent> batch = new ArrayList<>();
        switch (sc) {
            case "BRUTE_FORCE" -> {
                String ip = pick(r, IPS);
                String user = pick(r, USERS);
                for (int i = 0; i < threshold("T1110.001", 5) + 1; i++) batch.add(ev(FAILED_LOGIN, ip, user, pick(r, COUNTRIES), "MEDIUM", "Failed login for " + user));
            }
            case "ACCOUNT_COMPROMISE" -> {
                String user = pick(r, USERS);
                String ip = pick(r, IPS);
                int n = threshold("T1078", 3);
                for (int i = 0; i < n; i++) batch.add(ev(SUCCESSFUL_LOGIN, ip, user, COUNTRIES[i % COUNTRIES.length], "LOW", "Successful login for " + user));
            }
            case "FIREWALL_FLOOD" -> {
                String ip = pick(r, IPS);
                for (int i = 0; i < threshold("T1562.004", 10) + 1; i++) batch.add(ev(FIREWALL_BLOCKED, ip, null, pick(r, COUNTRIES), "LOW", "Firewall dropped inbound connection on port " + (20 + r.nextInt(9000))));
            }
            case "ENDPOINT_BURST" -> {
                String ip = pick(r, IPS);
                for (int i = 0; i < threshold("T1204.002", 3); i++) batch.add(ev(SUSPICIOUS_ENDPOINT, ip, pick(r, USERS), pick(r, COUNTRIES), "MEDIUM", "Suspicious process execution on " + pick(r, HOSTS)));
            }
            default -> {
                for (int i = 0; i < 12; i++) {
                    String type = EVENT_TYPES.get(r.nextInt(EVENT_TYPES.size()));
                    String sev = switch (type) {
                        case UNAUTHORIZED_ACCESS, SUSPICIOUS_ENDPOINT -> "HIGH";
                        case FAILED_LOGIN, SUSPICIOUS_NETWORK -> "MEDIUM";
                        default -> "LOW";
                    };
                    batch.add(ev(type, pick(r, IPS), pick(r, USERS), pick(r, COUNTRIES), sev, describe(type)));
                }
            }
        }
        events.saveAll(batch);
        List<Alert> alerts = engine.runAll();
        audit.log("EVENTS_GENERATED", "Generated " + batch.size() + " simulated events (scenario " + sc + "), " + alerts.size() + " alert(s) raised");
        return Map.of("scenario", sc, "eventsCreated", batch.size(), "alertsCreated", alerts.size(), "simulated", true);
    }

    private int threshold(String mitre, int fallback) {
        return rules.findAllByOrderByIdAsc().stream().filter(x -> mitre.equals(x.getMitreId())).findFirst()
                .map(DetectionRule::getThresholdCount).filter(t -> t > 0).orElse(fallback);
    }

    private static String describe(String type) {
        return switch (type) {
            case UNAUTHORIZED_ACCESS -> "Access attempt to a restricted resource was denied";
            case SUSPICIOUS_NETWORK -> "Unusual outbound traffic pattern observed";
            case FAILED_LOGIN -> "Failed login attempt";
            case SUCCESSFUL_LOGIN -> "Successful login";
            case FIREWALL_BLOCKED -> "Firewall blocked inbound connection";
            default -> "Suspicious process execution observed";
        };
    }

    private static String pick(ThreadLocalRandom r, String[] a) { return a[r.nextInt(a.length)]; }

    private static SecurityEvent ev(String type, String ip, String user, String country, String sev, String desc) {
        SecurityEvent e = new SecurityEvent();
        e.setEventType(type);
        e.setSourceIp(ip);
        e.setUsername(user);
        e.setCountry(country);
        e.setSeverity(sev);
        e.setDescription("[SIMULATED] " + desc);
        e.setSimulated(true);
        return e;
    }
}
