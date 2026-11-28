package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.AlertNote;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertEventRepository;
import com.sentinelx.repository.AlertNoteRepository;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AlertService {
    private final AlertRepository alerts;
    private final AlertNoteRepository notes;
    private final AlertEventRepository alertEvents;
    private final SecurityEventRepository events;
    private final AuditService audit;

    private final BlockedIpService blocks;

    public AlertService(AlertRepository alerts, AlertNoteRepository notes, AlertEventRepository alertEvents,
                        SecurityEventRepository events, AuditService audit, BlockedIpService blocks) {
        this.alerts = alerts;
        this.notes = notes;
        this.alertEvents = alertEvents;
        this.events = events;
        this.audit = audit;
        this.blocks = blocks;
    }

    /**
     * Live alerts that need an admin decision: never answered, or being watched and new attempts have arrived.
     */
    public Map<String, Object> pendingLive(String yourIp) {
        List<Map<String, Object>> list = new java.util.ArrayList<>();
        for (Alert a : alerts.findByLiveTrueAndStatusNotOrderByCreatedAtDesc(RESOLVED)) {
            boolean watching = RESPONSE_WATCHING.equals(a.getResponseAction());
            int base = a.getResponseEventCount() == null ? 0 : a.getResponseEventCount();
            if (a.getResponseAction() != null && !(watching && a.getEventCount() > base)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.getId());
            m.put("title", a.getTitle());
            m.put("severity", a.getSeverity());
            m.put("mitreId", a.getMitreId());
            m.put("sourceIp", a.getSourceIp());
            m.put("username", a.getUsername());
            m.put("eventCount", a.getEventCount());
            m.put("createdAt", a.getCreatedAt());
            m.put("updatedAt", a.getUpdatedAt());
            m.put("description", a.getDescription());
            m.put("watching", watching);
            m.put("newSinceWatch", watching ? a.getEventCount() - base : 0);
            list.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("yourIp", yourIp);
        out.put("alerts", list);
        return out;
    }

    /** Admin response to an alert: IGNORE (false positive), BLOCK the source IP, or WATCH for more attempts. */
    @Transactional
    public Alert respond(Long id, String action, Integer minutes) {
        Alert a = get(id);
        if (RESOLVED.equals(a.getStatus())) throw new BadRequestException("This alert is already resolved");
        String act = action == null ? "" : action.trim().toUpperCase();
        String user = AuditService.currentUsername();
        LocalDateTime now = LocalDateTime.now();
        if (a.getAcknowledgedAt() == null) a.setAcknowledgedAt(now);
        String note;
        switch (act) {
            case "IGNORE" -> {
                a.setResponseAction(RESPONSE_IGNORED);
                a.setStatus(RESOLVED);
                a.setResolvedAt(now);
                note = "Ignored as a false positive by " + user + ".";
                audit.log("ALERT_IGNORED", "Alert #" + id + " ignored (false positive)");
            }
            case "BLOCK" -> {
                if (a.getSourceIp() == null || a.getSourceIp().isBlank()) throw new BadRequestException("This alert has no source IP to block");
                var b = blocks.block(a.getSourceIp(), minutes, "Alert #" + id + ": " + a.getTitle(), id);
                a.setResponseAction(RESPONSE_BLOCKED);
                a.setStatus(RESOLVED);
                a.setResolvedAt(now);
                note = "Source IP " + a.getSourceIp() + " blocked " + (b.getExpiresAt() == null ? "permanently" : "until " + b.getExpiresAt().withNano(0)) + " by " + user + ".";
                audit.log("ALERT_CONTAINED", "Alert #" + id + ": source IP " + a.getSourceIp() + " blocked");
            }
            case "WATCH" -> {
                a.setResponseAction(RESPONSE_WATCHING);
                a.setResponseEventCount(a.getEventCount());
                a.setStatus(INVESTIGATING);
                a.setAssignedTo(user);
                note = "Watching for more attempts (" + a.getEventCount() + " so far). The admin will be alerted again if they continue.";
                audit.log("ALERT_WATCHED", "Alert #" + id + " set to watch for more attempts");
            }
            default -> throw new BadRequestException("Action must be IGNORE, BLOCK or WATCH");
        }
        a.setResponseBy(user);
        a.setResponseAt(now);
        a = alerts.save(a);
        AlertNote n = new AlertNote();
        n.setAlertId(id);
        n.setAuthor(user);
        n.setNote(note);
        notes.save(n);
        return a;
    }

    public Page<Alert> search(String severity, String status, String q, int page, int size) {
        String qq = "%" + (q == null ? "" : q.trim().toLowerCase()) + "%";
        return alerts.search(blank(severity) ? null : severity, blank(status) ? null : status, qq,
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100),
                        Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by(Sort.Direction.DESC, "id"))));
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    public Alert get(Long id) {
        return alerts.findById(id).orElseThrow(() -> new NotFoundException("Alert " + id + " not found"));
    }

    public Map<String, Object> details(Long id) {
        Alert a = get(id);
        List<Long> ids = alertEvents.findByAlertId(id).stream().map(x -> x.getEventId()).toList();
        List<SecurityEvent> evs = events.findAllById(ids);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("alert", a);
        m.put("events", evs);
        m.put("notes", notes.findByAlertIdOrderByCreatedAtAsc(id));
        m.put("allowedTransitions", allowed(a.getStatus()));
        return m;
    }

    public static List<String> allowed(String status) {
        return switch (status) {
            case OPEN -> List.of(ACKNOWLEDGED, INVESTIGATING, RESOLVED);
            case ACKNOWLEDGED -> List.of(INVESTIGATING, RESOLVED);
            case INVESTIGATING -> List.of(RESOLVED);
            case RESOLVED -> List.of(OPEN);
            default -> List.of();
        };
    }

    @Transactional
    public Alert changeStatus(Long id, String newStatus) {
        Alert a = get(id);
        String target = newStatus == null ? "" : newStatus.toUpperCase();
        if (!ALERT_STATUSES.contains(target)) throw new BadRequestException("Invalid status: " + newStatus);
        if (!allowed(a.getStatus()).contains(target)) {
            throw new BadRequestException("Cannot change alert from " + a.getStatus() + " to " + target);
        }
        String old = a.getStatus();
        LocalDateTime now = LocalDateTime.now();
        a.setStatus(target);
        switch (target) {
            case ACKNOWLEDGED -> a.setAcknowledgedAt(now);
            case INVESTIGATING -> {
                if (a.getAcknowledgedAt() == null) a.setAcknowledgedAt(now);
                a.setAssignedTo(AuditService.currentUsername());
            }
            case RESOLVED -> a.setResolvedAt(now);
            case OPEN -> a.setResolvedAt(null);
            default -> { }
        }
        a = alerts.save(a);
        String action = switch (target) {
            case ACKNOWLEDGED -> "ALERT_ACKNOWLEDGED";
            case RESOLVED -> "ALERT_RESOLVED";
            case OPEN -> "ALERT_REOPENED";
            default -> "ALERT_STATUS_CHANGED";
        };
        audit.log(action, "Alert #" + id + " " + old + " -> " + target);
        return a;
    }

    @Transactional
    public AlertNote addNote(Long id, String text) {
        get(id);
        if (blank(text)) throw new BadRequestException("Note cannot be empty");
        AlertNote n = new AlertNote();
        n.setAlertId(id);
        n.setAuthor(AuditService.currentUsername());
        n.setNote(text.trim());
        n = notes.save(n);
        audit.log("ALERT_NOTE_ADDED", "Note added to alert #" + id);
        return n;
    }
}
