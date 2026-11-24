package com.sentinelx.service;

import static com.sentinelx.entity.Constants.*;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.Incident;
import com.sentinelx.entity.IncidentAlert;
import com.sentinelx.entity.IncidentNote;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.IncidentAlertRepository;
import com.sentinelx.repository.IncidentNoteRepository;
import com.sentinelx.repository.IncidentRepository;
import com.sentinelx.repository.UserRepository;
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
public class IncidentService {
    private final IncidentRepository incidents;
    private final IncidentNoteRepository notes;
    private final IncidentAlertRepository links;
    private final AlertRepository alerts;
    private final UserRepository users;
    private final AuditService audit;

    public IncidentService(IncidentRepository incidents, IncidentNoteRepository notes, IncidentAlertRepository links,
                           AlertRepository alerts, UserRepository users, AuditService audit) {
        this.incidents = incidents;
        this.notes = notes;
        this.links = links;
        this.alerts = alerts;
        this.users = users;
        this.audit = audit;
    }

    public Page<Incident> search(String severity, String status, String q, int page, int size) {
        String qq = "%" + (q == null ? "" : q.trim().toLowerCase()) + "%";
        return incidents.search(blank(severity) ? null : severity, blank(status) ? null : status, qq,
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100),
                        Sort.by(Sort.Direction.DESC, "createdAt").and(Sort.by(Sort.Direction.DESC, "id"))));
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    public Incident get(Long id) {
        return incidents.findById(id).orElseThrow(() -> new NotFoundException("Incident " + id + " not found"));
    }

    public Map<String, Object> details(Long id) {
        Incident i = get(id);
        List<Long> alertIds = links.findByIncidentId(id).stream().map(IncidentAlert::getAlertId).toList();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("incident", i);
        m.put("alerts", alerts.findAllById(alertIds));
        m.put("notes", notes.findByIncidentIdOrderByCreatedAtAsc(id));
        return m;
    }

    private static void checkSeverity(String s) {
        if (s == null || !SEVERITIES.contains(s.toUpperCase())) throw new BadRequestException("Severity must be one of " + SEVERITIES);
    }

    @Transactional
    public Incident create(String title, String description, String severity, Long alertId) {
        if (blank(title)) throw new BadRequestException("Title is required");
        checkSeverity(severity);
        Incident i = new Incident();
        i.setTitle(title.trim());
        i.setDescription(description);
        i.setSeverity(severity.toUpperCase());
        i.setStatus(OPEN);
        i.setCreatedBy(AuditService.currentUsername());
        i = incidents.save(i);
        if (alertId != null) {
            Alert a = alerts.findById(alertId).orElseThrow(() -> new NotFoundException("Alert " + alertId + " not found"));
            links.save(new IncidentAlert(i.getId(), a.getId()));
        }
        audit.log("INCIDENT_CREATED", "Incident #" + i.getId() + " created: " + i.getTitle());
        return i;
    }

    @Transactional
    public Incident update(Long id, String description, String severity, String status) {
        Incident i = get(id);
        if (description != null) i.setDescription(description);
        if (severity != null && !severity.isBlank() && !severity.equalsIgnoreCase(i.getSeverity())) {
            checkSeverity(severity);
            audit.log("INCIDENT_SEVERITY_CHANGED", "Incident #" + id + " " + i.getSeverity() + " -> " + severity.toUpperCase());
            i.setSeverity(severity.toUpperCase());
        }
        if (status != null && !status.isBlank() && !status.equalsIgnoreCase(i.getStatus())) {
            String t = status.toUpperCase();
            if (!INCIDENT_STATUSES.contains(t)) throw new BadRequestException("Invalid status: " + status);
            String old = i.getStatus();
            i.setStatus(t);
            if (RESOLVED.equals(t)) i.setResolvedAt(LocalDateTime.now());
            else i.setResolvedAt(null);
            audit.log(RESOLVED.equals(t) ? "INCIDENT_RESOLVED" : OPEN.equals(t) && RESOLVED.equals(old) ? "INCIDENT_REOPENED" : "INCIDENT_STATUS_CHANGED",
                    "Incident #" + id + " " + old + " -> " + t);
        }
        return incidents.save(i);
    }

    @Transactional
    public Incident assign(Long id, String username) {
        Incident i = get(id);
        if (blank(username)) {
            i.setAssignedTo(null);
        } else {
            users.findByUsername(username).orElseThrow(() -> new BadRequestException("Unknown analyst: " + username));
            i.setAssignedTo(username);
        }
        i = incidents.save(i);
        audit.log("INCIDENT_ASSIGNED", "Incident #" + id + " assigned to " + (blank(username) ? "nobody" : username));
        return i;
    }

    @Transactional
    public IncidentNote addNote(Long id, String text) {
        get(id);
        if (blank(text)) throw new BadRequestException("Note cannot be empty");
        IncidentNote n = new IncidentNote();
        n.setIncidentId(id);
        n.setAuthor(AuditService.currentUsername());
        n.setNote(text.trim());
        n = notes.save(n);
        audit.log("INCIDENT_NOTE_ADDED", "Note added to incident #" + id);
        return n;
    }

    @Transactional
    public void linkAlert(Long id, Long alertId) {
        get(id);
        alerts.findById(alertId).orElseThrow(() -> new NotFoundException("Alert " + alertId + " not found"));
        if (links.existsByIncidentIdAndAlertId(id, alertId)) throw new BadRequestException("Alert already linked");
        links.save(new IncidentAlert(id, alertId));
        audit.log("INCIDENT_ALERT_LINKED", "Alert #" + alertId + " linked to incident #" + id);
    }
}
