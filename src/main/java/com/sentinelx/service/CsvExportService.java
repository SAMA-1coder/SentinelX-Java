package com.sentinelx.service;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.AuditLog;
import com.sentinelx.entity.Incident;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.AuditLogRepository;
import com.sentinelx.repository.IncidentRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.util.List;
import java.util.function.Function;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

@Service
public class CsvExportService {
    private final SecurityEventRepository events;
    private final AlertRepository alerts;
    private final IncidentRepository incidents;
    private final AuditLogRepository audit;
    private final AuditService auditService;

    public CsvExportService(SecurityEventRepository events, AlertRepository alerts, IncidentRepository incidents,
                            AuditLogRepository audit, AuditService auditService) {
        this.events = events;
        this.alerts = alerts;
        this.incidents = incidents;
        this.audit = audit;
        this.auditService = auditService;
    }

    /** RFC 4180 escaping, plus neutralising spreadsheet formula injection. */
    public static String esc(Object v) {
        if (v == null) return "";
        String s = String.valueOf(v);
        if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            s = "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static <T> String build(String header, List<T> rows, Function<T, Object[]> f) {
        StringBuilder sb = new StringBuilder(header).append("\r\n");
        for (T r : rows) {
            Object[] cols = f.apply(r);
            for (int i = 0; i < cols.length; i++) {
                if (i > 0) sb.append(',');
                sb.append(esc(cols[i]));
            }
            sb.append("\r\n");
        }
        return sb.toString();
    }

    private static final Sort NEWEST = Sort.by(Sort.Direction.DESC, "id");

    public String events() {
        auditService.log("EXPORT", "Exported events CSV");
        return build("id,created_at,event_type,severity,source_ip,username,country,simulated,description", events.findAll(NEWEST),
                (SecurityEvent e) -> new Object[]{e.getId(), e.getCreatedAt(), e.getEventType(), e.getSeverity(), e.getSourceIp(), e.getUsername(), e.getCountry(), e.isSimulated(), e.getDescription()});
    }

    public String alerts() {
        auditService.log("EXPORT", "Exported alerts CSV");
        return build("id,created_at,title,severity,status,source_ip,mitre_id,event_count,acknowledged_at,resolved_at,description", alerts.findAll(NEWEST),
                (Alert a) -> new Object[]{a.getId(), a.getCreatedAt(), a.getTitle(), a.getSeverity(), a.getStatus(), a.getSourceIp(), a.getMitreId(), a.getEventCount(), a.getAcknowledgedAt(), a.getResolvedAt(), a.getDescription()});
    }

    public String incidents() {
        auditService.log("EXPORT", "Exported incidents CSV");
        return build("id,created_at,title,severity,status,assigned_to,created_by,resolved_at,description", incidents.findAll(NEWEST),
                (Incident i) -> new Object[]{i.getId(), i.getCreatedAt(), i.getTitle(), i.getSeverity(), i.getStatus(), i.getAssignedTo(), i.getCreatedBy(), i.getResolvedAt(), i.getDescription()});
    }

    public String audit() {
        auditService.log("EXPORT", "Exported audit CSV");
        return build("id,created_at,username,action,ip_address,details", audit.findAll(NEWEST),
                (AuditLog l) -> new Object[]{l.getId(), l.getCreatedAt(), l.getUsername(), l.getAction(), l.getIpAddress(), l.getDetails()});
    }
}
