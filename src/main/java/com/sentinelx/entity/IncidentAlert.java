package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "incident_alerts") @Getter @Setter
@IdClass(IncidentAlert.Key.class)
public class IncidentAlert {
    @Id @Column(name = "incident_id") private Long incidentId;
    @Id @Column(name = "alert_id") private Long alertId;
    public IncidentAlert() {}
    public IncidentAlert(Long incidentId, Long alertId) { this.incidentId = incidentId; this.alertId = alertId; }
    public record Key(Long incidentId, Long alertId) implements java.io.Serializable {}
}
