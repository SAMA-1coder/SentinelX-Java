package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "alert_events") @Getter @Setter
@IdClass(AlertEvent.Key.class)
public class AlertEvent {
    @Id @Column(name = "alert_id") private Long alertId;
    @Id @Column(name = "event_id") private Long eventId;
    public AlertEvent() {}
    public AlertEvent(Long alertId, Long eventId) { this.alertId = alertId; this.eventId = eventId; }
    public record Key(Long alertId, Long eventId) implements java.io.Serializable {}
}
