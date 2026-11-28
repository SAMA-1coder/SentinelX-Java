package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "alerts") @Getter @Setter
public class Alert {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    private String title;
    @Column(name = "source_ip") private String sourceIp;
    private String severity;
    @Column(name = "mitre_id") private String mitreId;
    @Column(nullable = false) private String status = "OPEN";
    @Column(columnDefinition = "TEXT") private String description;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @Column(name = "acknowledged_at") private LocalDateTime acknowledgedAt;
    @Column(name = "rule_id") private Long ruleId;
    @Column(name = "event_count", nullable = false) private int eventCount;
    private String username;
    @Column(name = "resolved_at") private LocalDateTime resolvedAt;
    @Column(name = "updated_at") private LocalDateTime updatedAt;
    @Column(name = "assigned_to") private String assignedTo;
    @Column(name = "entity_key") private String entityKey;
    /** true when the alert was raised from real (non-simulated) events. */
    @Column(nullable = false) private boolean live;
    /** Admin response: IGNORED, BLOCKED or WATCHING. */
    @Column(name = "response_action") private String responseAction;
    @Column(name = "response_by") private String responseBy;
    @Column(name = "response_at") private LocalDateTime responseAt;
    /** Event count when the admin chose WATCHING; the popup returns when more attempts arrive. */
    @Column(name = "response_event_count") private Integer responseEventCount;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); updatedAt = createdAt; }
    @PreUpdate void upd() { updatedAt = LocalDateTime.now(); }
}
