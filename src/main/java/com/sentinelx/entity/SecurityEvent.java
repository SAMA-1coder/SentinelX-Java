package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "security_events") @Getter @Setter
public class SecurityEvent {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "event_type") private String eventType;
    @Column(name = "source_ip") private String sourceIp;
    private String username;
    private String country;
    private String severity;
    @Column(columnDefinition = "TEXT") private String description;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @Column(nullable = false) private boolean simulated = true;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
