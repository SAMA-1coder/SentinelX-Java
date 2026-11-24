package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "audit_logs") @Getter @Setter
public class AuditLog {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    private String username;
    private String action;
    @Column(columnDefinition = "TEXT") private String details;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @Column(name = "ip_address") private String ipAddress;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
