package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "alert_notes") @Getter @Setter
public class AlertNote {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "alert_id", nullable = false) private Long alertId;
    @Column(nullable = false) private String author;
    @Column(nullable = false, columnDefinition = "TEXT") private String note;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
