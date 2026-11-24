package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "incident_notes") @Getter @Setter
public class IncidentNote {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "incident_id", nullable = false) private Long incidentId;
    @Column(nullable = false) private String author;
    @Column(nullable = false, columnDefinition = "TEXT") private String note;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
