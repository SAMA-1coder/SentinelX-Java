package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "detection_rules") @Getter @Setter
public class DetectionRule {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "rule_name") private String ruleName;
    @Column(name = "mitre_id") private String mitreId;
    @Column(columnDefinition = "TEXT") private String description;
    @Column(name = "threshold_count") private int thresholdCount;
    @Column(name = "time_window_minutes") private int timeWindowMinutes;
    @Column(nullable = false) private boolean enabled = true;
    private String severity;
    @Column(name = "updated_at") private LocalDateTime updatedAt;
    @Column(name = "last_triggered_at") private LocalDateTime lastTriggeredAt;
}
