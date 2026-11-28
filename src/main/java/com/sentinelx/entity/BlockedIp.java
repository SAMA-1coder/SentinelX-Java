package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

/** An IP address blocked by an administrator, optionally until an expiry time. */
@Entity @Table(name = "blocked_ips") @Getter @Setter
public class BlockedIp {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "ip_address", nullable = false, length = 64) private String ipAddress;
    private String reason;
    @Column(name = "blocked_by", nullable = false) private String blockedBy;
    @Column(name = "alert_id") private Long alertId;
    @Column(name = "created_at") private LocalDateTime createdAt;
    /** null means permanent. */
    @Column(name = "expires_at") private LocalDateTime expiresAt;
    @Column(nullable = false) private boolean active = true;
    @Column(name = "unblocked_by") private String unblockedBy;
    @Column(name = "unblocked_at") private LocalDateTime unblockedAt;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }

    public boolean isInForce(LocalDateTime now) { return active && (expiresAt == null || expiresAt.isAfter(now)); }
}
