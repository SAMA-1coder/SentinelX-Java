package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

/** A user of the demo company portal that SentinelX monitors. */
@Entity @Table(name = "portal_users") @Getter @Setter
public class PortalUser {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(nullable = false, unique = true, length = 100) private String username;
    @Column(nullable = false) private String password;
    @Column(unique = true, length = 190) private String email;
    @Column(name = "display_name") private String displayName;
    @Column(nullable = false) private boolean enabled = true;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
