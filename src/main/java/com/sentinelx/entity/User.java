package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

@Entity @Table(name = "users") @Getter @Setter
public class User {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(nullable = false, unique = true) private String username;
    @Column(nullable = false) private String password;
    @Column(nullable = false) private String role = "ANALYST";
    @Column(nullable = false) private boolean enabled = true;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @Column(name = "display_name") private String displayName;
    @Column(name = "last_login_at") private LocalDateTime lastLoginAt;
    @Column(name = "refresh_interval_seconds", nullable = false) private int refreshIntervalSeconds = 5;
    @Column(nullable = false) private String theme = "dark";
    @Column(unique = true, length = 190) private String email;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
