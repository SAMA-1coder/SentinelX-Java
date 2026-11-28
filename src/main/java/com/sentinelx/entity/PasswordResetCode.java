package com.sentinelx.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import lombok.Getter;
import lombok.Setter;

/** A one-time password reset code. Only a BCrypt hash of the code is stored. */
@Entity @Table(name = "password_reset_codes") @Getter @Setter
public class PasswordResetCode {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY) private Long id;
    @Column(name = "request_id", nullable = false, unique = true, length = 64) private String requestId;
    @Column(nullable = false, length = 10) private String realm;
    @Column(name = "account_id", nullable = false) private Long accountId;
    @Column(name = "code_hash", nullable = false, length = 100) private String codeHash;
    @Column(nullable = false) private int attempts;
    @Column(nullable = false) private boolean used;
    @Column(name = "requested_ip", length = 64) private String requestedIp;
    @Column(name = "created_at") private LocalDateTime createdAt;
    @Column(name = "expires_at", nullable = false) private LocalDateTime expiresAt;
    @PrePersist void pre() { if (createdAt == null) createdAt = LocalDateTime.now(); }
}
