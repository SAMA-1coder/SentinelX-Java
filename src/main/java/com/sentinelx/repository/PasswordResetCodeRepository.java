package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.jpa.repository.*;

public interface PasswordResetCodeRepository extends JpaRepository<PasswordResetCode, Long> {
    Optional<PasswordResetCode> findByRequestId(String requestId);
    long countByRealmAndAccountIdAndCreatedAtAfter(String realm, Long accountId, LocalDateTime after);
    List<PasswordResetCode> findByRealmAndAccountIdAndUsedFalse(String realm, Long accountId);
}
