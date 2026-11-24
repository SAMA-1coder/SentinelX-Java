package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {
    @Query("select a from AuditLog a where (:action is null or a.action = :action)"
         + " and (lower(coalesce(a.username,'')) like :q or lower(coalesce(a.details,'')) like :q)")
    Page<AuditLog> search(@Param("action") String action, @Param("q") String q, Pageable pageable);
    List<AuditLog> findTop8ByOrderByCreatedAtDescIdDesc();
    @Query("select distinct a.action from AuditLog a order by a.action")
    List<String> distinctActions();
}
