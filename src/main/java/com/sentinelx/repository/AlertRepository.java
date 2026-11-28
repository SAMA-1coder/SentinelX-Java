package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AlertRepository extends JpaRepository<Alert, Long> {
    @Query("select a from Alert a where (:severity is null or a.severity = :severity) and (:status is null or a.status = :status)"
         + " and (lower(coalesce(a.title,'')) like :q or lower(coalesce(a.sourceIp,'')) like :q or lower(coalesce(a.mitreId,'')) like :q or lower(coalesce(a.description,'')) like :q)")
    Page<Alert> search(@Param("severity") String severity, @Param("status") String status, @Param("q") String q, Pageable pageable);

    long countByStatus(String status);
    long countBySeverityAndStatusNot(String severity, String status);
    long countBySeverity(String severity);
    List<Alert> findTop8ByOrderByCreatedAtDescIdDesc();
    List<Alert> findBySourceIpOrderByCreatedAtDesc(String ip);
    List<Alert> findByCreatedAtBetweenOrderByCreatedAtAsc(LocalDateTime from, LocalDateTime to);
    boolean existsByRuleIdAndEntityKeyAndStatusNotAndCreatedAtAfter(Long ruleId, String entityKey, String status, LocalDateTime t);
    Optional<Alert> findFirstByRuleIdAndEntityKeyAndStatusNotAndCreatedAtAfterOrderByCreatedAtDesc(Long ruleId, String entityKey, String status, LocalDateTime t);
    List<Alert> findByLiveTrueAndStatusNotOrderByCreatedAtDesc(String status);
    long countByRuleId(Long ruleId);

    @Query("select a.severity, count(a) from Alert a group by a.severity")
    List<Object[]> countBySeverityGroup();
    @Query("select a.status, count(a) from Alert a group by a.status")
    List<Object[]> countByStatusGroup();
    @Query("select a.mitreId, count(a) from Alert a where a.createdAt >= :from and a.createdAt <= :to group by a.mitreId")
    List<Object[]> countByMitreBetween(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);
}
