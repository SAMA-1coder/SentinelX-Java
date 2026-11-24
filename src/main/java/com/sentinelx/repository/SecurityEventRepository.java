package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {
    @Query("select e from SecurityEvent e where (:type is null or e.eventType = :type) and (:severity is null or e.severity = :severity)"
         + " and (:ip is null or e.sourceIp like :ip) and (lower(coalesce(e.username,'')) like :q or lower(coalesce(e.description,'')) like :q or lower(coalesce(e.sourceIp,'')) like :q)")
    Page<SecurityEvent> search(@Param("type") String type, @Param("severity") String severity, @Param("ip") String ip, @Param("q") String q, Pageable pageable);

    long countByCreatedAtAfter(LocalDateTime t);
    List<SecurityEvent> findByEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(String type, LocalDateTime t);
    long countBySourceIpAndEventTypeAndCreatedAtAfter(String ip, String type, LocalDateTime t);
    List<SecurityEvent> findBySourceIpAndEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(String ip, String type, LocalDateTime t);
    List<SecurityEvent> findByUsernameAndEventTypeAndCreatedAtAfterOrderByCreatedAtAsc(String username, String type, LocalDateTime t);
    List<SecurityEvent> findTop8ByOrderByCreatedAtDescIdDesc();
    List<SecurityEvent> findBySourceIpOrderByCreatedAtDesc(String ip, Pageable p);
    List<SecurityEvent> findByCreatedAtBetweenOrderByCreatedAtAsc(LocalDateTime from, LocalDateTime to);

    @Query("select e.severity, count(e) from SecurityEvent e group by e.severity")
    List<Object[]> countBySeverity();
    @Query("select e.eventType, count(e) from SecurityEvent e where e.createdAt >= :from and e.createdAt <= :to group by e.eventType")
    List<Object[]> countByTypeBetween(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);
    @Query("select e.sourceIp, count(e), max(e.createdAt), max(e.country) from SecurityEvent e where e.sourceIp is not null group by e.sourceIp order by count(e) desc")
    List<Object[]> ipSummary();
    @Query("select distinct e.eventType from SecurityEvent e where e.eventType is not null order by e.eventType")
    List<String> distinctTypes();
}
