package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface IncidentRepository extends JpaRepository<Incident, Long> {
    @Query("select i from Incident i where (:severity is null or i.severity = :severity) and (:status is null or i.status = :status)"
         + " and (lower(coalesce(i.title,'')) like :q or lower(coalesce(i.description,'')) like :q or lower(coalesce(i.assignedTo,'')) like :q)")
    Page<Incident> search(@Param("severity") String severity, @Param("status") String status, @Param("q") String q, Pageable pageable);
    long countByStatus(String status);
    @Query("select i.status, count(i) from Incident i group by i.status")
    List<Object[]> countByStatusGroup();
    @Query("select i.severity, count(i) from Incident i group by i.severity")
    List<Object[]> countBySeverityGroup();
}
