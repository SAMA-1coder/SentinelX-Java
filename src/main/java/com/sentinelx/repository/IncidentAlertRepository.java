package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface IncidentAlertRepository extends JpaRepository<IncidentAlert, IncidentAlert.Key> {
    List<IncidentAlert> findByIncidentId(Long incidentId);
    List<IncidentAlert> findByAlertId(Long alertId);
    boolean existsByIncidentIdAndAlertId(Long incidentId, Long alertId);
}
