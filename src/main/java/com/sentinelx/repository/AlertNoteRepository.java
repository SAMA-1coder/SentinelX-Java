package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AlertNoteRepository extends JpaRepository<AlertNote, Long> {
    List<AlertNote> findByAlertIdOrderByCreatedAtAsc(Long alertId);
}
