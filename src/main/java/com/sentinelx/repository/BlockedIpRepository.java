package com.sentinelx.repository;

import com.sentinelx.entity.*;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.data.jpa.repository.*;

public interface BlockedIpRepository extends JpaRepository<BlockedIp, Long> {
    List<BlockedIp> findByIpAddressAndActiveTrue(String ipAddress);
    List<BlockedIp> findByActiveTrueOrderByCreatedAtDesc();
}
