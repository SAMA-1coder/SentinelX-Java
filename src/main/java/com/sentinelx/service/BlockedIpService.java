package com.sentinelx.service;

import com.sentinelx.entity.BlockedIp;
import com.sentinelx.repository.BlockedIpRepository;
import java.time.LocalDateTime;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** IP blocking decided by administrators. Blocks can expire or be permanent. */
@Service
public class BlockedIpService {
    private static final Pattern IP = Pattern.compile("^[0-9A-Fa-f:.]{2,64}$");
    private final BlockedIpRepository repo;
    private final AuditService audit;

    public BlockedIpService(BlockedIpRepository repo, AuditService audit) {
        this.repo = repo;
        this.audit = audit;
    }

    public boolean isBlocked(String ip) {
        if (ip == null) return false;
        LocalDateTime now = LocalDateTime.now();
        return repo.findByIpAddressAndActiveTrue(ip).stream().anyMatch(b -> b.isInForce(now));
    }

    public List<BlockedIp> active() {
        LocalDateTime now = LocalDateTime.now();
        return repo.findByActiveTrueOrderByCreatedAtDesc().stream().filter(b -> b.isInForce(now)).toList();
    }

    /** minutes null or 0 = permanent. */
    @Transactional
    public BlockedIp block(String ip, Integer minutes, String reason, Long alertId) {
        String addr = ip == null ? "" : ip.trim();
        if (!IP.matcher(addr).matches()) throw new BadRequestException("Not a valid IP address: " + ip);
        if (minutes != null && (minutes < 0 || minutes > 525600)) throw new BadRequestException("Block duration must be between 1 minute and 1 year, or permanent");
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime until = (minutes == null || minutes == 0) ? null : now.plusMinutes(minutes);
        BlockedIp b = repo.findByIpAddressAndActiveTrue(addr).stream().filter(x -> x.isInForce(now)).findFirst().orElseGet(BlockedIp::new);
        b.setIpAddress(addr);
        b.setActive(true);
        b.setExpiresAt(until);
        b.setReason(reason == null ? "Blocked by administrator" : (reason.length() > 250 ? reason.substring(0, 250) : reason));
        b.setBlockedBy(AuditService.currentUsername());
        b.setAlertId(alertId);
        b = repo.save(b);
        audit.log("IP_BLOCKED", "Blocked " + addr + (until == null ? " permanently" : " until " + until.withNano(0)) + (alertId != null ? " (alert #" + alertId + ")" : ""));
        return b;
    }

    @Transactional
    public BlockedIp unblock(Long id) {
        BlockedIp b = repo.findById(id).orElseThrow(() -> new NotFoundException("Block " + id + " not found"));
        if (!b.isActive()) throw new BadRequestException("This IP is already unblocked");
        b.setActive(false);
        b.setUnblockedBy(AuditService.currentUsername());
        b.setUnblockedAt(LocalDateTime.now());
        b = repo.save(b);
        audit.log("IP_UNBLOCKED", "Unblocked " + b.getIpAddress());
        return b;
    }
}
