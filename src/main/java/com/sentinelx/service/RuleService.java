package com.sentinelx.service;

import com.sentinelx.entity.DetectionRule;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RuleService {
    private final DetectionRuleRepository rules;
    private final AlertRepository alerts;
    private final AuditService audit;

    public RuleService(DetectionRuleRepository rules, AlertRepository alerts, AuditService audit) {
        this.rules = rules;
        this.alerts = alerts;
        this.audit = audit;
    }

    public List<Map<String, Object>> list() {
        return rules.findAllByOrderByIdAsc().stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("rule", r);
            m.put("alertCount", alerts.countByRuleId(r.getId()));
            return m;
        }).toList();
    }

    public DetectionRule get(Long id) {
        return rules.findById(id).orElseThrow(() -> new NotFoundException("Rule " + id + " not found"));
    }

    @Transactional
    public DetectionRule toggle(Long id, boolean enabled) {
        DetectionRule r = get(id);
        r.setEnabled(enabled);
        r.setUpdatedAt(LocalDateTime.now());
        r = rules.save(r);
        audit.log("RULE_TOGGLED", "Rule " + r.getMitreId() + " " + (enabled ? "enabled" : "disabled"));
        return r;
    }

    @Transactional
    public DetectionRule update(Long id, Integer threshold, Integer windowMinutes) {
        if (threshold == null || threshold < 1 || threshold > 1000) throw new BadRequestException("Threshold must be between 1 and 1000");
        if (windowMinutes == null || windowMinutes < 1 || windowMinutes > 1440) throw new BadRequestException("Window must be between 1 and 1440 minutes");
        DetectionRule r = get(id);
        String before = r.getThresholdCount() + "/" + r.getTimeWindowMinutes() + "min";
        r.setThresholdCount(threshold);
        r.setTimeWindowMinutes(windowMinutes);
        r.setUpdatedAt(LocalDateTime.now());
        r = rules.save(r);
        audit.log("RULE_UPDATED", "Rule " + r.getMitreId() + " " + before + " -> " + threshold + "/" + windowMinutes + "min");
        return r;
    }
}
