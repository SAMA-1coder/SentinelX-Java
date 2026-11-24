package com.sentinelx.controller;

import com.sentinelx.dto.Requests;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.service.RuleService;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Reading is open to any signed-in user; changes are restricted to ADMIN in SecurityConfig. */
@RestController
@RequestMapping("/api/rules")
public class RuleApiController {
    private final RuleService service;

    public RuleApiController(RuleService service) { this.service = service; }

    @GetMapping
    public List<Map<String, Object>> list() { return service.list(); }

    @PostMapping("/{id}/toggle")
    public DetectionRule toggle(@PathVariable Long id, @RequestBody Requests.RuleToggle b) { return service.toggle(id, b.enabled()); }

    @PutMapping("/{id}")
    public DetectionRule update(@PathVariable Long id, @Valid @RequestBody Requests.RuleEdit b) {
        return service.update(id, b.thresholdCount(), b.timeWindowMinutes());
    }
}
