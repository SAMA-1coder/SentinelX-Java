package com.sentinelx.controller;

import com.sentinelx.dto.PageResponse;
import com.sentinelx.dto.Requests;
import com.sentinelx.entity.Alert;
import com.sentinelx.entity.AlertNote;
import com.sentinelx.service.AlertService;
import com.sentinelx.service.LiveMonitorService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/alerts")
public class AlertApiController {
    private final AlertService service;

    public AlertApiController(AlertService service) { this.service = service; }

    @GetMapping
    public PageResponse<Alert> list(@RequestParam(required = false) String severity,
                                    @RequestParam(required = false) String status,
                                    @RequestParam(required = false) String q,
                                    @RequestParam(defaultValue = "0") int page,
                                    @RequestParam(defaultValue = "15") int size) {
        return PageResponse.of(service.search(severity, status, q, page, size));
    }

    /** Live alerts waiting for an admin decision (polled by the admin popup). */
    @GetMapping("/live-pending")
    public Map<String, Object> livePending(HttpServletRequest req) { return service.pendingLive(LiveMonitorService.clientIp(req)); }

    @GetMapping("/{id}")
    public Map<String, Object> details(@PathVariable Long id) { return service.details(id); }

    /** ADMIN only (enforced in SecurityConfig): ignore, block the source IP, or watch for more attempts. */
    @PostMapping("/{id}/response")
    public Alert respond(@PathVariable Long id, @Valid @RequestBody Requests.Respond body) {
        return service.respond(id, body.action(), body.minutes());
    }

    @PostMapping("/{id}/status")
    public Alert status(@PathVariable Long id, @Valid @RequestBody Requests.Status body) {
        return service.changeStatus(id, body.status());
    }

    @PostMapping("/{id}/notes")
    public AlertNote note(@PathVariable Long id, @Valid @RequestBody Requests.Note body) {
        return service.addNote(id, body.note());
    }
}
