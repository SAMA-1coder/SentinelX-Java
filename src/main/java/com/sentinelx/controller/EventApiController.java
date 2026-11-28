package com.sentinelx.controller;

import com.sentinelx.dto.PageResponse;
import com.sentinelx.dto.Requests;
import com.sentinelx.entity.Constants;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.service.EventService;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/events")
public class EventApiController {
    private final EventService service;

    public EventApiController(EventService service) { this.service = service; }

    @GetMapping
    public PageResponse<SecurityEvent> list(@RequestParam(required = false) String type,
                                            @RequestParam(required = false) String severity,
                                            @RequestParam(required = false) String ip,
                                            @RequestParam(required = false) String q,
                                            @RequestParam(defaultValue = "0") int page,
                                            @RequestParam(defaultValue = "15") int size,
                                            @RequestParam(defaultValue = "createdAt") String sort,
                                            @RequestParam(defaultValue = "desc") String dir) {
        return PageResponse.of(service.search(type, severity, ip, q, page, size, sort, "asc".equalsIgnoreCase(dir)));
    }

    @GetMapping("/{id}")
    public SecurityEvent get(@PathVariable Long id) { return service.get(id); }

    @GetMapping("/meta")
    public Map<String, Object> meta() {
        return Map.of("types", Constants.ALL_EVENT_TYPES, "severities", Constants.SEVERITIES, "scenarios", EventService.SCENARIOS);
    }

    @PostMapping("/generate")
    public Map<String, Object> generate(@RequestBody(required = false) Requests.Generate body) {
        return service.generate(body == null ? null : body.scenario());
    }
}
