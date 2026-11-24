package com.sentinelx.controller;

import com.sentinelx.dto.PageResponse;
import com.sentinelx.dto.Requests;
import com.sentinelx.entity.Incident;
import com.sentinelx.entity.IncidentNote;
import com.sentinelx.entity.User;
import com.sentinelx.repository.UserRepository;
import com.sentinelx.service.IncidentService;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/incidents")
public class IncidentApiController {
    private final IncidentService service;
    private final UserRepository users;

    public IncidentApiController(IncidentService service, UserRepository users) {
        this.service = service;
        this.users = users;
    }

    @GetMapping
    public PageResponse<Incident> list(@RequestParam(required = false) String severity,
                                       @RequestParam(required = false) String status,
                                       @RequestParam(required = false) String q,
                                       @RequestParam(defaultValue = "0") int page,
                                       @RequestParam(defaultValue = "15") int size) {
        return PageResponse.of(service.search(severity, status, q, page, size));
    }

    @GetMapping("/analysts")
    public List<String> analysts() { return users.findByEnabledTrueOrderByUsernameAsc().stream().map(User::getUsername).toList(); }

    @GetMapping("/{id}")
    public Map<String, Object> details(@PathVariable Long id) { return service.details(id); }

    @PostMapping
    public Incident create(@Valid @RequestBody Requests.IncidentCreate b) {
        return service.create(b.title(), b.description(), b.severity(), b.alertId());
    }

    @PutMapping("/{id}")
    public Incident update(@PathVariable Long id, @Valid @RequestBody Requests.IncidentUpdate b) {
        return service.update(id, b.description(), b.severity(), b.status());
    }

    @PostMapping("/{id}/assign")
    public Incident assign(@PathVariable Long id, @RequestBody Requests.Assign b) { return service.assign(id, b.assignee()); }

    @PostMapping("/{id}/notes")
    public IncidentNote note(@PathVariable Long id, @Valid @RequestBody Requests.Note b) { return service.addNote(id, b.note()); }

    @PostMapping("/{id}/alerts")
    public Map<String, Object> link(@PathVariable Long id, @Valid @RequestBody Requests.LinkAlert b) {
        service.linkAlert(id, b.alertId());
        return service.details(id);
    }
}
