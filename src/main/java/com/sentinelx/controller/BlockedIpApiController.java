package com.sentinelx.controller;

import com.sentinelx.dto.Requests;
import com.sentinelx.entity.BlockedIp;
import com.sentinelx.service.BlockedIpService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Active IP blocks. Every endpoint is ADMIN-only (SecurityConfig). */
@RestController
@RequestMapping("/api/blocked-ips")
public class BlockedIpApiController {
    private final BlockedIpService service;

    public BlockedIpApiController(BlockedIpService service) { this.service = service; }

    @GetMapping
    public List<BlockedIp> list() { return service.active(); }

    @PostMapping
    public BlockedIp block(@Valid @RequestBody Requests.BlockIp body) {
        return service.block(body.ip(), body.minutes(), body.reason() == null || body.reason().isBlank() ? "Blocked manually by administrator" : body.reason(), null);
    }

    @PostMapping("/{id}/unblock")
    public BlockedIp unblock(@PathVariable Long id) { return service.unblock(id); }
}
