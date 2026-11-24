package com.sentinelx.controller;

import com.sentinelx.service.CsvExportService;
import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/export")
public class ExportController {
    private final CsvExportService csv;

    public ExportController(CsvExportService csv) { this.csv = csv; }

    private static ResponseEntity<byte[]> file(String name, String body) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(body.getBytes(StandardCharsets.UTF_8));
    }

    @GetMapping("/events.csv")
    public ResponseEntity<byte[]> events() { return file("sentinelx-events.csv", csv.events()); }

    @GetMapping("/alerts.csv")
    public ResponseEntity<byte[]> alerts() { return file("sentinelx-alerts.csv", csv.alerts()); }

    @GetMapping("/incidents.csv")
    public ResponseEntity<byte[]> incidents() { return file("sentinelx-incidents.csv", csv.incidents()); }

    @GetMapping("/audit.csv")
    public ResponseEntity<byte[]> audit() { return file("sentinelx-audit.csv", csv.audit()); }
}
