package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.Incident;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.AuditLogRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.service.AlertService;
import com.sentinelx.service.BadRequestException;
import com.sentinelx.service.CsvExportService;
import com.sentinelx.service.EventService;
import com.sentinelx.service.IncidentService;
import com.sentinelx.service.NotFoundException;
import com.sentinelx.service.RuleService;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

/** Alert lifecycle, incident workflow, rule validation, simulated generation and CSV escaping. */
@SpringBootTest
@Transactional
class WorkflowServiceTest {
    @Autowired AlertService alertService;
    @Autowired IncidentService incidentService;
    @Autowired RuleService ruleService;
    @Autowired EventService eventService;
    @Autowired AlertRepository alerts;
    @Autowired DetectionRuleRepository rules;
    @Autowired AuditLogRepository audit;

    Alert alert;

    @BeforeEach
    void setUp() {
        alert = new Alert();
        alert.setTitle("Test alert");
        alert.setSeverity("HIGH");
        alert.setMitreId("T1110.001");
        alert.setSourceIp("198.51.100.5");
        alert = alerts.save(alert);
    }

    private long auditCount(String action) {
        return audit.findAll().stream().filter(a -> action.equals(a.getAction())).count();
    }

    @Test
    void alertLifecycleAcknowledgeInvestigateResolveReopen() {
        assertThat(alertService.changeStatus(alert.getId(), "ACKNOWLEDGED").getAcknowledgedAt()).isNotNull();
        assertThat(alertService.changeStatus(alert.getId(), "INVESTIGATING").getStatus()).isEqualTo("INVESTIGATING");
        Alert resolved = alertService.changeStatus(alert.getId(), "RESOLVED");
        assertThat(resolved.getResolvedAt()).isNotNull();
        Alert reopened = alertService.changeStatus(alert.getId(), "OPEN");
        assertThat(reopened.getStatus()).isEqualTo("OPEN");
        assertThat(reopened.getResolvedAt()).isNull();
    }

    @Test
    void everyStatusChangeIsAudited() {
        long ack = auditCount("ALERT_ACKNOWLEDGED"), res = auditCount("ALERT_RESOLVED"), inv = auditCount("ALERT_STATUS_CHANGED");
        alertService.changeStatus(alert.getId(), "ACKNOWLEDGED");
        alertService.changeStatus(alert.getId(), "INVESTIGATING");
        alertService.changeStatus(alert.getId(), "RESOLVED");
        assertThat(auditCount("ALERT_ACKNOWLEDGED")).isEqualTo(ack + 1);
        assertThat(auditCount("ALERT_STATUS_CHANGED")).isEqualTo(inv + 1);
        assertThat(auditCount("ALERT_RESOLVED")).isEqualTo(res + 1);
    }

    @Test
    void invalidTransitionsAreRejected() {
        assertThatThrownBy(() -> alertService.changeStatus(alert.getId(), "OPEN")).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> alertService.changeStatus(alert.getId(), "BOGUS")).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> alertService.changeStatus(99999L, "ACKNOWLEDGED")).isInstanceOf(NotFoundException.class);
    }

    @Test
    void alertNotesAreSavedAndEmptyNotesRejected() {
        alertService.addNote(alert.getId(), "Looks like a scan");
        assertThat(alertService.details(alert.getId()).get("notes")).asList().hasSize(1);
        assertThatThrownBy(() -> alertService.addNote(alert.getId(), "  ")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void incidentCreateLinkAssignResolveReopen() {
        Incident i = incidentService.create("Brute force on VPN", "desc", "high", alert.getId());
        assertThat(i.getStatus()).isEqualTo("OPEN");
        assertThat(i.getSeverity()).isEqualTo("HIGH");
        assertThat(incidentService.details(i.getId()).get("alerts")).asList().hasSize(1);

        assertThat(incidentService.assign(i.getId(), "analyst").getAssignedTo()).isEqualTo("analyst");
        assertThat(incidentService.update(i.getId(), "updated", "CRITICAL", null).getSeverity()).isEqualTo("CRITICAL");
        incidentService.addNote(i.getId(), "Escalated");
        assertThat(incidentService.details(i.getId()).get("notes")).asList().hasSize(1);

        Incident resolved = incidentService.update(i.getId(), null, null, "RESOLVED");
        assertThat(resolved.getResolvedAt()).isNotNull();
        assertThat(incidentService.update(i.getId(), null, null, "OPEN").getResolvedAt()).isNull();
        assertThat(auditCount("INCIDENT_CREATED")).isGreaterThanOrEqualTo(1);
        assertThat(auditCount("INCIDENT_ASSIGNED")).isGreaterThanOrEqualTo(1);
        assertThat(auditCount("INCIDENT_RESOLVED")).isGreaterThanOrEqualTo(1);
    }

    @Test
    void incidentValidation() {
        assertThatThrownBy(() -> incidentService.create(" ", "d", "HIGH", null)).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> incidentService.create("T", "d", "EXTREME", null)).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> incidentService.assign(1L, "nobody-here")).isInstanceOf(NotFoundException.class);
        Incident i = incidentService.create("T", "d", "LOW", alert.getId());
        assertThatThrownBy(() -> incidentService.linkAlert(i.getId(), alert.getId())).isInstanceOf(BadRequestException.class);
    }

    @Test
    void ruleToggleAndValidation() {
        DetectionRule r = new DetectionRule();
        r.setRuleName("R");
        r.setMitreId("T0000");
        r.setThresholdCount(5);
        r.setTimeWindowMinutes(5);
        r = rules.save(r);
        assertThat(ruleService.toggle(r.getId(), false).isEnabled()).isFalse();
        assertThat(ruleService.update(r.getId(), 7, 9).getThresholdCount()).isEqualTo(7);
        Long id = r.getId();
        assertThatThrownBy(() -> ruleService.update(id, 0, 5)).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> ruleService.update(id, 5, 5000)).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> ruleService.update(id, null, 5)).isInstanceOf(BadRequestException.class);
        assertThat(auditCount("RULE_TOGGLED")).isGreaterThanOrEqualTo(1);
        assertThat(auditCount("RULE_UPDATED")).isGreaterThanOrEqualTo(1);
    }

    @Test
    void generatedEventsAreSavedLabelledSimulatedAndAudited() {
        Map<String, Object> r = eventService.generate("RANDOM");
        assertThat(r.get("eventsCreated")).isEqualTo(12);
        var page = eventService.search(null, null, null, null, 0, 50, "createdAt", false);
        assertThat(page.getContent()).isNotEmpty().allMatch(e -> e.isSimulated() && e.getDescription().startsWith("[SIMULATED]"));
        assertThat(auditCount("EVENTS_GENERATED")).isGreaterThanOrEqualTo(1);
        assertThatThrownBy(() -> eventService.generate("NOPE")).isInstanceOf(BadRequestException.class);
    }

    @Test
    void bruteForceScenarioTriggersAlertWhenRuleExists() {
        DetectionRule r = new DetectionRule();
        r.setRuleName("Brute Force Attempts");
        r.setMitreId("T1110.001");
        r.setThresholdCount(5);
        r.setTimeWindowMinutes(5);
        r.setSeverity("HIGH");
        rules.save(r);
        assertThat(eventService.generate("BRUTE_FORCE").get("alertsCreated")).isEqualTo(1);
    }

    @Test
    void eventSearchFiltersByTypeAndIp() {
        eventService.generate("FIREWALL_FLOOD");
        var byType = eventService.search("FIREWALL_BLOCKED", null, null, "", 0, 50, "createdAt", false);
        assertThat(byType.getTotalElements()).isGreaterThanOrEqualTo(11);
        String ip = byType.getContent().get(0).getSourceIp();
        assertThat(eventService.search(null, null, ip, "", 0, 50, "createdAt", false).getContent()).allMatch(e -> ip.equals(e.getSourceIp()));
        assertThat(eventService.search("FAILED_LOGIN", null, null, "", 0, 50, "createdAt", false).getContent()).isEmpty();
    }

    @Test
    void csvEscaping() {
        assertThat(CsvExportService.esc("plain")).isEqualTo("plain");
        assertThat(CsvExportService.esc("a,b")).isEqualTo("\"a,b\"");
        assertThat(CsvExportService.esc("say \"hi\"")).isEqualTo("\"say \"\"hi\"\"\"");
        assertThat(CsvExportService.esc("line1\nline2")).isEqualTo("\"line1\nline2\"");
        assertThat(CsvExportService.esc(null)).isEmpty();
        assertThat(CsvExportService.esc("=HYPERLINK(\"x\")")).startsWith("\"'=");
    }
}
