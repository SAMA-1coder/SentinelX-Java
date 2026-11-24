package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.repository.AlertEventRepository;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.SecurityEventRepository;
import com.sentinelx.service.DetectionEngine;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

/** Verifies the four detection rules, deduplication and rule toggling against the persistence layer. */
@SpringBootTest
@Transactional
class DetectionEngineTest {
    @Autowired DetectionEngine engine;
    @Autowired DetectionRuleRepository rules;
    @Autowired SecurityEventRepository events;
    @Autowired AlertRepository alerts;
    @Autowired AlertEventRepository alertEvents;

    @BeforeEach
    void seedRules() {
        alertEvents.deleteAll();
        alerts.deleteAll();
        events.deleteAll();
        rules.deleteAll();
        rule("Brute Force Attempts", "T1110.001", 5, 5, "HIGH");
        rule("Account Compromise", "T1078", 3, 10, "CRITICAL");
        rule("Firewall Blocked Traffic", "T1562.004", 10, 1, "HIGH");
        rule("Suspicious Endpoint Activity", "T1204.002", 3, 5, "HIGH");
    }

    private void rule(String name, String mitre, int threshold, int window, String sev) {
        DetectionRule r = new DetectionRule();
        r.setRuleName(name);
        r.setMitreId(mitre);
        r.setThresholdCount(threshold);
        r.setTimeWindowMinutes(window);
        r.setSeverity(sev);
        r.setEnabled(true);
        rules.save(r);
    }

    private void event(String type, String ip, String user, String country, LocalDateTime at) {
        SecurityEvent e = new SecurityEvent();
        e.setEventType(type);
        e.setSourceIp(ip);
        e.setUsername(user);
        e.setCountry(country);
        e.setSeverity("LOW");
        e.setDescription("test");
        e.setCreatedAt(at);
        events.save(e);
    }

    private void many(int n, String type, String ip) {
        for (int i = 0; i < n; i++) event(type, ip, "u", "US", LocalDateTime.now());
    }

    private DetectionRule byMitre(String mitre) {
        return rules.findAll().stream().filter(x -> mitre.equals(x.getMitreId())).findFirst().orElseThrow();
    }

    @Test
    void r1_fiveFailedLoginsFromSameIpRaiseHighAlert() {
        many(5, "FAILED_LOGIN", "198.51.100.5");
        List<Alert> created = engine.runAll();
        assertThat(created).hasSize(1);
        Alert a = created.get(0);
        assertThat(a.getMitreId()).isEqualTo("T1110.001");
        assertThat(a.getSeverity()).isEqualTo("HIGH");
        assertThat(a.getSourceIp()).isEqualTo("198.51.100.5");
        assertThat(a.getStatus()).isEqualTo("OPEN");
        assertThat(a.getCreatedAt()).isNotNull();
        assertThat(a.getEventCount()).isEqualTo(5);
        assertThat(alertEvents.findByAlertId(a.getId())).hasSize(5);
    }

    @Test
    void r1_fourFailedLoginsDoNotTrigger() {
        many(4, "FAILED_LOGIN", "198.51.100.5");
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void r1_failedLoginsOutsideWindowDoNotTrigger() {
        for (int i = 0; i < 5; i++) event("FAILED_LOGIN", "198.51.100.5", "u", "US", LocalDateTime.now().minusMinutes(30));
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void r1_failedLoginsFromDifferentIpsDoNotTrigger() {
        for (int i = 0; i < 5; i++) event("FAILED_LOGIN", "10.0.0." + i, "u", "US", LocalDateTime.now());
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void r2_threeCountriesForOneUserRaiseCriticalAlert() {
        event("SUCCESSFUL_LOGIN", "1.1.1.1", "alice", "United States", LocalDateTime.now());
        event("SUCCESSFUL_LOGIN", "2.2.2.2", "alice", "Germany", LocalDateTime.now());
        event("SUCCESSFUL_LOGIN", "3.3.3.3", "alice", "Japan", LocalDateTime.now());
        List<Alert> created = engine.runAll();
        assertThat(created).hasSize(1);
        assertThat(created.get(0).getMitreId()).isEqualTo("T1078");
        assertThat(created.get(0).getSeverity()).isEqualTo("CRITICAL");
        assertThat(created.get(0).getUsername()).isEqualTo("alice");
    }

    @Test
    void r2_sameCountryThreeTimesDoesNotTrigger() {
        for (int i = 0; i < 3; i++) event("SUCCESSFUL_LOGIN", "1.1.1.1", "alice", "Germany", LocalDateTime.now());
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void r3_tenFirewallBlocksRaiseHighAlert() {
        many(10, "FIREWALL_BLOCKED", "203.0.113.9");
        List<Alert> created = engine.runAll();
        assertThat(created).hasSize(1);
        assertThat(created.get(0).getMitreId()).isEqualTo("T1562.004");
        assertThat(created.get(0).getSeverity()).isEqualTo("HIGH");
    }

    @Test
    void r3_nineFirewallBlocksDoNotTrigger() {
        many(9, "FIREWALL_BLOCKED", "203.0.113.9");
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void r4_threeEndpointEventsRaiseHighAlert() {
        many(3, "SUSPICIOUS_ENDPOINT_EXECUTION", "192.0.2.77");
        List<Alert> created = engine.runAll();
        assertThat(created).hasSize(1);
        assertThat(created.get(0).getMitreId()).isEqualTo("T1204.002");
        assertThat(created.get(0).getSeverity()).isEqualTo("HIGH");
    }

    @Test
    void duplicateAlertsAreSuppressedWithinWindow() {
        many(5, "FAILED_LOGIN", "198.51.100.5");
        assertThat(engine.runAll()).hasSize(1);
        assertThat(engine.runAll()).isEmpty();
        assertThat(alerts.count()).isEqualTo(1);
    }

    @Test
    void resolvedAlertAllowsANewAlertForSameEntity() {
        many(5, "FAILED_LOGIN", "198.51.100.5");
        Alert first = engine.runAll().get(0);
        first.setStatus("RESOLVED");
        alerts.save(first);
        assertThat(engine.runAll()).hasSize(1);
    }

    @Test
    void disabledRuleDoesNotFire() {
        many(5, "FAILED_LOGIN", "198.51.100.5");
        DetectionRule r = byMitre("T1110.001");
        r.setEnabled(false);
        rules.save(r);
        assertThat(engine.runAll()).isEmpty();
    }

    @Test
    void editedThresholdTakesEffectImmediately() {
        many(3, "FAILED_LOGIN", "198.51.100.5");
        assertThat(engine.runAll()).isEmpty();
        DetectionRule r = byMitre("T1110.001");
        r.setThresholdCount(3);
        rules.save(r);
        assertThat(engine.runAll()).hasSize(1);
    }

    @Test
    void firingUpdatesRuleLastTriggered() {
        many(3, "SUSPICIOUS_ENDPOINT_EXECUTION", "192.0.2.77");
        engine.runAll();
        assertThat(byMitre("T1204.002").getLastTriggeredAt()).isNotNull();
    }
}
