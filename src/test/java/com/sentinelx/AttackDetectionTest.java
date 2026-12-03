package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.SecurityEventRepository;
import com.sentinelx.service.AttackSignatures;
import com.sentinelx.service.BlockedIpService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.annotation.Transactional;

/** Live detection of SQL injection, XSS, password spraying and sensitive path scanning on our own pages. */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class AttackDetectionTest {
    static final String ATTACKER = "10.99.0.7";
    @Autowired MockMvc mvc;
    @Autowired DetectionRuleRepository rules;
    @Autowired AlertRepository alerts;
    @Autowired SecurityEventRepository events;
    @Autowired BlockedIpService blocks;

    @BeforeEach
    void seed() {
        rules.deleteAll();
        rule("SQL Injection Attempt", "T1190", 1, 5, "CRITICAL");
        rule("Script Injection (XSS) Attempt", "T1059.007", 1, 5, "HIGH");
        rule("Password Spraying", "T1110.003", 4, 5, "HIGH");
        rule("Sensitive Path Scanning", "T1595.003", 3, 2, "HIGH");
    }

    private void rule(String name, String mitre, int threshold, int window, String severity) {
        DetectionRule r = new DetectionRule();
        r.setRuleName(name);
        r.setMitreId(mitre);
        r.setThresholdCount(threshold);
        r.setTimeWindowMinutes(window);
        r.setSeverity(severity);
        rules.save(r);
    }

    static RequestPostProcessor from(String ip) {
        return r -> { r.setRemoteAddr(ip); return r; };
    }

    private void portalLogin(String username, String password) throws Exception {
        mvc.perform(post("/portal/login").with(csrf()).with(from(ATTACKER)).param("username", username).param("password", password))
                .andExpect(redirectedUrl("/portal?error"));
    }

    private Alert alert(String mitre) {
        return alerts.findAll().stream().filter(a -> mitre.equals(a.getMitreId()) && ATTACKER.equals(a.getSourceIp())).findFirst().orElse(null);
    }

    @Test
    void signaturesRecogniseCommonPayloads() {
        for (String p : new String[]{"' OR '1'='1", "’ OR ’1’=’1", "admin'--", "x' or 1=1", "1 UNION SELECT password FROM users",
                "a'; DROP TABLE users", "sleep(5)"}) {
            assertThat(AttackSignatures.isSqlInjection(p)).as(p).isTrue();
        }
        for (String p : new String[]{"<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "<svg/onload=alert(1)>"}) {
            assertThat(AttackSignatures.isXss(p)).as(p).isTrue();
        }
    }

    @Test
    void normalInputIsNotFlagged() {
        for (String p : new String[]{"employee", "O'Brien", "anne-marie", "user.name@example.com", "rock and roll", "select", "union station", "script writer", "a<b"}) {
            assertThat(AttackSignatures.isSqlInjection(p)).as(p).isFalse();
            assertThat(AttackSignatures.isXss(p)).as(p).isFalse();
        }
        assertThat(AttackSignatures.probedPath("/portal")).isEmpty();
        assertThat(AttackSignatures.probedPath("/dashboard")).isEmpty();
        assertThat(AttackSignatures.probedPath("/favicon.ico")).isEmpty();
        assertThat(AttackSignatures.probedPath("/portal/Admin/")).contains("/admin");
    }

    @Test
    void sqlInjectionOnThePortalRaisesALiveAlertAndLoginStillFails() throws Exception {
        portalLogin("' OR '1'='1", "anything");
        Alert a = alert("T1190");
        assertThat(a).isNotNull();
        assertThat(a.isLive()).isTrue();
        assertThat(a.getSeverity()).isEqualTo("CRITICAL");
        assertThat(events.findAll()).anyMatch(e -> "SQL_INJECTION_ATTEMPT".equals(e.getEventType()) && !e.isSimulated()
                && e.getDescription().contains("username"));
    }

    @Test
    void passwordsAreNeverInspectedOrStored() throws Exception {
        portalLogin("employee", "' OR '1'='1 <script>secret-pass</script>");
        assertThat(alert("T1190")).isNull();
        assertThat(alert("T1059.007")).isNull();
        assertThat(events.findAll()).noneMatch(e -> e.getDescription().contains("secret-pass"));
    }

    @Test
    void scriptInjectionOnTheSentinelxLoginRaisesAlert() throws Exception {
        mvc.perform(post("/login").with(csrf()).with(from(ATTACKER)).param("username", "<script>alert(1)</script>").param("password", "x"))
                .andExpect(redirectedUrl("/login?error"));
        assertThat(alert("T1059.007")).isNotNull();
    }

    @Test
    void passwordSprayingNeedsDifferentUsernames() throws Exception {
        for (int i = 0; i < 6; i++) portalLogin("employee", "bad" + i);
        assertThat(alert("T1110.003")).isNull();
        for (String u : new String[]{"admin", "root", "hr"}) portalLogin(u, "Winter2026");
        Alert a = alert("T1110.003");
        assertThat(a).isNotNull();
        assertThat(a.getDescription()).contains("4 different usernames");
    }

    @Test
    void scanningSensitivePathsRaisesAlertAndReturns404() throws Exception {
        mvc.perform(get("/.env").with(from(ATTACKER))).andExpect(status().isNotFound());
        mvc.perform(get("/wp-admin").with(from(ATTACKER))).andExpect(status().isNotFound());
        assertThat(alert("T1595.003")).isNull();
        mvc.perform(get("/portal/backup.zip").with(from(ATTACKER))).andExpect(status().isNotFound());
        Alert a = alert("T1595.003");
        assertThat(a).isNotNull();
        assertThat(a.getEventCount()).isEqualTo(3);
    }

    @Test
    void blockedAttackerIsRefusedOnProbePathsToo() throws Exception {
        blocks.block(ATTACKER, 15, "test", null);
        mvc.perform(get("/.env").with(from(ATTACKER))).andExpect(status().isForbidden());
        mvc.perform(get("/portal").with(from(ATTACKER))).andExpect(status().isForbidden());
    }
}
