package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.PortalUser;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.PortalUserRepository;
import com.sentinelx.repository.SecurityEventRepository;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithUserDetails;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.annotation.Transactional;

/** Real (non-simulated) login attempts, live alerts, admin response actions and IP blocking. */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class LiveMonitoringTest {
    static final String ATTACKER = "10.20.30.40";
    @Autowired MockMvc mvc;
    @Autowired DetectionRuleRepository rules;
    @Autowired AlertRepository alerts;
    @Autowired SecurityEventRepository events;
    @Autowired PortalUserRepository portalUsers;
    @Autowired PasswordEncoder encoder;

    @BeforeEach
    void setUp() {
        rules.deleteAll();
        DetectionRule r = new DetectionRule();
        r.setRuleName("Brute Force Attempts");
        r.setMitreId("T1110.001");
        r.setThresholdCount(5);
        r.setTimeWindowMinutes(5);
        r.setSeverity("HIGH");
        rules.save(r);
        PortalUser p = new PortalUser();
        p.setUsername("employee1");
        p.setPassword(encoder.encode("Portal-Pass-1"));
        p.setEmail("employee1@example.com");
        portalUsers.save(p);
    }

    static RequestPostProcessor from(String ip) {
        return r -> { r.setRemoteAddr(ip); return r; };
    }

    private void portalLogin(String ip, String password, int times) throws Exception {
        for (int i = 0; i < times; i++) {
            mvc.perform(post("/portal/login").with(csrf()).with(from(ip)).param("username", "employee1").param("password", password));
        }
    }

    private Alert liveBruteForce(String ip) {
        return alerts.findAll().stream().filter(a -> "T1110.001".equals(a.getMitreId()) && ip.equals(a.getSourceIp())).findFirst().orElseThrow();
    }

    @Test
    void failedSentinelxLoginsBecomeLiveEventsAndRaiseALiveAlert() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(post("/login").with(csrf()).with(from(ATTACKER)).param("username", "admin").param("password", "wrong-" + i))
                    .andExpect(redirectedUrl("/login?error"));
        }
        long live = events.findAll().stream().filter(e -> !e.isSimulated() && ATTACKER.equals(e.getSourceIp()) && "FAILED_LOGIN".equals(e.getEventType())).count();
        assertThat(live).isEqualTo(5);
        Alert a = liveBruteForce(ATTACKER);
        assertThat(a.isLive()).isTrue();
        assertThat(a.getEventCount()).isEqualTo(5);
        assertThat(a.getDescription()).startsWith("[LIVE detection]");
    }

    @Test
    void portalLoginWorksAndFailuresAreMonitored() throws Exception {
        mvc.perform(get("/portal")).andExpect(status().isOk());
        mvc.perform(post("/portal/login").with(csrf()).with(from(ATTACKER)).param("username", "employee1").param("password", "Portal-Pass-1"))
                .andExpect(redirectedUrl("/portal/home"));
        assertThat(events.findAll().stream().anyMatch(e -> !e.isSimulated() && "SUCCESSFUL_LOGIN".equals(e.getEventType()))).isTrue();
        portalLogin(ATTACKER, "bad", 4);
        assertThat(alerts.findAll()).isEmpty();
        portalLogin(ATTACKER, "bad", 1);
        assertThat(liveBruteForce(ATTACKER).isLive()).isTrue();
    }

    @Test
    void moreAttemptsGrowTheOpenAlertInsteadOfDuplicating() throws Exception {
        portalLogin(ATTACKER, "bad", 7);
        List<Alert> all = alerts.findAll();
        assertThat(all).hasSize(1);
        assertThat(all.get(0).getEventCount()).isEqualTo(7);
    }

    @Test
    @WithUserDetails("admin")
    void adminBlocksFromTheAlertAndTheIpIsRefused() throws Exception {
        portalLogin(ATTACKER, "bad", 5);
        Alert a = liveBruteForce(ATTACKER);
        mvc.perform(get("/api/alerts/live-pending")).andExpect(jsonPath("$.alerts[0].id").value(a.getId()));
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"BLOCK\",\"minutes\":60}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.responseAction").value("BLOCKED")).andExpect(jsonPath("$.status").value("RESOLVED"));
        mvc.perform(get("/api/alerts/live-pending")).andExpect(jsonPath("$.alerts").isEmpty());
        // the attacker is now refused on the portal and on the SentinelX login form
        mvc.perform(post("/portal/login").with(csrf()).with(from(ATTACKER)).param("username", "employee1").param("password", "Portal-Pass-1"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/login").with(csrf()).with(from(ATTACKER)).param("username", "admin").param("password", "x"))
                .andExpect(redirectedUrl("/login?blocked"));
        assertThat(events.findAll().stream().anyMatch(e -> "UNAUTHORIZED_ACCESS".equals(e.getEventType()) && ATTACKER.equals(e.getSourceIp()))).isTrue();
        // other addresses are not affected
        mvc.perform(post("/portal/login").with(csrf()).with(from("10.1.1.1")).param("username", "employee1").param("password", "Portal-Pass-1"))
                .andExpect(redirectedUrl("/portal/home"));
        // unblock restores access
        String body = mvc.perform(get("/api/blocked-ips")).andExpect(jsonPath("$[0].ipAddress").value(ATTACKER)).andReturn().getResponse().getContentAsString();
        String id = body.replaceAll("(?s).*?\"id\":(\\d+).*", "$1");
        mvc.perform(post("/api/blocked-ips/" + id + "/unblock").with(csrf())).andExpect(status().isOk());
        mvc.perform(post("/portal/login").with(csrf()).with(from(ATTACKER)).param("username", "employee1").param("password", "Portal-Pass-1"))
                .andExpect(redirectedUrl("/portal/home"));
    }

    @Test
    @WithUserDetails("admin")
    void watchComesBackWhenMoreAttemptsArrive() throws Exception {
        portalLogin(ATTACKER, "bad", 5);
        Alert a = liveBruteForce(ATTACKER);
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"WATCH\"}"))
                .andExpect(jsonPath("$.status").value("INVESTIGATING")).andExpect(jsonPath("$.responseAction").value("WATCHING"));
        mvc.perform(get("/api/alerts/live-pending")).andExpect(jsonPath("$.alerts").isEmpty());
        portalLogin(ATTACKER, "bad", 2);
        mvc.perform(get("/api/alerts/live-pending"))
                .andExpect(jsonPath("$.alerts[0].watching").value(true))
                .andExpect(jsonPath("$.alerts[0].newSinceWatch").value(2));
    }

    @Test
    @WithUserDetails("admin")
    void ignoreResolvesTheAlertAndCannotBeRepeated() throws Exception {
        portalLogin(ATTACKER, "bad", 5);
        Alert a = liveBruteForce(ATTACKER);
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"IGNORE\"}"))
                .andExpect(jsonPath("$.status").value("RESOLVED")).andExpect(jsonPath("$.responseAction").value("IGNORED"));
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"BLOCK\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"DANCE\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    @WithUserDetails("analyst")
    void onlyAdminsCanRespondOrManageBlocks() throws Exception {
        portalLogin(ATTACKER, "bad", 5);
        Alert a = liveBruteForce(ATTACKER);
        mvc.perform(post("/api/alerts/" + a.getId() + "/response").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"BLOCK\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/blocked-ips")).andExpect(status().isForbidden());
        mvc.perform(post("/api/blocked-ips").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"ip\":\"1.2.3.4\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/mailbox")).andExpect(status().isForbidden());
    }

    @Test
    @WithUserDetails("admin")
    void manualBlockValidatesTheAddress() throws Exception {
        mvc.perform(post("/api/blocked-ips").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"ip\":\"not an ip\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/blocked-ips").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"ip\":\"192.0.2.55\",\"minutes\":0}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.expiresAt").doesNotExist());
    }
}
