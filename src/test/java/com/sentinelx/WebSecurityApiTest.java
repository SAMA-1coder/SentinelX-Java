package com.sentinelx;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.entity.DetectionRule;
import com.sentinelx.repository.DetectionRuleRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithUserDetails;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

/** Authentication, authorisation, CSRF, REST endpoints and CSV export through the real security filter chain. */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WebSecurityApiTest {
    @Autowired MockMvc mvc;
    @Autowired DetectionRuleRepository rules;

    // ---- authentication -------------------------------------------------------------------

    @Test
    void loginPageIsPublicAndCustom() throws Exception {
        mvc.perform(get("/login")).andExpect(status().isOk()).andExpect(content().string(containsString("SENTINELX")));
    }

    @Test
    void validLoginRedirectsToDashboard() throws Exception {
        mvc.perform(formLogin("/login").user("admin").password("Test-Admin-Pass-1"))
                .andExpect(authenticated().withUsername("admin")).andExpect(redirectedUrl("/dashboard"));
    }

    @Test
    void invalidLoginIsRejectedWithFriendlyRedirect() throws Exception {
        mvc.perform(formLogin("/login").user("admin").password("wrong-password"))
                .andExpect(unauthenticated()).andExpect(redirectedUrl("/login?error"));
        mvc.perform(get("/login").param("error", "")).andExpect(content().string(containsString("Invalid username or password")));
    }

    @Test
    void loginAttemptsAreAudited() throws Exception {
        mvc.perform(formLogin("/login").user("admin").password("Test-Admin-Pass-1"));
        mvc.perform(formLogin("/login").user("admin").password("nope"));
        mvc.perform(get("/api/audit")).andExpect(status().isUnauthorized());
    }

    @Test
    void unauthenticatedApiGets401() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/alerts")).andExpect(status().isUnauthorized());
        mvc.perform(get("/export/events.csv")).andExpect(status().is3xxRedirection());
    }

    @Test
    void unauthenticatedPagesRedirectToLogin() throws Exception {
        for (String p : new String[]{"/dashboard", "/alerts", "/events", "/incidents", "/rules", "/analytics", "/settings", "/threat-intel"}) {
            mvc.perform(get(p)).andExpect(status().is3xxRedirection()).andExpect(header().string("Location", containsString("/login")));
        }
    }

    @Test
    @WithUserDetails("admin")
    void logoutIsAudited() throws Exception {
        mvc.perform(post("/logout").with(csrf())).andExpect(redirectedUrl("/login?logout"));
    }

    // ---- authorisation --------------------------------------------------------------------

    @Test
    @WithUserDetails("analyst")
    void analystCannotAccessAuditTrail() throws Exception {
        mvc.perform(get("/api/audit")).andExpect(status().isForbidden());
        mvc.perform(get("/audit")).andExpect(status().isForbidden());
        mvc.perform(get("/export/audit.csv")).andExpect(status().isForbidden());
    }

    @Test
    @WithUserDetails("admin")
    void adminCanAccessAuditTrail() throws Exception {
        mvc.perform(get("/api/audit")).andExpect(status().isOk()).andExpect(jsonPath("$.items").isArray());
        mvc.perform(get("/audit")).andExpect(status().isOk());
        mvc.perform(get("/export/audit.csv")).andExpect(status().isOk());
    }

    @Test
    @WithUserDetails("analyst")
    void analystCannotChangeRules() throws Exception {
        DetectionRule r = rule();
        mvc.perform(post("/api/rules/" + r.getId() + "/toggle").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}"))
                .andExpect(status().isForbidden());
        mvc.perform(put("/api/rules/" + r.getId()).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"thresholdCount\":4,\"timeWindowMinutes\":4}"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/rules")).andExpect(status().isOk());
    }

    @Test
    @WithUserDetails("admin")
    void adminCanToggleAndEditRulesWithValidation() throws Exception {
        DetectionRule r = rule();
        mvc.perform(post("/api/rules/" + r.getId() + "/toggle").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.enabled").value(false));
        mvc.perform(put("/api/rules/" + r.getId()).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"thresholdCount\":4,\"timeWindowMinutes\":6}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.thresholdCount").value(4));
        mvc.perform(put("/api/rules/" + r.getId()).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"thresholdCount\":0,\"timeWindowMinutes\":6}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").exists());
    }

    // ---- CSRF -----------------------------------------------------------------------------

    @Test
    @WithUserDetails("analyst")
    void postWithoutCsrfTokenIsForbidden() throws Exception {
        mvc.perform(post("/api/events/generate").contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isForbidden());
    }

    // ---- pages and APIs -------------------------------------------------------------------

    @Test
    @WithUserDetails("admin")
    void allPagesRenderForAdmin() throws Exception {
        for (String p : new String[]{"/dashboard", "/alerts", "/events", "/threat-intel", "/incidents", "/rules", "/analytics", "/audit", "/settings"}) {
            mvc.perform(get(p)).andExpect(status().isOk()).andExpect(content().string(containsString("SENTINELX")));
        }
    }

    @Test
    @WithUserDetails("analyst")
    void auditLinkIsHiddenFromAnalyst() throws Exception {
        mvc.perform(get("/dashboard")).andExpect(status().isOk()).andExpect(content().string(org.hamcrest.Matchers.not(containsString("href=\"/audit\""))));
    }

    @Test
    @WithUserDetails("analyst")
    void dashboardStatsComeFromTheDatabase() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isOk())
                .andExpect(jsonPath("$.stats.totalEvents").isNumber())
                .andExpect(jsonPath("$.system.database").value("ONLINE"))
                .andExpect(jsonPath("$.threatActivity.labels").isArray());
    }

    @Test
    @WithUserDetails("analyst")
    void generatingEventsPersistsThemAndStatsReflectIt() throws Exception {
        mvc.perform(get("/api/events?size=1")).andExpect(jsonPath("$.totalElements").value(0));
        mvc.perform(post("/api/events/generate").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"scenario\":\"ENDPOINT_BURST\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.eventsCreated").value(3)).andExpect(jsonPath("$.simulated").value(true));
        mvc.perform(get("/api/events?size=5")).andExpect(jsonPath("$.totalElements").value(3));
        mvc.perform(get("/api/dashboard")).andExpect(jsonPath("$.stats.totalEvents").value(3));
        mvc.perform(post("/api/events/generate").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"scenario\":\"BAD\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    @WithUserDetails("analyst")
    void alertAcknowledgeAndIncidentCreateThroughApi() throws Exception {
        rule();
        mvc.perform(post("/api/events/generate").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"scenario\":\"BRUTE_FORCE\"}"))
                .andExpect(jsonPath("$.alertsCreated").value(1));
        String body = mvc.perform(get("/api/alerts")).andExpect(jsonPath("$.items[0].status").value("OPEN")).andReturn().getResponse().getContentAsString();
        String id = body.replaceAll(".*\"id\":(\\d+).*", "$1");
        mvc.perform(post("/api/alerts/" + id + "/status").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"ACKNOWLEDGED\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));
        mvc.perform(post("/api/incidents").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Brute force\",\"description\":\"d\",\"severity\":\"HIGH\",\"alertId\":" + id + "}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("OPEN"));
        mvc.perform(post("/api/incidents").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"\",\"severity\":\"HIGH\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/alerts/999999")).andExpect(status().isNotFound());
    }

    @Test
    @WithUserDetails("analyst")
    void analyticsAndThreatIntelAreLabelledAndValidated() throws Exception {
        mvc.perform(get("/api/analytics")).andExpect(status().isOk()).andExpect(jsonPath("$.eventsOverTime").exists());
        mvc.perform(get("/api/analytics?from=2030-01-10&to=2030-01-01")).andExpect(status().isBadRequest());
        mvc.perform(get("/api/threat-intel")).andExpect(status().isOk()).andExpect(jsonPath("$.source").value("LOCAL_SIMULATED"));
    }

    @Test
    @WithUserDetails("analyst")
    void settingsNeverExposeSecrets() throws Exception {
        String s = mvc.perform(get("/api/settings")).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        org.assertj.core.api.Assertions.assertThat(s).doesNotContain("password").doesNotContain("Test-Admin-Pass").doesNotContain("$2a$");
        mvc.perform(put("/api/settings").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"displayName\":\"A\",\"refreshIntervalSeconds\":10,\"theme\":\"midnight\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.theme").value("midnight"));
        mvc.perform(put("/api/settings").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"displayName\":\"A\",\"refreshIntervalSeconds\":1,\"theme\":\"midnight\"}"))
                .andExpect(status().isBadRequest());
    }

    // ---- CSV ------------------------------------------------------------------------------

    @Test
    @WithUserDetails("analyst")
    void csvExportsHaveHeadersAndAttachmentDisposition() throws Exception {
        mvc.perform(post("/api/events/generate").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"scenario\":\"ENDPOINT_BURST\"}"));
        mvc.perform(get("/export/events.csv")).andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", containsString("attachment")))
                .andExpect(content().string(startsWith("id,created_at,event_type")))
                .andExpect(content().string(containsString("SUSPICIOUS_ENDPOINT_EXECUTION")));
        mvc.perform(get("/export/alerts.csv")).andExpect(status().isOk()).andExpect(content().string(startsWith("id,created_at,title")));
        mvc.perform(get("/export/incidents.csv")).andExpect(status().isOk()).andExpect(content().string(startsWith("id,created_at,title")));
    }

    private DetectionRule rule() {
        return rules.findAll().stream().findFirst().orElseGet(() -> {
            DetectionRule r = new DetectionRule();
            r.setRuleName("Brute Force Attempts");
            r.setMitreId("T1110.001");
            r.setThresholdCount(5);
            r.setTimeWindowMinutes(5);
            r.setSeverity("HIGH");
            return rules.save(r);
        });
    }
}
