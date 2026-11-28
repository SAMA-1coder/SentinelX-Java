package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sentinelx.entity.DetectionRule;
import com.sentinelx.entity.PortalUser;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.DetectionRuleRepository;
import com.sentinelx.repository.PortalUserRepository;
import com.sentinelx.repository.UserRepository;
import com.sentinelx.service.MailService;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

/** Forgot username / forgot password with emailed codes (dev mailbox in tests; no SMTP configured). */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class AccountRecoveryTest {
    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired PortalUserRepository portalUsers;
    @Autowired DetectionRuleRepository rules;
    @Autowired AlertRepository alerts;
    @Autowired MailService mail;
    @Autowired PasswordEncoder encoder;

    @BeforeEach
    void setUp() {
        var analyst = users.findByUsername("analyst").orElseThrow();
        analyst.setEmail("analyst@example.com");
        users.save(analyst);
        PortalUser p = new PortalUser();
        p.setUsername("employee2");
        p.setPassword(encoder.encode("Portal-Pass-2"));
        p.setEmail("employee2@example.com");
        portalUsers.save(p);
    }

    private String latestCodeFor(String email) {
        MailService.Mail m = mail.mailbox().stream().filter(x -> email.equals(x.to()) && x.subject().contains("reset code")).findFirst().orElseThrow();
        Matcher mt = Pattern.compile("code is: (\\d{6})").matcher(m.body());
        assertThat(mt.find()).isTrue();
        return mt.group(1);
    }

    private String startReset(String realm, String identifier) throws Exception {
        String url = mvc.perform(post("/forgot/password").with(csrf()).param("realm", realm).param("identifier", identifier))
                .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        assertThat(url).matches("/forgot/reset\\?realm=" + realm + "&rid=[0-9a-f]{32}");
        return url.substring(url.indexOf("rid=") + 4);
    }

    @Test
    void recoveryPagesArePublic() throws Exception {
        mvc.perform(get("/forgot/password").param("realm", "PORTAL")).andExpect(status().isOk()).andExpect(content().string(Matchers.containsString("NIMBUS")));
        mvc.perform(get("/forgot/username").param("realm", "SOC")).andExpect(status().isOk()).andExpect(content().string(Matchers.containsString("SENTINELX")));
        mvc.perform(get("/login")).andExpect(content().string(Matchers.containsString("Forgot password?")));
    }

    @Test
    void fullPasswordResetForASentinelxAccount() throws Exception {
        String rid = startReset("SOC", "analyst@example.com");
        String code = latestCodeFor("analyst@example.com");
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code)
                        .param("password", "NewPassw0rd").param("confirm", "NewPassw0rd"))
                .andExpect(redirectedUrl("/login?reset"));
        mvc.perform(formLogin("/login").user("analyst").password("NewPassw0rd")).andExpect(authenticated().withUsername("analyst"));
        assertThat(mail.mailbox().stream().anyMatch(m -> m.subject().contains("password was changed"))).isTrue();
        // the code is single use
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code)
                        .param("password", "Another1pass").param("confirm", "Another1pass"))
                .andExpect(redirectedUrl("/forgot/reset?realm=SOC&rid=" + rid + "&error=invalid"));
    }

    @Test
    void portalResetByUsername() throws Exception {
        String rid = startReset("PORTAL", "employee2");
        String code = latestCodeFor("employee2@example.com");
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "PORTAL").param("rid", rid).param("code", code)
                        .param("password", "Fresh1234").param("confirm", "Fresh1234"))
                .andExpect(redirectedUrl("/portal?reset"));
        assertThat(encoder.matches("Fresh1234", portalUsers.findByUsername("employee2").orElseThrow().getPassword())).isTrue();
    }

    @Test
    void weakOrMismatchedPasswordsAreRejectedWithoutUsingTheCode() throws Exception {
        String rid = startReset("SOC", "analyst");
        String code = latestCodeFor("analyst@example.com");
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code).param("password", "short1").param("confirm", "short1"))
                .andExpect(redirectedUrl("/forgot/reset?realm=SOC&rid=" + rid + "&error=weak"));
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code).param("password", "Good1password").param("confirm", "Different1"))
                .andExpect(redirectedUrl("/forgot/reset?realm=SOC&rid=" + rid + "&error=mismatch"));
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code).param("password", "Good1password").param("confirm", "Good1password"))
                .andExpect(redirectedUrl("/login?reset"));
    }

    @Test
    void fiveWrongCodesKillTheCodeAndRaiseALiveAlert() throws Exception {
        DetectionRule r = new DetectionRule();
        r.setRuleName("Password Reset Abuse");
        r.setMitreId("T1110");
        r.setThresholdCount(5);
        r.setTimeWindowMinutes(10);
        r.setSeverity("HIGH");
        rules.save(r);
        String rid = startReset("SOC", "analyst");
        String code = latestCodeFor("analyst@example.com");
        String wrong = code.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < 5; i++) {
            mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", wrong).param("password", "Good1password").param("confirm", "Good1password"))
                    .andExpect(redirectedUrl("/forgot/reset?realm=SOC&rid=" + rid + "&error=invalid"));
        }
        // the right code no longer works after 5 wrong tries
        mvc.perform(post("/forgot/reset").with(csrf()).param("realm", "SOC").param("rid", rid).param("code", code).param("password", "Good1password").param("confirm", "Good1password"))
                .andExpect(redirectedUrl("/forgot/reset?realm=SOC&rid=" + rid + "&error=invalid"));
        assertThat(alerts.findAll().stream().anyMatch(a -> "T1110".equals(a.getMitreId()) && a.isLive())).isTrue();
    }

    @Test
    void unknownAccountsGetTheSameResponseAndNoEmail() throws Exception {
        int before = mail.mailbox().size();
        startReset("SOC", "nobody-here");
        mvc.perform(post("/forgot/username").with(csrf()).param("realm", "SOC").param("email", "ghost@example.com"))
                .andExpect(redirectedUrl("/forgot/username?realm=SOC&sent"));
        assertThat(mail.mailbox().size()).isEqualTo(before);
    }

    @Test
    void forgotUsernameEmailsTheUsername() throws Exception {
        mvc.perform(post("/forgot/username").with(csrf()).param("realm", "PORTAL").param("email", "EMPLOYEE2@example.com"))
                .andExpect(redirectedUrl("/forgot/username?realm=PORTAL&sent"));
        MailService.Mail m = mail.mailbox().get(0);
        assertThat(m.to()).isEqualTo("employee2@example.com");
        assertThat(m.body()).contains("Your username is: employee2");
    }
}
