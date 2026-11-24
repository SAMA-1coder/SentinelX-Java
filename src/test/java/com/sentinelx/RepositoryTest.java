package com.sentinelx;

import static org.assertj.core.api.Assertions.assertThat;

import com.sentinelx.entity.Alert;
import com.sentinelx.entity.SecurityEvent;
import com.sentinelx.entity.User;
import com.sentinelx.repository.AlertRepository;
import com.sentinelx.repository.SecurityEventRepository;
import com.sentinelx.repository.UserRepository;
import java.time.LocalDateTime;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.data.domain.PageRequest;

/** JPA mappings and the custom filter queries. */
@DataJpaTest
class RepositoryTest {
    @Autowired SecurityEventRepository events;
    @Autowired AlertRepository alerts;
    @Autowired UserRepository users;

    private SecurityEvent ev(String type, String ip, String sev) {
        SecurityEvent e = new SecurityEvent();
        e.setEventType(type);
        e.setSourceIp(ip);
        e.setSeverity(sev);
        e.setUsername("bob");
        e.setDescription("desc " + type);
        return events.save(e);
    }

    @Test
    void eventSearchFiltersAndTimestampsArePersisted() {
        SecurityEvent a = ev("FAILED_LOGIN", "10.0.0.1", "MEDIUM");
        ev("FIREWALL_BLOCKED", "10.0.0.2", "LOW");
        assertThat(a.getCreatedAt()).isNotNull();
        assertThat(events.search("FAILED_LOGIN", null, null, "%%", PageRequest.of(0, 10)).getContent()).hasSize(1);
        assertThat(events.search(null, "LOW", null, "%%", PageRequest.of(0, 10)).getContent()).hasSize(1);
        assertThat(events.search(null, null, "%10.0.0.2%", "%%", PageRequest.of(0, 10)).getContent()).hasSize(1);
        assertThat(events.search(null, null, null, "%bob%", PageRequest.of(0, 10)).getTotalElements()).isEqualTo(2);
        assertThat(events.countByCreatedAtAfter(LocalDateTime.now().minusMinutes(1))).isEqualTo(2);
    }

    @Test
    void alertDefaultsAndCounts() {
        Alert al = new Alert();
        al.setTitle("t");
        al.setSeverity("CRITICAL");
        al = alerts.save(al);
        assertThat(al.getStatus()).isEqualTo("OPEN");
        assertThat(al.getCreatedAt()).isNotNull();
        assertThat(alerts.countByStatus("OPEN")).isEqualTo(1);
        assertThat(alerts.countBySeverityAndStatusNot("CRITICAL", "RESOLVED")).isEqualTo(1);
        assertThat(alerts.search("CRITICAL", "OPEN", "%%", PageRequest.of(0, 5)).getTotalElements()).isEqualTo(1);
    }

    @Test
    void userLookupByUsername() {
        User u = new User();
        u.setUsername("zed");
        u.setPassword("hash");
        u.setRole("ANALYST");
        users.save(u);
        assertThat(users.findByUsername("zed")).isPresent();
        assertThat(users.findByUsername("zed").get().getTheme()).isEqualTo("dark");
        assertThat(users.existsByUsername("nobody")).isFalse();
    }
}
