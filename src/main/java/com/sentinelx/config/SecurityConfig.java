package com.sentinelx.config;

import com.sentinelx.repository.UserRepository;
import com.sentinelx.service.AuditService;
import java.time.LocalDateTime;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

@Configuration
public class SecurityConfig {

    @Bean
    PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }

    @Bean
    SecurityFilterChain chain(HttpSecurity http, AuditService audit, UserRepository users,
                              com.sentinelx.service.LiveMonitorService live, com.sentinelx.service.BlockedIpService blocks) throws Exception {
        AuthenticationSuccessHandler success = (req, res, auth) -> {
            users.findByUsername(auth.getName()).ifPresent(u -> {
                u.setLastLoginAt(LocalDateTime.now());
                users.save(u);
            });
            audit.log(auth.getName(), "LOGIN", "Successful login");
            live.recordLogin(com.sentinelx.entity.Constants.REALM_SOC, auth.getName(), com.sentinelx.service.LiveMonitorService.clientIp(req), true);
            res.sendRedirect(req.getContextPath() + "/dashboard");
        };
        AuthenticationFailureHandler failure = (req, res, ex) -> {
            String u = req.getParameter("username");
            audit.log(u == null ? "unknown" : u, "LOGIN_FAILED", "Failed login attempt");
            // every real failed login becomes a live security event and is checked by the rules immediately
            live.recordLogin(com.sentinelx.entity.Constants.REALM_SOC, u, com.sentinelx.service.LiveMonitorService.clientIp(req), false);
            res.sendRedirect(req.getContextPath() + "/login?error");
        };
        LogoutHandler logout = (req, res, auth) -> {
            if (auth != null) {
                audit.log(auth.getName(), "LOGOUT", "User logged out");
            }
        };

        http
            .authorizeHttpRequests(a -> a
                .requestMatchers("/login", "/css/**", "/js/**", "/img/**", "/favicon.ico", "/error").permitAll()
                // the demo company website and account recovery are public pages (monitored live)
                .requestMatchers("/portal", "/portal/**", "/forgot/**").permitAll()
                .requestMatchers("/audit/**", "/api/audit/**", "/export/audit.csv").hasRole("ADMIN")
                // incident response (ignore / block / watch), IP blocking and the dev mailbox are ADMIN-only
                .requestMatchers(org.springframework.http.HttpMethod.POST, "/api/alerts/*/response").hasRole("ADMIN")
                .requestMatchers("/api/blocked-ips/**").hasRole("ADMIN")
                .requestMatchers("/api/mailbox/**").hasRole("ADMIN")
                .requestMatchers(org.springframework.http.HttpMethod.POST, "/api/rules/**").hasRole("ADMIN")
                .requestMatchers(org.springframework.http.HttpMethod.PUT, "/api/rules/**").hasRole("ADMIN")
                .anyRequest().authenticated())
            .formLogin(f -> f.loginPage("/login").loginProcessingUrl("/login")
                .successHandler(success).failureHandler(failure).permitAll())
            .logout(l -> l.logoutUrl("/logout").addLogoutHandler(logout).logoutSuccessUrl("/login?logout").permitAll())
            .exceptionHandling(e -> e.defaultAuthenticationEntryPointFor(
                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
                PathPatternRequestMatcher.withDefaults().matcher("/api/**"))
                .defaultAuthenticationEntryPointFor(
                    new org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint("/login"),
                    org.springframework.security.web.util.matcher.AnyRequestMatcher.INSTANCE))
            .headers(h -> h.frameOptions(f -> f.deny()))
            .csrf(Customizer.withDefaults())
            .addFilterBefore(new BlockedIpFilter(blocks, live),
                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class)
            // after the block check: look for injection payloads and path probing on public pages
            .addFilterBefore(new AttackInspectionFilter(live),
                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
