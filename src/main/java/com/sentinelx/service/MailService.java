package com.sentinelx.service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/**
 * Sends real email through SMTP when spring.mail.* is configured (for example a Gmail account with an
 * App Password, set only in config/sentinelx-local.properties). Without SMTP, messages go to an
 * in-memory "dev mailbox" that only administrators can read, so the recovery flow still works offline.
 */
@Service
public class MailService {
    private static final Logger log = LoggerFactory.getLogger(MailService.class);
    private static final int KEEP = 50;

    public record Mail(LocalDateTime at, String to, String subject, String body, String status) {}

    private final ObjectProvider<JavaMailSender> sender;
    private final Environment env;
    private final Deque<Mail> devBox = new ConcurrentLinkedDeque<>();
    @Value("${sentinelx.mail.from:}") String from;

    public MailService(ObjectProvider<JavaMailSender> sender, Environment env) {
        this.sender = sender;
        this.env = env;
    }

    public boolean smtpConfigured() {
        String host = env.getProperty("spring.mail.host");
        return host != null && !host.isBlank() && sender.getIfAvailable() != null;
    }

    /** Human-readable delivery mode, without any credentials. */
    public String mode() {
        return smtpConfigured() ? "SMTP (" + env.getProperty("spring.mail.host") + ")" : "Dev mailbox (SMTP not configured)";
    }

    public void send(String to, String subject, String body) {
        if (smtpConfigured()) {
            try {
                SimpleMailMessage m = new SimpleMailMessage();
                String sendFrom = (from != null && !from.isBlank()) ? from : env.getProperty("spring.mail.username");
                if (sendFrom != null && !sendFrom.isBlank()) m.setFrom(sendFrom);
                m.setTo(to);
                m.setSubject(subject);
                m.setText(body);
                sender.getObject().send(m);
                keep(new Mail(LocalDateTime.now(), mask(to), subject, "(delivered by SMTP; content not kept)", "SENT"));
                log.info("Email '{}' sent to {}", subject, mask(to));
            } catch (MailException e) {
                log.warn("Email to {} failed: {}", mask(to), e.getMessage());
                keep(new Mail(LocalDateTime.now(), to, subject, body, "SMTP FAILED - shown here so the demo can continue"));
            }
            return;
        }
        keep(new Mail(LocalDateTime.now(), to, subject, body, "DEV MAILBOX (SMTP not configured)"));
        log.info("Email '{}' to {} stored in the dev mailbox (SMTP not configured)", subject, mask(to));
    }

    public List<Mail> mailbox() {
        return new ArrayList<>(devBox);
    }

    private void keep(Mail m) {
        devBox.addFirst(m);
        while (devBox.size() > KEEP) devBox.pollLast();
    }

    public static String mask(String email) {
        if (email == null) return "-";
        int at = email.indexOf('@');
        if (at <= 1) return "***" + (at >= 0 ? email.substring(at) : "");
        return email.charAt(0) + "***" + email.substring(at);
    }
}
