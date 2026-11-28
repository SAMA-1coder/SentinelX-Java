package com.sentinelx.controller;

import com.sentinelx.service.MailService;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** ADMIN only (SecurityConfig): email delivery status and the dev mailbox used when SMTP is not configured. */
@RestController
@RequestMapping("/api/mailbox")
public class MailboxApiController {
    private final MailService mail;

    public MailboxApiController(MailService mail) { this.mail = mail; }

    @GetMapping
    public Map<String, Object> mailbox() {
        List<MailService.Mail> list = mail.mailbox();
        return Map.of("mode", mail.mode(), "smtp", mail.smtpConfigured(), "messages", list);
    }
}
