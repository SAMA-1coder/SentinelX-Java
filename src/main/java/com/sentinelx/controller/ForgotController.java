package com.sentinelx.controller;

import static com.sentinelx.entity.Constants.REALM_PORTAL;

import com.sentinelx.service.AccountRecoveryService;
import com.sentinelx.service.LiveMonitorService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** Public forgot-username / forgot-password pages for SentinelX (realm=SOC) and the demo portal (realm=PORTAL). */
@Controller
@RequestMapping("/forgot")
public class ForgotController {
    private final AccountRecoveryService recovery;

    public ForgotController(AccountRecoveryService recovery) { this.recovery = recovery; }

    private static String realm(String r) { return AccountRecoveryService.realm(r); }

    private static String qs(String realm) { return "?realm=" + realm; }

    private String page(Model m, String realm, String mode) {
        m.addAttribute("realm", realm);
        m.addAttribute("portal", REALM_PORTAL.equals(realm));
        m.addAttribute("siteName", LiveMonitorService.siteName(realm));
        m.addAttribute("loginUrl", REALM_PORTAL.equals(realm) ? "/portal" : "/login");
        m.addAttribute("mode", mode);
        return "auth/recovery";
    }

    @GetMapping("/username")
    public String username(@RequestParam(defaultValue = "SOC") String realm, Model m) {
        return page(m, realm(realm), "USERNAME");
    }

    @PostMapping("/username")
    public String sendUsername(@RequestParam(defaultValue = "SOC") String realm, @RequestParam(defaultValue = "") String email, HttpServletRequest req) {
        String r = realm(realm);
        if (email.length() <= 190) recovery.sendUsername(r, email, LiveMonitorService.clientIp(req));
        return "redirect:/forgot/username" + qs(r) + "&sent";
    }

    @GetMapping("/password")
    public String password(@RequestParam(defaultValue = "SOC") String realm, Model m) {
        return page(m, realm(realm), "PASSWORD");
    }

    @PostMapping("/password")
    public String startReset(@RequestParam(defaultValue = "SOC") String realm, @RequestParam(defaultValue = "") String identifier, HttpServletRequest req) {
        String r = realm(realm);
        String rid = recovery.startReset(r, identifier.length() <= 190 ? identifier : "", LiveMonitorService.clientIp(req));
        return "redirect:/forgot/reset" + qs(r) + "&rid=" + rid;
    }

    @GetMapping("/reset")
    public String reset(@RequestParam(defaultValue = "SOC") String realm, @RequestParam(defaultValue = "") String rid, Model m) {
        String r = realm(realm);
        if (!rid.matches("[0-9a-f]{32}")) return "redirect:/forgot/password" + qs(r);
        m.addAttribute("rid", rid);
        return page(m, r, "RESET");
    }

    @PostMapping("/reset")
    public String completeReset(@RequestParam(defaultValue = "SOC") String realm, @RequestParam(defaultValue = "") String rid,
                                @RequestParam(defaultValue = "") String code, @RequestParam(defaultValue = "") String password,
                                @RequestParam(defaultValue = "") String confirm, HttpServletRequest req) {
        String r = realm(realm);
        if (!rid.matches("[0-9a-f]{32}")) return "redirect:/forgot/password" + qs(r);
        AccountRecoveryService.Result res = recovery.completeReset(r, rid, code, password, confirm, LiveMonitorService.clientIp(req));
        if (res == AccountRecoveryService.Result.OK) return REALM_PORTAL.equals(r) ? "redirect:/portal?reset" : "redirect:/login?reset";
        return "redirect:/forgot/reset" + qs(r) + "&rid=" + rid + "&error=" + res.name().toLowerCase();
    }
}
