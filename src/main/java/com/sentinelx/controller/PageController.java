package com.sentinelx.controller;

import com.sentinelx.entity.User;
import com.sentinelx.repository.UserRepository;
import java.security.Principal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;

/** Serves the Thymeleaf pages. All data is loaded client-side from the JSON APIs. */
@Controller
public class PageController {
    private final UserRepository users;

    public PageController(UserRepository users) { this.users = users; }

    @ModelAttribute
    void common(Model model, Principal principal) {
        if (principal == null) return;
        User u = users.findByUsername(principal.getName()).orElse(null);
        if (u == null) return;
        model.addAttribute("currentUser", u.getUsername());
        model.addAttribute("displayName", u.getDisplayName() == null ? u.getUsername() : u.getDisplayName());
        model.addAttribute("role", u.getRole());
        model.addAttribute("isAdmin", "ADMIN".equals(u.getRole()));
        model.addAttribute("theme", u.getTheme());
        model.addAttribute("refreshSeconds", u.getRefreshIntervalSeconds());
    }

    @GetMapping("/login")
    public String login() { return "login"; }

    @GetMapping("/")
    public String root() { return "redirect:/dashboard"; }

    @GetMapping("/dashboard")
    public String dashboard(Model m) { m.addAttribute("active", "dashboard"); return "dashboard"; }

    @GetMapping("/alerts")
    public String alerts(Model m) { m.addAttribute("active", "alerts"); return "alerts"; }

    @GetMapping("/events")
    public String events(Model m) { m.addAttribute("active", "events"); return "events"; }

    @GetMapping("/threat-intel")
    public String intel(Model m) { m.addAttribute("active", "intel"); return "threat-intel"; }

    @GetMapping("/incidents")
    public String incidents(Model m) { m.addAttribute("active", "incidents"); return "incidents"; }

    @GetMapping("/rules")
    public String rules(Model m) { m.addAttribute("active", "rules"); return "rules"; }

    @GetMapping("/analytics")
    public String analytics(Model m) { m.addAttribute("active", "analytics"); return "analytics"; }

    @GetMapping("/audit")
    public String audit(Model m) { m.addAttribute("active", "audit"); return "audit"; }

    @GetMapping("/settings")
    public String settings(Model m) { m.addAttribute("active", "settings"); return "settings"; }
}
