package com.sentinelx.controller;

import static com.sentinelx.entity.Constants.REALM_PORTAL;

import com.sentinelx.entity.PortalUser;
import com.sentinelx.repository.PortalUserRepository;
import com.sentinelx.service.LiveMonitorService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.Optional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * "Nimbus Corp" - a small demo company website with a real login form.
 * SentinelX monitors every login attempt made here in real time.
 */
@Controller
@RequestMapping("/portal")
public class PortalController {
    static final String SESSION_KEY = "PORTAL_USER";
    private final PortalUserRepository users;
    private final PasswordEncoder encoder;
    private final LiveMonitorService live;
    private final String dummyHash;

    public PortalController(PortalUserRepository users, PasswordEncoder encoder, LiveMonitorService live) {
        this.users = users;
        this.encoder = encoder;
        this.live = live;
        this.dummyHash = encoder.encode("timing-equaliser");
    }

    @GetMapping({"", "/"})
    public String login(HttpSession session) {
        return session.getAttribute(SESSION_KEY) != null ? "redirect:/portal/home" : "portal/login";
    }

    @PostMapping("/login")
    public String doLogin(@RequestParam(defaultValue = "") String username, @RequestParam(defaultValue = "") String password, HttpServletRequest req) {
        Optional<PortalUser> user = users.findByUsername(username.trim()).filter(PortalUser::isEnabled);
        boolean ok;
        if (user.isPresent()) {
            ok = encoder.matches(password, user.get().getPassword());
        } else {
            encoder.matches(password, dummyHash); // same work as a real check, so timing does not reveal valid usernames
            ok = false;
        }
        live.recordLogin(REALM_PORTAL, username, LiveMonitorService.clientIp(req), ok);
        if (!ok) return "redirect:/portal?error";
        if (req.getSession(false) != null) req.changeSessionId(); // new session id after login (session fixation protection)
        req.getSession().setAttribute(SESSION_KEY, user.get().getUsername());
        return "redirect:/portal/home";
    }

    @GetMapping("/home")
    public String home(HttpSession session, Model model) {
        Object name = session.getAttribute(SESSION_KEY);
        if (name == null) return "redirect:/portal";
        PortalUser u = users.findByUsername(name.toString()).orElse(null);
        if (u == null) {
            session.removeAttribute(SESSION_KEY);
            return "redirect:/portal";
        }
        model.addAttribute("portalName", u.getDisplayName() != null ? u.getDisplayName() : u.getUsername());
        return "portal/home";
    }

    @PostMapping("/logout")
    public String logout(HttpSession session) {
        session.removeAttribute(SESSION_KEY); // only the portal sign-in; a SentinelX session in the same browser stays
        return "redirect:/portal?logout";
    }
}
