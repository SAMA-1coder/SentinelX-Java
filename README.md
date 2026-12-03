# SentinelX - SOC Dashboard (Java / Spring Boot)

SentinelX is an **educational Security Operations Center simulation**: it generates clearly-labelled simulated security events, stores them in MySQL, runs a rule-based detection engine over them, and lets analysts triage alerts, manage incidents and review analytics. It also **monitors real sign-in attempts live** on websites it owns: the SentinelX login page and a demo company website (`/portal`). It does not monitor anyone else's traffic, connect to external threat-intelligence feeds, or scan anything.

## Stack
Java 17 or newer (tested on Java 17 and Java 21; `build.gradle` is currently set to 21 - change `JavaLanguageVersion.of(21)` to `17` if you only have JDK 17) - Spring Boot 4.1.2 (MVC, Security, Data JPA) - MySQL 8 - Flyway - Thymeleaf - HTML/CSS/JS - Chart.js - Gradle.

## Architecture
```
com.sentinelx
  config/      SecurityConfig, DbUserDetailsService, DataSeeder
  controller/  PageController (Thymeleaf pages), *ApiController (JSON REST), ExportController (CSV), ApiExceptionHandler
  service/     DetectionEngine, EventService, AlertService, IncidentService, RuleService,
               StatsService, SettingsService, CsvExportService, AuditService
  entity/      JPA entities + Constants      repository/  Spring Data repositories      dto/  request/response records
resources/
  db/migration/   V1 baseline, V2 additive SOC enhancements (Flyway)
  templates/      one template per page + fragments/layout.html
  static/css|js   sentinelx.css, login.css, common.js + one script per page
```
Pages load their data from `/api/**` with `fetch` (CSRF token sent on every mutating request). The overview auto-refreshes (default 5 s, configurable in Settings).

## Database setup
1. Create the database and an application user (MySQL 8):
   ```sql
   CREATE DATABASE IF NOT EXISTS sentinelx_db CHARACTER SET utf8mb4;
   CREATE USER IF NOT EXISTS 'sentinelx_app'@'localhost' IDENTIFIED BY '<choose a password>';
   GRANT ALL PRIVILEGES ON sentinelx_db.* TO 'sentinelx_app'@'localhost';
   ```
2. Migrations run automatically on startup (Flyway). They are **additive only** - nothing is dropped or deleted. An existing database is baselined at V1 and receives V2; a fresh one gets both. The four default detection rules are inserted only if their MITRE ID is not already present.

## Configuration (no secrets in source)
`application.properties` reads `DB_URL`, `DB_USERNAME` (default `sentinelx_app`) and `DB_PASSWORD` from environment variables, and imports an optional, git-ignored file `config/sentinelx-local.properties`:
```properties
spring.datasource.password=<db password>
sentinelx.seed.admin-username=admin
sentinelx.seed.admin-password=<choose a strong password>
sentinelx.seed.analyst-username=analyst
sentinelx.seed.analyst-password=<choose a strong password>
```
Seed accounts are created (BCrypt-hashed) **only if missing**. If a seed password is blank the account is skipped with a warning.

## Run (Windows / VS Code)
```powershell
cd F:\A_new_JAVA_PROJ\SentinelX-Java
.\gradlew.bat bootRun
```
Open http://localhost:8080 and sign in with the `admin` or `analyst` account from your local config file. In VS Code run the same command in the integrated terminal (Java 17 or newer required; tested on 17 and 21).

## Live monitoring and incident response

- **Real events, not just simulated ones.** Every sign-in attempt on the SentinelX login page and on the demo *Nimbus Corp* portal (`http://localhost:8080/portal`) is saved as a **LIVE** event with the real source IP. The detection engine runs immediately, so 5 wrong passwords from one IP within 5 minutes raise a **LIVE brute-force alert** (T1110.001) within seconds.
- **Admin popup.** Signed-in administrators get a popup on any page as soon as a live attack is detected, with these actions:
  - **Ignore**: false positive; the alert is resolved.
  - **Block IP**: for 15 minutes, 1 hour, 24 hours or permanently. The IP can no longer use the portal, the account-recovery pages or the SentinelX login form, and every refused request is logged as a live `UNAUTHORIZED_ACCESS` event.
  - **Wait for more tries**: the alert stays under investigation and the popup returns, showing how many new attempts arrived.
  - **Decide later**: hides the popup until something changes.
- **Only administrators** can respond, block, unblock or read the dev mailbox. Analysts get HTTP 403. Every decision is written to the audit trail.
- **Blocked IPs** are listed on the Threat Intelligence page, where admins can also block an IP manually or unblock one.
- Open alerts grow instead of duplicating: further attempts from the same IP are linked to the open alert and its count rises.

### Attacks detected live
| Attack | How to demo it (only on your own SentinelX) | Rule fires at | MITRE |
|---|---|---|---|
| Brute force | wrong password 5 times on `/portal` | 5 in 5 min | T1110.001 |
| Password spraying | wrong password for 4 **different** usernames | 4 usernames in 5 min | T1110.003 |
| SQL injection | type `' OR '1'='1` in the username box | 1 attempt | T1190 |
| Script injection (XSS) | type `<script>alert(1)</script>` in the username box | 1 attempt | T1059.007 |
| Sensitive path scanning | open `/.env`, `/wp-admin`, `/backup.zip` | 3 in 2 min | T1595.003 |
| Password-reset abuse | enter a wrong reset code 5 times | 5 in 10 min | T1110 |

Injection detection is simple pattern matching on the form fields of the portal, login and recovery pages; passwords, reset codes and CSRF tokens are never inspected or stored. The application is not vulnerable to these payloads (JPA uses parameterised queries and pages escape output); SentinelX detects the *attempt*. It is not a web application firewall and a determined attacker could evade it.

### Demo in class
1. Start the app and sign in as `admin`.
2. Open `http://<your-laptop-IP>:8080/portal` on a phone on the same Wi-Fi, or `http://localhost:8080/portal` in another browser, and type a wrong password 5 times. The portal account is `employee`, and its password is in your local config file.
3. Within about 5 seconds the admin popup shows **LIVE ATTACK DETECTED** with the phone's real IP. Choose **Block IP**; the phone now gets "Access blocked".
4. Unblock it from Threat Intelligence.
Windows may ask to allow Java through the firewall the first time another device connects; allow it on private networks only.

## Forgot username / forgot password (email)

Both the SentinelX login and the demo portal have **Forgot username?** and **Forgot password?** links.
- Forgot username emails the username to the account's address.
- Forgot password emails a **6-digit code**. Codes are stored only as BCrypt hashes, expire after 15 minutes, work once, and allow 5 tries. A user can request at most 3 codes per 15 minutes.
- The pages never reveal whether an account exists.
- 5 wrong codes from one IP raise a live **Password Reset Abuse** alert (rule T1110).
- After a reset, the account owner gets a "your password was changed" email.
- Users set their recovery email on the **Settings** page, or through `sentinelx.seed.*-email` in the local config.

**Real email (Gmail example).** Turn on 2-Step Verification for the Gmail account, create an **App Password**, then put these lines in `config/sentinelx-local.properties`. The file already contains them, commented out.
```properties
spring.mail.host=smtp.gmail.com
spring.mail.port=587
spring.mail.username=your.address@gmail.com
spring.mail.password=your-16-character-app-password
spring.mail.properties.mail.smtp.auth=true
spring.mail.properties.mail.smtp.starttls.enable=true
```
Restart the app. Settings then shows *Email delivery: SMTP (smtp.gmail.com)*. Until SMTP is configured, emails go to the **dev mailbox** on the Settings page, visible to administrators only, so the flow can still be demonstrated offline.

## Features
- **Overview** - DB-driven stats, system status, threat-activity chart, recent alerts/events, rules summary, severity distribution, latest activity; refresh button + auto-refresh.
- **Event Stream** - search, filter (type/severity/IP), sort, pagination, detail modal, simulated event generator (6 event types, 5 scenarios), CSV export.
- **Detection engine** - rules live in the database and can be enabled/disabled/tuned; alerts are de-duplicated per rule+entity within the rule window and carry timestamps and MITRE IDs:

  | Rule | Condition | Severity | MITRE |
  |---|---|---|---|
  | Brute Force | 5 failed logins, same IP, 5 min | HIGH | T1110.001 |
  | Account Compromise | 3 successful logins, same user, different countries, 10 min | CRITICAL | T1078 |
  | Firewall Blocked Traffic | 10 firewall blocks, same IP, 1 min | HIGH | T1562.004 |
  | Suspicious Endpoint | 3 endpoint events, same IP, 5 min | HIGH | T1204.002 |
- **Threat Alerts** - search/filter, details with associated events, notes, lifecycle OPEN -> ACKNOWLEDGED -> INVESTIGATING -> RESOLVED and reopen, every change audited.
- **Incidents** - create (or from an alert), assign analyst, change severity, edit description, notes, link alerts, resolve/reopen.
- **Detection Rules** - ADMIN can toggle and edit threshold/window (validated, effective immediately); analysts have read-only access.
- **Threat Intelligence** - suspicious IPs derived from local events only; labelled local/simulated.
- **Analytics** - six Chart.js charts with a date-range filter (needs internet access to load Chart.js from jsDelivr).
- **Audit Trail** (ADMIN only) - logins, logouts, failed logins, event generation, alert/incident/rule/settings changes, exports.
- **Settings** - profile, refresh interval, theme (dark/midnight/crimson), app and database status (no secrets).
- **CSV exports** - events, alerts, incidents, audit (RFC 4180 escaping, formula-injection neutralised).

## Roles
| | ANALYST | ADMIN |
|---|---|---|
| Events, alerts, incidents, analytics, intel, exports | yes | yes |
| Edit/toggle detection rules | read-only | yes |
| Audit trail (page, API, export) | no | yes |

## API endpoints
All require login. Unauthenticated `/api/**` returns 401, and mutating calls need the CSRF header.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/dashboard` | overview data |
| GET | `/api/events`, `/api/events/{id}`, `/api/events/meta` | event list/filter/sort/page, detail, filter options |
| POST | `/api/events/generate` | `{scenario}`: RANDOM, BRUTE_FORCE, ACCOUNT_COMPROMISE, FIREWALL_FLOOD, ENDPOINT_BURST |
| GET | `/api/alerts`, `/api/alerts/{id}` | list / details |
| POST | `/api/alerts/{id}/status`, `/api/alerts/{id}/notes` | lifecycle, notes |
| GET/POST/PUT | `/api/incidents`, `/api/incidents/{id}` | list, create, update |
| POST | `/api/incidents/{id}/assign`, `/notes`, `/alerts` | assign, note, link alert |
| GET | `/api/rules` | list rules |
| POST/PUT | `/api/rules/{id}/toggle`, `/api/rules/{id}` | ADMIN: enable/disable, edit threshold/window |
| GET | `/api/threat-intel`, `/api/threat-intel/detail?ip=` | local indicators |
| GET | `/api/analytics?from=&to=` | chart data |
| GET | `/api/audit`, `/api/audit/actions` | ADMIN only |
| GET/PUT | `/api/settings` | profile + system / save preferences |
| GET | `/export/{events,alerts,incidents,audit}.csv` | CSV downloads (audit is ADMIN only) |
| GET | `/api/alerts/live-pending` | live alerts waiting for an admin decision (used by the popup) |
| POST | `/api/alerts/{id}/response` | ADMIN: `{action: IGNORE, BLOCK or WATCH, minutes}` |
| GET/POST | `/api/blocked-ips`, `/api/blocked-ips/{id}/unblock` | ADMIN: list, block manually, unblock |
| GET | `/api/mailbox` | ADMIN: email delivery mode and dev mailbox |
| GET/POST | `/portal`, `/portal/login`, `/forgot/username`, `/forgot/password`, `/forgot/reset` | public demo website and account recovery (monitored live) |

## Testing
```powershell
.\gradlew.bat test
```
71 tests run against an in-memory H2 database (MySQL mode, Flyway disabled, throwaway credentials in `src/test/resources`): the four detections and their negative cases, deduplication, rule toggle/threshold edits, alert lifecycle and auditing, incident workflow, validation, simulated event generation, event search, JPA repositories, valid/invalid login, role restrictions, CSRF enforcement, unauthorized access, dashboard stats, CSV output and escaping; SQL injection, XSS, password spraying and path scanning detection (including no false alarms on normal names and passwords never being inspected); live monitoring (real failed logins on both sites become LIVE alerts, alerts grow instead of duplicating), admin Ignore/Block/Watch and admin-only access, blocked IPs refused and unblocked, and the full forgot-password/username flow (codes, single use, 5-try limit, wrong-code alert, no account enumeration).

## Limitations
- Live monitoring covers sign-in and account-recovery activity on SentinelX and the demo portal only. There is no ingestion of other servers' logs, no external threat feeds, and no scanning.
- The "different countries" rule (T1078) needs location data, so it only triggers on simulated events.
- Detection runs on every live sign-in attempt and when simulated events are generated; there is no background schedule.
- Analytics charts need internet access for the Chart.js CDN script.
- There is no user-management UI; accounts come from the seed configuration.
- The Flyway path for an existing database was exercised live on MySQL 8.0. The fresh-database path (V1 then V2) was not run against MySQL.
