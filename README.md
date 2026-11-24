# SentinelX - SOC Dashboard (Java / Spring Boot)

SentinelX is an **educational Security Operations Center simulation**: it generates clearly-labelled simulated security events, stores them in MySQL, runs a rule-based detection engine over them, and lets analysts triage alerts, manage incidents and review analytics. It does **not** monitor real traffic, connect to external threat-intelligence feeds, or scan anything.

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

## Testing
```powershell
.\gradlew.bat test
```
48 tests run against an in-memory H2 database (MySQL mode, Flyway disabled, throwaway credentials in `src/test/resources`): the four detections and their negative cases, deduplication, rule toggle/threshold edits, alert lifecycle and auditing, incident workflow, validation, simulated event generation, event search, JPA repositories, valid/invalid login, role restrictions, CSRF enforcement, unauthorized access, dashboard stats, CSV output and escaping.

## Limitations
- Simulation only: no real log ingestion, no external threat feeds, no scanning.
- Detection runs when simulated events are generated (not on a background schedule).
- Analytics charts need internet access for the Chart.js CDN script.
- There is no user-management UI; accounts come from the seed configuration.
- The Flyway path for an existing database was exercised live on MySQL 8.0. The fresh-database path (V1 then V2) was not run against MySQL.
