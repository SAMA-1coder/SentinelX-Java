-- Additive SOC enhancements. No drops, no deletes of existing rows.
ALTER TABLE users
  ADD COLUMN display_name VARCHAR(120) NULL,
  ADD COLUMN last_login_at TIMESTAMP NULL,
  ADD COLUMN refresh_interval_seconds INT NOT NULL DEFAULT 5,
  ADD COLUMN theme VARCHAR(20) NOT NULL DEFAULT 'dark';

ALTER TABLE security_events
  ADD COLUMN simulated BOOLEAN NOT NULL DEFAULT TRUE;
CREATE INDEX idx_events_created ON security_events (created_at);
CREATE INDEX idx_events_ip ON security_events (source_ip);
CREATE INDEX idx_events_type ON security_events (event_type);

ALTER TABLE detection_rules
  ADD COLUMN severity VARCHAR(30) NULL,
  ADD COLUMN updated_at TIMESTAMP NULL,
  ADD COLUMN last_triggered_at TIMESTAMP NULL;
UPDATE detection_rules SET severity = 'CRITICAL' WHERE severity IS NULL AND mitre_id = 'T1078';
UPDATE detection_rules SET severity = 'HIGH' WHERE severity IS NULL;

-- Seed the four default rules only if they are not already present (by MITRE id).
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Brute Force Attempts','T1110.001','Repeated failed logins from the same IP',5,5,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1110.001');
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Account Compromise','T1078','Successful logins for one user from different countries',3,10,1,'CRITICAL' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1078');
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Firewall Blocked Traffic','T1562.004','Many firewall blocks from the same IP',10,1,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1562.004');
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Suspicious Endpoint Activity','T1204.002','Repeated suspicious endpoint executions from one IP',3,5,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1204.002');

ALTER TABLE alerts
  ADD COLUMN rule_id BIGINT NULL,
  ADD COLUMN event_count INT NOT NULL DEFAULT 0,
  ADD COLUMN username VARCHAR(100) NULL,
  ADD COLUMN resolved_at TIMESTAMP NULL,
  ADD COLUMN updated_at TIMESTAMP NULL,
  ADD COLUMN assigned_to VARCHAR(100) NULL,
  ADD COLUMN entity_key VARCHAR(150) NULL;
CREATE INDEX idx_alerts_created ON alerts (created_at);
CREATE INDEX idx_alerts_dedup ON alerts (rule_id, entity_key, created_at);

ALTER TABLE incidents
  ADD COLUMN updated_at TIMESTAMP NULL,
  ADD COLUMN created_by VARCHAR(100) NULL;

ALTER TABLE audit_logs ADD COLUMN ip_address VARCHAR(64) NULL;
CREATE INDEX idx_audit_created ON audit_logs (created_at);

CREATE TABLE alert_notes (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  alert_id BIGINT NOT NULL,
  author VARCHAR(100) NOT NULL,
  note TEXT NOT NULL,
  created_at TIMESTAMP NULL,
  CONSTRAINT fk_an_alert FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
CREATE TABLE alert_events (
  alert_id BIGINT NOT NULL,
  event_id BIGINT NOT NULL,
  PRIMARY KEY (alert_id, event_id),
  CONSTRAINT fk_ae_alert FOREIGN KEY (alert_id) REFERENCES alerts(id),
  CONSTRAINT fk_ae_event FOREIGN KEY (event_id) REFERENCES security_events(id)
);
CREATE TABLE incident_notes (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  incident_id BIGINT NOT NULL,
  author VARCHAR(100) NOT NULL,
  note TEXT NOT NULL,
  created_at TIMESTAMP NULL,
  CONSTRAINT fk_in_inc FOREIGN KEY (incident_id) REFERENCES incidents(id)
);
CREATE TABLE incident_alerts (
  incident_id BIGINT NOT NULL,
  alert_id BIGINT NOT NULL,
  PRIMARY KEY (incident_id, alert_id),
  CONSTRAINT fk_ia_inc FOREIGN KEY (incident_id) REFERENCES incidents(id),
  CONSTRAINT fk_ia_alert FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
