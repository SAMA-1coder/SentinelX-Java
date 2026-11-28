-- V3: live login monitoring, admin response actions, IP blocking, demo portal and account recovery.
-- Additive only: no existing table or row is dropped or deleted.

ALTER TABLE users ADD COLUMN email VARCHAR(190) NULL;
CREATE UNIQUE INDEX uq_users_email ON users (email);

ALTER TABLE alerts
  ADD COLUMN live BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN response_action VARCHAR(30) NULL,
  ADD COLUMN response_by VARCHAR(100) NULL,
  ADD COLUMN response_at TIMESTAMP NULL,
  ADD COLUMN response_event_count INT NULL;

CREATE TABLE blocked_ips (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  ip_address VARCHAR(64) NOT NULL,
  reason VARCHAR(255) NULL,
  blocked_by VARCHAR(100) NOT NULL,
  alert_id BIGINT NULL,
  created_at TIMESTAMP NULL,
  expires_at TIMESTAMP NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  unblocked_by VARCHAR(100) NULL,
  unblocked_at TIMESTAMP NULL
);
CREATE INDEX idx_blocked_ip_active ON blocked_ips (ip_address, active);

CREATE TABLE portal_users (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  email VARCHAR(190) NULL UNIQUE,
  display_name VARCHAR(120) NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NULL
);

CREATE TABLE password_reset_codes (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  request_id VARCHAR(64) NOT NULL UNIQUE,
  realm VARCHAR(10) NOT NULL,
  account_id BIGINT NOT NULL,
  code_hash VARCHAR(100) NOT NULL,
  attempts INT NOT NULL DEFAULT 0,
  used BOOLEAN NOT NULL DEFAULT FALSE,
  requested_ip VARCHAR(64) NULL,
  created_at TIMESTAMP NULL,
  expires_at TIMESTAMP NOT NULL
);
CREATE INDEX idx_reset_account ON password_reset_codes (realm, account_id, created_at);

-- Fifth rule: repeated wrong password-reset codes from one IP (only if not already present)
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Password Reset Abuse','T1110','Repeated wrong password-reset codes from the same IP',5,10,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1110');
