-- Baseline of the pre-existing SentinelX schema. Uses IF NOT EXISTS so it is a no-op on existing databases.
CREATE TABLE IF NOT EXISTS users (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  role VARCHAR(30) NOT NULL DEFAULT 'ANALYST',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS security_events (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  event_type VARCHAR(100),
  source_ip VARCHAR(64),
  username VARCHAR(100),
  country VARCHAR(100),
  severity VARCHAR(30),
  description TEXT,
  created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS detection_rules (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  rule_name VARCHAR(150),
  mitre_id VARCHAR(30),
  description TEXT,
  threshold_count INT,
  time_window_minutes INT,
  enabled BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE TABLE IF NOT EXISTS alerts (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(255),
  source_ip VARCHAR(64),
  severity VARCHAR(30),
  mitre_id VARCHAR(30),
  status VARCHAR(30) NOT NULL DEFAULT 'OPEN',
  description TEXT,
  created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
  acknowledged_at TIMESTAMP NULL
);
CREATE TABLE IF NOT EXISTS incidents (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(255),
  description TEXT,
  severity VARCHAR(30),
  status VARCHAR(30),
  assigned_to VARCHAR(100),
  created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
  resolved_at TIMESTAMP NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100),
  action VARCHAR(100),
  details TEXT,
  created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
);
