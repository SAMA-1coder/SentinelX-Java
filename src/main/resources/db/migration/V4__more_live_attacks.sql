-- V4: four more live detections. Only inserts rules that are not already present.
INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'SQL Injection Attempt','T1190','SQL injection payload typed into a form on our websites',1,5,1,'CRITICAL' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1190');

INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Script Injection (XSS) Attempt','T1059.007','Script payload typed into a form on our websites',1,5,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1059.007');

INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Password Spraying','T1110.003','Failed logins for many different usernames from one IP',4,5,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1110.003');

INSERT INTO detection_rules (rule_name, mitre_id, description, threshold_count, time_window_minutes, enabled, severity)
SELECT 'Sensitive Path Scanning','T1595.003','Requests for hidden or sensitive addresses from one IP',3,2,1,'HIGH' FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM detection_rules WHERE mitre_id='T1595.003');
