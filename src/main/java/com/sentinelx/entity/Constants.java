package com.sentinelx.entity;

import java.util.List;

/** Shared string constants for event types, severities and workflow statuses. */
public final class Constants {
    private Constants() {}

    public static final String FAILED_LOGIN = "FAILED_LOGIN";
    public static final String SUCCESSFUL_LOGIN = "SUCCESSFUL_LOGIN";
    public static final String FIREWALL_BLOCKED = "FIREWALL_BLOCKED";
    public static final String SUSPICIOUS_ENDPOINT = "SUSPICIOUS_ENDPOINT_EXECUTION";
    public static final String UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS";
    public static final String SUSPICIOUS_NETWORK = "SUSPICIOUS_NETWORK_ACTIVITY";

    public static final String FAILED_PASSWORD_RESET = "FAILED_PASSWORD_RESET";
    public static final String SQL_INJECTION = "SQL_INJECTION_ATTEMPT";
    public static final String XSS_ATTEMPT = "XSS_ATTEMPT";
    public static final String PATH_PROBE = "SENSITIVE_PATH_PROBE";

    /** Types the simulator can generate. */
    public static final List<String> EVENT_TYPES = List.of(FAILED_LOGIN, SUCCESSFUL_LOGIN, FIREWALL_BLOCKED,
            SUSPICIOUS_ENDPOINT, UNAUTHORIZED_ACCESS, SUSPICIOUS_NETWORK);
    /** Every type that can appear in the event stream (simulated or live). */
    public static final List<String> ALL_EVENT_TYPES = List.of(FAILED_LOGIN, SUCCESSFUL_LOGIN, FIREWALL_BLOCKED,
            SUSPICIOUS_ENDPOINT, UNAUTHORIZED_ACCESS, SUSPICIOUS_NETWORK, FAILED_PASSWORD_RESET,
            SQL_INJECTION, XSS_ATTEMPT, PATH_PROBE);

    /** Login realms watched by live monitoring. */
    public static final String REALM_SOC = "SOC";
    public static final String REALM_PORTAL = "PORTAL";

    public static final String RESPONSE_IGNORED = "IGNORED";
    public static final String RESPONSE_BLOCKED = "BLOCKED";
    public static final String RESPONSE_WATCHING = "WATCHING";
    public static final List<String> SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");

    public static final String OPEN = "OPEN";
    public static final String ACKNOWLEDGED = "ACKNOWLEDGED";
    public static final String INVESTIGATING = "INVESTIGATING";
    public static final String RESOLVED = "RESOLVED";
    public static final List<String> ALERT_STATUSES = List.of(OPEN, ACKNOWLEDGED, INVESTIGATING, RESOLVED);
    public static final List<String> INCIDENT_STATUSES = List.of(OPEN, INVESTIGATING, RESOLVED);

    public static final String ROLE_ADMIN = "ADMIN";
    public static final String ROLE_ANALYST = "ANALYST";
}
