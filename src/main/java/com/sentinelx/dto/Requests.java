package com.sentinelx.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Request payloads for the REST API. */
public final class Requests {
    private Requests() {}

    public record Generate(String scenario) {}

    public record Status(@NotBlank String status) {}

    public record Note(@NotBlank @Size(max = 4000) String note) {}

    public record IncidentCreate(@NotBlank @Size(max = 200) String title, @Size(max = 4000) String description,
                                 @NotBlank String severity, Long alertId) {}

    public record IncidentUpdate(@Size(max = 4000) String description, String severity, String status) {}

    public record Assign(String assignee) {}

    public record LinkAlert(@NotNull Long alertId) {}

    public record RuleEdit(@NotNull @Min(1) @Max(1000) Integer thresholdCount,
                           @NotNull @Min(1) @Max(1440) Integer timeWindowMinutes) {}

    public record RuleToggle(boolean enabled) {}

    public record Settings(@Size(max = 100) String displayName, @NotNull @Min(2) @Max(300) Integer refreshIntervalSeconds,
                           @NotBlank @Pattern(regexp = "dark|midnight|crimson") String theme,
                           @Email @Size(max = 190) String email) {}

    /** Admin response to a live alert: IGNORE, BLOCK or WATCH; minutes applies to BLOCK (0 or null = permanent). */
    public record Respond(@NotBlank String action, @Min(0) @Max(525600) Integer minutes) {}

    public record BlockIp(@NotBlank @Size(max = 64) String ip, @Min(0) @Max(525600) Integer minutes, @Size(max = 250) String reason) {}
}
