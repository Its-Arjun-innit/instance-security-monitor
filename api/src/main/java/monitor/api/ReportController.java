package monitor.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

@RestController
class ReportController {

    /** A null list means the agent could not read that data, which is different from an empty one. */
    record Report(
            @NotNull UUID reportId,
            @NotNull Instant collectedAt,
            @NotBlank @Size(max = 100) String os,
            @Size(max = 5000) List<@NotNull @Valid OpenPort> openPorts,
            @Size(max = 5000) List<@NotNull @Valid RunningProcess> processes,
            @Size(max = 1000) List<@NotNull @Valid FailedLogin> failedLogins,
            @NotNull @Size(max = 20) List<@NotBlank @Size(max = 300) String> problems) {}

    record OpenPort(@Min(1) @Max(65535) int port, @NotBlank @Size(max = 100) String address, Long pid) {}

    record RunningProcess(long pid, @NotBlank @Size(max = 200) String name, @Size(max = 200) String user) {}

    record FailedLogin(
            @NotBlank @Size(max = 300) String eventId,
            @NotNull Instant occurredAt,
            @NotNull @Size(max = 200) String username,
            @NotNull @Size(max = 200) String sourceIp) {}

    private final JdbcClient db;
    private final JsonMapper json;

    ReportController(JdbcClient db, JsonMapper json) {
        this.db = db;
        this.json = json;
    }

    @PostMapping("/api/agent/reports")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Transactional
    public void receive(@AuthenticationPrincipal Long agentId, @Valid @RequestBody Report report) {
        db.sql("""
                INSERT INTO reports (agent_id, report_id, payload) VALUES (?, ?, ?::jsonb)
                ON CONFLICT (agent_id, report_id) DO NOTHING""")
                .params(agentId, report.reportId(), json.writeValueAsString(report))
                .update();
        db.sql("UPDATE agents SET last_seen_at = now(), os = ?, problems = ? WHERE id = ?")
                .params(report.os(), report.problems().toArray(String[]::new), agentId)
                .update();
    }
}
