package monitor.api;

import java.security.Principal;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
class DashboardController {

    record Alert(long id, String machine, String rule, String severity, String message,
                 Instant firstSeenAt, Instant lastSeenAt, Instant resolvedAt) {}

    /** waiting and failed count reports the detector hasn't handled, so a stopped detector is noticeable. */
    record Machine(long id, String name, String os, Instant lastSeenAt, List<String> problems,
                   List<Integer> expectedPorts, int waiting, int failed) {}

    record NewMachine(@NotBlank @Size(max = 100) String name) {}

    record ExpectedPorts(@NotNull @Size(max = 5000) List<@NotNull @Min(1) @Max(65535) Integer> ports) {}

    private final JdbcClient db;

    DashboardController(JdbcClient db) {
        this.db = db;
    }

    @GetMapping("/me")
    Map<String, String> me(Principal user) {
        return Map.of("username", user.getName());
    }

    // ponytail: the 500 most severe, no paging; add paging if anyone has more alerts than that
    @GetMapping("/alerts")
    List<Alert> alerts(@RequestParam(defaultValue = "false") boolean resolved) {
        return db.sql("""
                SELECT l.*, a.name AS machine FROM alerts l JOIN agents a ON a.id = l.agent_id
                WHERE (l.resolved_at IS NOT NULL) = ?
                ORDER BY array_position(ARRAY['CRITICAL', 'HIGH', 'LOW'], l.severity), l.last_seen_at DESC, l.id DESC
                LIMIT 500""")
                .param(resolved)
                .query((rs, row) -> new Alert(rs.getLong("id"), rs.getString("machine"), rs.getString("rule"),
                        rs.getString("severity"), rs.getString("message"), instant(rs, "first_seen_at"),
                        instant(rs, "last_seen_at"), instant(rs, "resolved_at")))
                .list();
    }

    @PostMapping("/alerts/{id}/resolve")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void resolve(@PathVariable long id) {
        requireFound(db.sql("UPDATE alerts SET resolved_at = coalesce(resolved_at, now()) WHERE id = ?")
                .param(id).update());
    }

    @GetMapping("/machines")
    List<Machine> machines() {
        return db.sql("""
                SELECT a.*, r.waiting, r.failed
                FROM agents a CROSS JOIN LATERAL (
                    SELECT count(*) FILTER (WHERE attempts < 5) AS waiting,
                           count(*) FILTER (WHERE attempts >= 5) AS failed
                    FROM reports WHERE agent_id = a.id AND processed_at IS NULL) r
                ORDER BY a.name""")
                .query((rs, row) -> new Machine(rs.getLong("id"), rs.getString("name"), rs.getString("os"),
                        instant(rs, "last_seen_at"), list(rs, "problems", String[].class),
                        list(rs, "expected_ports", Integer[].class), rs.getInt("waiting"), rs.getInt("failed")))
                .list();
    }

    /** The only time the token is visible: just its hash is stored. */
    @PostMapping("/machines")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, String> add(@Valid @RequestBody NewMachine machine) {
        String token = Tokens.create();
        db.sql("INSERT INTO agents (name, token_hash) VALUES (?, ?)")
                .params(machine.name().strip(), Tokens.hash(token)).update();
        return Map.of("token", token);
    }

    @PostMapping("/machines/{id}/token")
    Map<String, String> replaceToken(@PathVariable long id) {
        String token = Tokens.create();
        requireFound(db.sql("UPDATE agents SET token_hash = ? WHERE id = ?").params(Tokens.hash(token), id).update());
        return Map.of("token", token);
    }

    @PutMapping("/machines/{id}/expected-ports")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void expectedPorts(@PathVariable long id, @Valid @RequestBody ExpectedPorts expected) {
        int[] ports = expected.ports().stream().mapToInt(Integer::intValue).distinct().sorted().toArray();
        requireFound(db.sql("UPDATE agents SET expected_ports = ? WHERE id = ?").params(ports, id).update());
    }

    private static void requireFound(int rows) {
        if (rows == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime time = rs.getObject(column, OffsetDateTime.class);
        return time == null ? null : time.toInstant();
    }

    private static <T> List<T> list(ResultSet rs, String column, Class<T[]> type) throws SQLException {
        Array array = rs.getArray(column);
        return array == null ? null : List.of(type.cast(array.getArray()));
    }
}
