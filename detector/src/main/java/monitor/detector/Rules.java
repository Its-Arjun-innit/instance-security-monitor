package monitor.detector;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import monitor.detector.Report.FailedLogin;
import monitor.detector.Report.OpenPort;
import monitor.detector.Report.RunningProcess;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** The detection rules. Always called inside the transaction that holds the machine's lock. */
@Component
class Rules {
    private static final int LOGIN_LIMIT = 5;
    private static final Duration LOGIN_WINDOW = Duration.ofSeconds(60);
    private static final int FIRST_DYNAMIC_PORT = 49152;

    private final JdbcClient db;
    private final Set<String> suspicious;

    Rules(JdbcClient db, @Value("${monitor.suspicious-processes}") List<String> suspicious) {
        this.db = db;
        this.suspicious = suspicious.stream().map(Rules::normalise).collect(Collectors.toSet());
    }

    void apply(long reportId, long agentId, Report report) {
        if (report.openPorts() != null) {
            checkPorts(reportId, agentId, report);
        }
        if (report.processes() != null) {
            checkProcesses(reportId, agentId, report.processes());
        }
        if (report.failedLogins() != null) {
            checkLogins(reportId, agentId, report.failedLogins());
        }
    }

    // --- Unexpected open port ---

    private void checkPorts(long reportId, long agentId, Report report) {
        // One port can be listening on several addresses; that is still one finding.
        Map<Integer, List<OpenPort>> open = report.openPorts().stream()
                .filter(OpenPort::reachableFromOutside)
                .collect(Collectors.groupingBy(OpenPort::port));

        int[] ports = open.keySet().stream().mapToInt(Integer::intValue).sorted().toArray();
        db.sql("UPDATE agents SET expected_ports = ? WHERE id = ? AND expected_ports IS NULL")
                .params(ports, agentId).update();
        Set<Integer> expected = Set.copyOf(db.sql("SELECT unnest(expected_ports) FROM agents WHERE id = ?")
                .param(agentId).query(Integer.class).list());

        Map<Long, String> names = report.processes() == null ? Map.of() : report.processes().stream()
                .collect(Collectors.toMap(RunningProcess::pid, RunningProcess::name, (a, b) -> a));
        Long previous = previousReport(reportId, agentId, "openPorts");
        open.forEach((port, sockets) -> {
            if (expected.contains(port)) {
                return;
            }
            String addresses = sockets.stream().map(OpenPort::address).distinct().sorted()
                    .collect(Collectors.joining(", "));
            String owners = sockets.stream().map(OpenPort::pid).filter(Objects::nonNull).map(names::get)
                    .filter(Objects::nonNull).distinct().sorted().collect(Collectors.joining(", "));
            raise(reportId, previous, agentId, "UNEXPECTED_PORT", port >= FIRST_DYNAMIC_PORT ? "LOW" : "HIGH",
                    port.toString(), "Port " + port + " is open on " + addresses
                            + (owners.isEmpty() ? "" : " by " + owners));
        });
    }

    // --- Suspicious process ---

    private void checkProcesses(long reportId, long agentId, List<RunningProcess> processes) {
        Long previous = previousReport(reportId, agentId, "processes");
        processes.stream()
                .filter(process -> suspicious.contains(normalise(process.name())))
                .collect(Collectors.groupingBy(process -> normalise(process.name())))
                .forEach((name, found) -> raise(reportId, previous, agentId, "SUSPICIOUS_PROCESS", "CRITICAL", name,
                        "Process " + found.getFirst().name() + " is running (pid " + found.stream()
                                .map(process -> String.valueOf(process.pid())).limit(5)
                                .collect(Collectors.joining(", ")) + ")"));
    }

    private static String normalise(String name) {
        String lower = name.strip().toLowerCase(Locale.ROOT);
        return lower.endsWith(".exe") ? lower.substring(0, lower.length() - 4) : lower;
    }

    /** The last handled report that contained this data; one where the agent couldn't read it proves nothing. */
    private Long previousReport(long reportId, long agentId, String field) {
        return db.sql("""
                SELECT id FROM reports
                WHERE agent_id = ? AND id < ? AND processed_at IS NOT NULL
                  AND jsonb_typeof(payload -> ?) = 'array'
                ORDER BY id DESC LIMIT 1""")
                .params(agentId, reportId, field).query(Long.class).optional().orElse(null);
    }

    /**
     * If the previous report showed the same thing, this extends that alert, resolved or not.
     * Otherwise the condition is new, or went away and came back, and gets a new alert.
     */
    private void raise(long reportId, Long previousReportId, long agentId, String rule, String severity,
                       String subject, String message) {
        int extended = previousReportId == null ? 0 : db.sql("""
                UPDATE alerts SET last_seen_at = now(), last_report_id = ?, message = ?
                WHERE agent_id = ? AND rule = ? AND subject = ? AND last_report_id = ?""")
                .params(reportId, message, agentId, rule, subject, previousReportId).update();
        if (extended == 0) {
            insertAlert(reportId, agentId, rule, severity, subject, message, Instant.now(), Instant.now());
        }
    }

    // --- Failed logins ---

    private record Burst(Instant first, Instant last) {}

    private void checkLogins(long reportId, long agentId, List<FailedLogin> logins) {
        // Reports overlap on purpose, so most of these are usually known already.
        List<Instant> added = new ArrayList<>();
        for (FailedLogin login : logins) {
            int rows = db.sql("""
                    INSERT INTO failed_logins (agent_id, event_id, occurred_at, username, source_ip)
                    VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""")
                    .params(agentId, login.eventId(), utc(login.occurredAt()), login.username(), login.sourceIp())
                    .update();
            if (rows == 1) {
                added.add(login.occurredAt());
            }
        }
        if (added.isEmpty()) {
            return;
        }
        Instant from = added.stream().min(Instant::compareTo).get();
        Instant to = added.stream().max(Instant::compareTo).get();
        for (Burst burst : bursts(agentId, from, to)) {
            raiseBurst(reportId, agentId, burst);
        }
    }

    /** Finds every stretch with enough failures in one window that a login between from and to could be part of. */
    private List<Burst> bursts(long agentId, Instant from, Instant to) {
        List<Burst> hits = db.sql("""
                SELECT first, last FROM (
                    SELECT occurred_at AS last,
                           min(occurred_at) OVER w AS first,
                           count(*) OVER w AS failures
                    FROM failed_logins
                    WHERE agent_id = ? AND occurred_at BETWEEN ? AND ?
                    WINDOW w AS (ORDER BY occurred_at RANGE BETWEEN interval '60 seconds' PRECEDING AND CURRENT ROW)
                ) counted
                WHERE failures >= ? AND last >= ?
                ORDER BY last""")
                .params(agentId, utc(from.minus(LOGIN_WINDOW)), utc(to.plus(LOGIN_WINDOW)), LOGIN_LIMIT, utc(from))
                .query((rs, row) -> new Burst(rs.getObject("first", OffsetDateTime.class).toInstant(),
                        rs.getObject("last", OffsetDateTime.class).toInstant()))
                .list();
        List<Burst> merged = new ArrayList<>();
        for (Burst hit : hits) {
            if (!merged.isEmpty() && !hit.first().isAfter(merged.getLast().last())) {
                merged.add(new Burst(merged.removeLast().first(), hit.last()));
            } else {
                merged.add(hit);
            }
        }
        return merged;
    }

    private void raiseBurst(long reportId, long agentId, Burst burst) {
        record Existing(long id, OffsetDateTime firstSeenAt, OffsetDateTime lastSeenAt) {}
        var existing = db.sql("""
                SELECT id, first_seen_at, last_seen_at FROM alerts
                WHERE agent_id = ? AND rule = 'FAILED_LOGINS' AND first_seen_at <= ? AND last_seen_at >= ?
                ORDER BY id DESC LIMIT 1""")
                .params(agentId, utc(burst.last()), utc(burst.first()))
                .query(Existing.class).optional();
        if (existing.isEmpty()) {
            insertAlert(reportId, agentId, "FAILED_LOGINS", "HIGH", "burst", describe(agentId, burst),
                    burst.first(), burst.last());
            return;
        }
        Instant first = min(existing.get().firstSeenAt().toInstant(), burst.first());
        Instant last = max(existing.get().lastSeenAt().toInstant(), burst.last());
        db.sql("UPDATE alerts SET first_seen_at = ?, last_seen_at = ?, last_report_id = ?, message = ? WHERE id = ?")
                .params(utc(first), utc(last), reportId, describe(agentId, new Burst(first, last)), existing.get().id())
                .update();
    }

    private String describe(long agentId, Burst burst) {
        int count = db.sql("""
                SELECT count(*) FROM failed_logins WHERE agent_id = ? AND occurred_at BETWEEN ? AND ?""")
                .params(agentId, utc(burst.first()), utc(burst.last())).query(Integer.class).single();
        long seconds = Math.max(1, Duration.between(burst.first(), burst.last()).toSeconds());
        return count + " failed logins in " + seconds + (seconds == 1 ? " second" : " seconds")
                + ". Accounts: " + top(agentId, burst, "username") + ". From: " + top(agentId, burst, "source_ip");
    }

    /** column is one of two constants above, never input. */
    private String top(long agentId, Burst burst, String column) {
        List<String> values = db.sql("SELECT " + column + " FROM failed_logins"
                        + " WHERE agent_id = ? AND occurred_at BETWEEN ? AND ?"
                        + " GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 6")
                .params(agentId, utc(burst.first()), utc(burst.last())).query(String.class).list();
        return String.join(", ", values.subList(0, Math.min(5, values.size()))) + (values.size() > 5 ? " and others" : "");
    }

    private void insertAlert(long reportId, long agentId, String rule, String severity, String subject,
                             String message, Instant first, Instant last) {
        db.sql("""
                INSERT INTO alerts (agent_id, rule, severity, subject, message, first_seen_at, last_seen_at, last_report_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""")
                .params(agentId, rule, severity, subject, message, utc(first), utc(last), reportId).update();
    }

    /** The PostgreSQL driver accepts OffsetDateTime but not Instant. */
    private static OffsetDateTime utc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant min(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }

    private static Instant max(Instant a, Instant b) {
        return a.isAfter(b) ? a : b;
    }
}
