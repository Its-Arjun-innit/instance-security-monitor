package monitor.detector;

import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/** Takes waiting reports out of the reports table and runs the rules on them. */
@Component
class ReportQueue {
    static final int MAX_ATTEMPTS = 5;  // the API's machine list counts failed reports with the same number

    private static final Logger log = LoggerFactory.getLogger(ReportQueue.class);

    private record Waiting(long id, String payload) {}

    private final JdbcClient db;
    private final TransactionTemplate transaction;
    private final JsonMapper json;
    private final Rules rules;

    ReportQueue(JdbcClient db, TransactionTemplate transaction, JsonMapper json, Rules rules) {
        this.db = db;
        this.transaction = transaction;
        this.json = json;
        this.rules = rules;
    }

    @Scheduled(fixedDelay = 1000)
    void drain() {
        while (processNext()) {
            // keep going until nothing is waiting, or until a report fails and should wait for the next run
        }
    }

    /** Returns true if a report was processed and there may be more. */
    boolean processNext() {
        long[] claimed = {0};
        try {
            return Boolean.TRUE.equals(transaction.execute(tx -> {
                Optional<Long> agent = lockAgent();
                if (agent.isEmpty()) {
                    return false;
                }
                // Empty if another detector finished this machine's last report just before we got the lock.
                oldestReport(agent.get()).ifPresent(waiting -> {
                    claimed[0] = waiting.id();
                    rules.apply(waiting.id(), agent.get(), json.readValue(waiting.payload(), Report.class));
                    db.sql("UPDATE reports SET processed_at = now(), last_error = NULL WHERE id = ?")
                            .param(waiting.id()).update();
                });
                return true;
            }));
        } catch (RuntimeException e) {
            if (claimed[0] == 0) {
                throw e;  // the database itself is unavailable; the scheduler logs it and tries again
            }
            log.error("Report {} failed", claimed[0], e);
            db.sql("UPDATE reports SET attempts = attempts + 1, last_error = ? WHERE id = ? AND processed_at IS NULL")
                    .params(String.valueOf(e), claimed[0]).update();
            return false;
        }
    }

    /**
     * Several detectors can run at once, but one machine's reports must be handled one at a time and
     * in order, which the rules rely on. So this locks a machine, not a report, and its oldest report
     * is looked up afterwards: a single query for both could skip a report that was locked a moment ago.
     */
    private Optional<Long> lockAgent() {
        return db.sql("""
                SELECT a.id FROM agents a
                WHERE EXISTS (SELECT FROM reports r
                              WHERE r.agent_id = a.id AND r.processed_at IS NULL AND r.attempts < ?)
                ORDER BY a.last_seen_at
                LIMIT 1
                FOR NO KEY UPDATE SKIP LOCKED""")
                .param(MAX_ATTEMPTS).query(Long.class).optional();
    }

    private Optional<Waiting> oldestReport(long agentId) {
        return db.sql("""
                SELECT id, payload::text AS payload FROM reports
                WHERE agent_id = ? AND processed_at IS NULL AND attempts < ?
                ORDER BY id LIMIT 1""")
                .params(agentId, MAX_ATTEMPTS).query(Waiting.class).optional();
    }

    @Scheduled(fixedDelay = 3_600_000)
    void deleteOldData() {
        db.sql("DELETE FROM reports WHERE processed_at < now() - interval '7 days'").update();
        db.sql("DELETE FROM failed_logins WHERE occurred_at < now() - interval '7 days'").update();
    }
}
