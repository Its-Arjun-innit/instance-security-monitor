package monitor.detector;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest(properties = {
        "spring.datasource.password=unused",
        "spring.flyway.locations=filesystem:../api/src/main/resources/db/migration"})
@ActiveProfiles("test")
class DetectorTest {
    static final EmbeddedPostgres PG = startPostgres();
    static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

    @Autowired ReportQueue queue;
    @Autowired JdbcClient db;
    long agent;

    static EmbeddedPostgres startPostgres() {
        try {
            return EmbeddedPostgres.start();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> PG.getJdbcUrl("postgres", "postgres"));
        registry.add("spring.datasource.username", () -> "postgres");
    }

    @BeforeEach
    void clean() {
        db.sql("TRUNCATE agents, alerts CASCADE").update();
        agent = addAgent("web-1");
    }

    long addAgent(String name) {
        return db.sql("INSERT INTO agents (name, token_hash) VALUES (?, ?::bytea) RETURNING id")
                .params(name, name).query(Long.class).single();
    }

    void enqueue(long agent, String payload) {
        db.sql("INSERT INTO reports (agent_id, report_id, payload) VALUES (?, ?, ?::jsonb)")
                .params(agent, UUID.randomUUID(), payload).update();
    }

    void report(String payload) {
        enqueue(agent, payload);
        queue.drain();
    }

    static String ports(int... ports) {
        List<String> items = new ArrayList<>();
        for (int port : ports) {
            items.add("{\"port\":" + port + ",\"address\":\"0.0.0.0\",\"pid\":1}");
        }
        return "{\"openPorts\":[" + String.join(",", items) + "],\"processes\":[{\"pid\":1,\"name\":\"nc.exe\"}]}";
    }

    /** One failed login per given second; the event id is the second, so repeating one is the same event. */
    static String logins(int... seconds) {
        List<String> items = new ArrayList<>();
        for (int second : seconds) {
            items.add("""
                    {"eventId":"e%d","occurredAt":"%s","username":"root","sourceIp":"203.0.113.9"}"""
                    .formatted(second, T0.plusSeconds(second)));
        }
        return "{\"failedLogins\":[" + String.join(",", items) + "]}";
    }

    List<String> alerts() {
        return db.sql("SELECT severity || ' ' || subject || ' ' || message FROM alerts ORDER BY id")
                .query(String.class).list();
    }

    void resolveAll() {
        db.sql("UPDATE alerts SET resolved_at = now()").update();
    }

    @Test
    void firstReportSetsExpectedPortsAndLaterOnesAlert() {
        report(ports(22, 443));
        assertThat(alerts()).isEmpty();

        report(ports(22, 443, 4444, 50000));
        assertThat(alerts()).containsExactlyInAnyOrder(
                "HIGH 4444 Port 4444 is open on 0.0.0.0 by nc.exe",
                "LOW 50000 Port 50000 is open on 0.0.0.0 by nc.exe");
    }

    @Test
    void ignoresLoopbackPorts() {
        report(ports(22));
        report("""
                {"openPorts":[{"port":5000,"address":"127.0.0.53"},{"port":5001,"address":"::1"},
                              {"port":5002,"address":"::ffff:127.0.0.1"},{"port":5003,"address":"::"}]}""");
        assertThat(alerts()).singleElement().asString().startsWith("HIGH 5003");
    }

    @Test
    void resolvedPortAlertReturnsOnlyAfterThePortCloses() {
        report(ports(22));
        report(ports(22, 4444));
        resolveAll();
        report(ports(22, 4444));
        assertThat(alerts()).hasSize(1);

        // A failed scan says nothing about the port, so it must not count as closed.
        report("{\"openPorts\":null}");
        report(ports(22, 4444));
        assertThat(alerts()).hasSize(1);

        report(ports(22));
        report(ports(22, 4444));
        assertThat(alerts()).hasSize(2);
        assertThat(db.sql("SELECT count(*) FROM alerts WHERE resolved_at IS NULL").query(Integer.class).single())
                .isEqualTo(1);
    }

    @Test
    void flagsSuspiciousProcessEvenInTheFirstReport() {
        report("{\"processes\":[{\"pid\":7,\"name\":\"XMRig.exe\"},{\"pid\":8,\"name\":\"xmrig-manual.pdf\"}]}");
        assertThat(alerts()).containsExactly("CRITICAL xmrig Process XMRig.exe is running (pid 7)");
    }

    @Test
    void fiveFailedLoginsInAMinuteAlertButFourDoNot() {
        report(logins(0, 10, 20, 30));
        assertThat(alerts()).isEmpty();
        report(logins(300, 315, 330, 345, 361));  // five, but spread over 61 seconds
        assertThat(alerts()).isEmpty();
        report(logins(600, 615, 630, 645, 660));
        assertThat(alerts()).containsExactly(
                "HIGH burst 5 failed logins in 60 seconds. Accounts: root. From: 203.0.113.9");
    }

    @Test
    void countsLoginsAcrossReportsAndIgnoresRepeats() {
        report(logins(0, 10, 20));
        report(logins(0, 10, 20));
        assertThat(alerts()).isEmpty();
        report(logins(10, 20, 30, 40));
        assertThat(alerts()).singleElement().asString().contains("5 failed logins in 40 seconds");

        // More of the same burst extends the alert, even a resolved one; a later burst is a new alert.
        resolveAll();
        report(logins(40, 50));
        assertThat(alerts()).singleElement().asString().contains("6 failed logins in 50 seconds");
        report(logins(1000, 1001, 1002, 1003, 1004));
        assertThat(alerts()).hasSize(2);
    }

    @Test
    void findsABurstCompletedByALateEvent() {
        report(logins(10, 20, 30, 40));
        report(logins(5));
        assertThat(alerts()).singleElement().asString().contains("5 failed logins in 35 seconds");
    }

    @Test
    void setsAsideAReportThatKeepsFailing() {
        enqueue(agent, "{\"openPorts\":\"not a list\"}");
        enqueue(agent, ports(22));
        for (int i = 0; i < ReportQueue.MAX_ATTEMPTS; i++) {
            queue.drain();
        }
        assertThat(db.sql("SELECT count(*) FROM reports WHERE processed_at IS NULL AND last_error IS NOT NULL")
                .query(Integer.class).single()).isEqualTo(1);
        queue.drain();
        assertThat(db.sql("SELECT count(*) FROM reports WHERE processed_at IS NOT NULL")
                .query(Integer.class).single()).isEqualTo(1);
    }

    @RepeatedTest(5)
    void severalDetectorsHandleEachMachineInOrder() throws Exception {
        // Port 4444 stays open throughout, so any report handled twice or out of order adds an extra alert.
        List<Long> agents = List.of(agent, addAgent("web-2"), addAgent("web-3"));
        for (long id : agents) {
            enqueue(id, ports(22));
        }
        for (int i = 0; i < 40; i++) {
            for (long id : agents) {
                enqueue(id, ports(22, 4444));
            }
        }
        Callable<Void> detector = () -> {
            while (db.sql("SELECT count(*) FROM reports WHERE processed_at IS NULL").query(Integer.class).single() > 0) {
                queue.processNext();
            }
            return null;
        };
        try (var pool = Executors.newFixedThreadPool(4)) {
            for (var result : pool.invokeAll(List.of(detector, detector, detector, detector))) {
                result.get();
            }
        }
        assertThat(alerts()).hasSize(3);
        assertThat(db.sql("SELECT count(*) FROM reports WHERE attempts > 0").query(Integer.class).single()).isZero();
    }
}
