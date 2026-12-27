package monitor.agent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import monitor.agent.Report.FailedLogin;
import monitor.agent.Report.OpenPort;
import monitor.agent.Report.RunningProcess;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class AgentTest {

    @Test
    void readsNetstatInAnyLanguage() {
        assertEquals(List.of(new OpenPort(135, "0.0.0.0", 2032L), new OpenPort(5432, "127.0.0.1", 88L),
                new OpenPort(445, "::", 4L)), Parsers.netstat("""

                Active Connections

                  Proto  Local Address          Foreign Address        State           PID
                  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       2032
                  TCP    127.0.0.1:5432         0.0.0.0:0              ABHÖREN         88
                  TCP    10.0.0.5:50123         93.184.216.34:443      ESTABLISHED     900
                  TCP    [::]:445               [::]:0                 LISTENING       4
                  UDP    0.0.0.0:123            *:*                                    55
                """));
    }

    @Test
    void readsSs() {
        assertEquals(List.of(new OpenPort(53, "127.0.0.53", null), new OpenPort(22, "::", null),
                new OpenPort(8080, "*", null)), Parsers.ss("""
                LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*
                LISTEN 0      128             [::]:22           [::]:*
                LISTEN 0      100                *:8080            *:*
                """));
    }

    @Test
    void readsTasklist() {
        assertEquals(Map.of(4L, "System", 712L, "my, app.exe"), Parsers.tasklist("""
                "System","4","Services","0","6,160 K"
                "my, app.exe","712","Console","1","88 K"
                """));
    }

    @Test
    void readsWindowsEventsEvenWithIllegalCharacters() throws Exception {
        String event = """
                <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID>\
                <TimeCreated SystemTime='2026-01-01T00:00:00.1234567Z'/><EventRecordID>42</EventRecordID></System>\
                <EventData><Data Name='SubjectUserName'>PC$</Data><Data Name='TargetUserName'>ad&#x1;min &amp; co</Data>\
                <Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>""";
        assertEquals(List.of(new FailedLogin("42@2026-01-01T00:00:00.1234567Z",
                        Instant.parse("2026-01-01T00:00:00.1234567Z"), "admin & co", "203.0.113.9")),
                Parsers.securityEvents("\uFEFF<Events>" + event + "</Events>"));
        assertEquals(List.of(), Parsers.securityEvents("\uFEFF<Events></Events>"));
        assertEquals(List.of(), Parsers.securityEvents(""));
    }

    static String entry(String message) {
        return "{\"__CURSOR\":\"s=1;i=2\",\"__REALTIME_TIMESTAMP\":\"1767225600000001\",\"MESSAGE\":" + message + "}\n";
    }

    @Test
    void readsJournalAndIsNotFooledByCraftedNames() {
        Instant time = Instant.parse("2026-01-01T00:00:00.000001Z");
        assertEquals(List.of(
                new FailedLogin("s=1;i=2", time, "root", "203.0.113.9"),
                new FailedLogin("s=1;i=2", time, "x from 10.0.0.1 port 1 ssh2", "203.0.113.9"),
                new FailedLogin("s=1;i=2", time, "-", "2001:db8::1"),
                new FailedLogin("s=1;i=2", time, "a?b", "1.2.3.4")), Parsers.journal(
                entry("\"Failed password for root from 203.0.113.9 port 50000 ssh2\"")
                + entry("\"Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 50000 ssh2\"")
                + entry("\"Failed password for invalid user  from 2001:db8::1 port 50000 ssh2\"")
                + entry(java.util.Arrays.toString("Failed password for a\u0001b from 1.2.3.4 port 5 ssh2".getBytes()))
                + entry("\"Accepted password for root from 203.0.113.9 port 50000 ssh2\"")
                + entry("\"Failed publickey for root from 203.0.113.9 port 50000 ssh2\"")
                + entry("null")));
    }

    @Test
    void cleansAttackerControlledText() {
        assertEquals("a?b", Report.clean("a\u0000b", 10));
        assertEquals("-", Report.clean("  ", 10));
        assertEquals("abc", Report.clean("abcdef", 3));
    }

    @Test
    void sendsTheTokenOnlyOverHttpsOrToThisMachine() {
        assertTrue(Agent.safeForToken(URI.create("https://monitor.example.com")));
        assertTrue(Agent.safeForToken(URI.create("http://localhost:8080")));
        assertTrue(Agent.safeForToken(URI.create("http://[::1]:8080")));
        assertFalse(Agent.safeForToken(URI.create("http://monitor.example.com")));
        assertFalse(Agent.safeForToken(URI.create("http://localhost.example.com")));
        assertFalse(Agent.safeForToken(URI.create("localhost:8080")));
    }

    @Test
    void dropsProcessesFromAnOversizedReport() {
        var many = Collections.nCopies(5000, new RunningProcess(1, "x".repeat(100), "y".repeat(100)));
        var json = new JsonMapper().readTree(Agent.toJson(new Report(UUID.randomUUID(), Instant.now(), "os",
                List.of(new OpenPort(22, "::", null)), many, List.of(), List.of())));
        assertTrue(json.get("processes").isNull());
        assertEquals(22, json.get("openPorts").get(0).get("port").asInt());
        assertEquals(1, json.get("problems").size());
    }

    /** Runs the real commands on whatever machine this is. Failed logins may need more rights than the test has. */
    @Test
    void collectsFromThisMachine() {
        Report report = Collector.collect();
        assertNotNull(report.openPorts(), () -> report.problems().toString());
        assertTrue(report.processes().stream().anyMatch(p -> p.pid() == ProcessHandle.current().pid()));
        if (report.failedLogins() == null) {
            assertEquals(1, report.problems().size());
        }
        assertNull(System.getenv("MONITOR_TEST_SHOW") == null ? null : show(report));
    }

    private static Object show(Report report) {
        System.out.println(report.openPorts() + "\n" + report.processes().size() + " processes\n" + report.problems());
        return null;
    }
}
