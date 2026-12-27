package monitor.agent;

import static java.nio.charset.StandardCharsets.UTF_16LE;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import monitor.agent.Report.FailedLogin;
import monitor.agent.Report.OpenPort;
import monitor.agent.Report.RunningProcess;

/** Reads this machine's state. One source failing never stops the others from being reported. */
final class Collector {
    static final boolean WINDOWS = System.getProperty("os.name").startsWith("Windows");
    private static final int MAX_LOGINS = 1000;
    private static final int MAX_ITEMS = 5000;
    // Full paths, because the agent may run as administrator and must not pick up a planted netstat.exe.
    private static final String SYSTEM32 = System.getenv("SystemRoot") + "\\System32\\";
    private static final Charset CONSOLE = Charset.forName(System.getProperty("native.encoding"));

    private interface Source<T> {
        List<T> read() throws Exception;
    }

    private final List<String> problems = new ArrayList<>();

    static Report collect() {
        return new Collector().read();
    }

    private Report read() {
        var ports = attempt("open ports", Collector::openPorts);
        var processes = attempt("processes", Collector::processes);
        var logins = attempt("failed logins", this::failedLogins);
        String os = Report.clean(System.getProperty("os.name") + " " + System.getProperty("os.version"), 100);
        return new Report(UUID.randomUUID(), Instant.now(), os, ports, processes, logins, problems);
    }

    private <T> List<T> attempt(String what, Source<T> source) {
        try {
            return source.read();
        } catch (Exception e) {
            problem("Can't read " + what + ": " + (e.getMessage() == null ? e : e.getMessage()));
            return null;
        }
    }

    private void problem(String text) {
        problems.add(Report.clean(text.replaceAll("\\s+", " "), 300));
    }

    private static List<OpenPort> openPorts() throws Exception {
        List<OpenPort> ports = WINDOWS
                ? Parsers.netstat(Command.run(CONSOLE, SYSTEM32 + "netstat.exe", "-ano").outputOrFail())
                : Parsers.ss(Command.run(UTF_8, "ss", "-ltnH").outputOrFail());
        return ports.stream().distinct().limit(MAX_ITEMS).toList();
    }

    private static List<RunningProcess> processes() throws Exception {
        // Windows hides most program names from ProcessHandle unless the agent is an administrator; tasklist doesn't.
        var names = WINDOWS
                ? Parsers.tasklist(Command.run(CONSOLE, SYSTEM32 + "tasklist.exe", "/fo", "csv", "/nh").outputOrFail())
                : ProcessHandle.allProcesses().collect(Collectors.toMap(ProcessHandle::pid, Collector::name));
        return names.entrySet().stream().limit(MAX_ITEMS)
                .map(entry -> new RunningProcess(entry.getKey(), Report.clean(entry.getValue(), 100),
                        ProcessHandle.of(entry.getKey()).flatMap(p -> p.info().user())
                                .map(user -> Report.clean(user, 100)).orElse(null)))
                .toList();
    }

    private static String name(ProcessHandle process) {
        return process.info().command().map(command -> Path.of(command).getFileName().toString()).orElseGet(() -> {
            try {
                // Readable for every process, unlike the program path, but cut to 15 characters.
                return Files.readString(Path.of("/proc/" + process.pid() + "/comm"));
            } catch (IOException e) {
                return "unknown";
            }
        });
    }

    // ponytail: always looks back 10 minutes instead of saving a position; a longer API outage loses events
    private List<FailedLogin> failedLogins() throws Exception {
        List<FailedLogin> logins;
        if (WINDOWS) {
            Command events = Command.run(UTF_16LE, SYSTEM32 + "wevtutil.exe", "qe", "Security",
                    "/q:*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 600000]]]",
                    "/f:xml", "/e:Events", "/uni:true", "/rd:true", "/c:" + MAX_LOGINS);
            if (events.exitCode() == 5) {  // ERROR_ACCESS_DENIED
                throw new IOException("run the agent as administrator");
            }
            logins = Parsers.securityEvents(events.outputOrFail());
        } else {
            Command journal = Command.run(UTF_8, "journalctl", "-t", "sshd", "-t", "sshd-session",
                    "--since", "10 minutes ago", "--no-pager", "-q", "-o", "json");
            logins = Parsers.journal(journal.outputOrFail());
            // Without permission journalctl still succeeds but silently leaves entries out.
            if (!canReadSystemJournal()) {
                problem("Failed logins may be missing: run the agent as root or add its user to the systemd-journal group");
            }
        }
        // Windows already stops at the newest 1000; the journal is oldest first, so keep its end.
        return logins.subList(Math.max(0, logins.size() - MAX_LOGINS), logins.size());
    }

    private static boolean canReadSystemJournal() throws Exception {
        List<String> groups = List.of(Command.run(UTF_8, "id", "-Gn").outputOrFail().strip().split("\\s+"));
        return groups.contains("systemd-journal") || groups.contains("adm")
                || Command.run(UTF_8, "id", "-u").outputOrFail().strip().equals("0");
    }
}
