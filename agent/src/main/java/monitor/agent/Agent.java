package monitor.agent;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Set;

import tools.jackson.databind.json.JsonMapper;

public class Agent {
    private static final int MAX_BYTES = 1_000_000;  // the API's limit
    private static final Set<String> THIS_MACHINE = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final JsonMapper JSON = new JsonMapper();

    public static void main(String[] args) throws InterruptedException {
        String token = System.getenv("MONITOR_TOKEN");
        URI api = URI.create(System.getenv().getOrDefault("MONITOR_URL", "http://localhost:8080"));
        long seconds = Long.parseLong(System.getenv().getOrDefault("MONITOR_INTERVAL_SECONDS", "60"));
        if (token == null || token.isBlank()) {
            exit("Set MONITOR_TOKEN to the token shown when you added this machine in the dashboard.");
        }
        if (!safeForToken(api)) {
            exit("MONITOR_URL must use https, otherwise anyone on the network could read the token.");
        }

        try (HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()) {
            while (true) {
                try {
                    send(http, api, token.strip(), Collector.collect());
                } catch (IOException e) {
                    log("Can't reach " + api + ": " + e);
                } catch (RuntimeException e) {
                    log("Report failed: " + e);
                }
                Thread.sleep(Duration.ofSeconds(seconds));
            }
        }
    }

    static boolean safeForToken(URI api) {
        return "https".equalsIgnoreCase(api.getScheme())
                || "http".equalsIgnoreCase(api.getScheme()) && THIS_MACHINE.contains(String.valueOf(api.getHost()));
    }

    private static void send(HttpClient http, URI api, String token, Report report)
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(api.resolve("/api/agent/reports"))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(toJson(report)))
                .build();
        int status = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
        log(status == 202 ? "Report sent" : status == 401 ? "The API rejected this token" : "The API answered " + status);
        report.problems().forEach(problem -> log("  " + problem));
    }

    /** Drops the process list if the report is too big, so ports and logins still get through. */
    static byte[] toJson(Report report) {
        byte[] body = JSON.writeValueAsString(report).getBytes(StandardCharsets.UTF_8);
        if (body.length <= MAX_BYTES) {
            return body;
        }
        var problems = new ArrayList<>(report.problems());
        problems.add("The process list was too large to send");
        return JSON.writeValueAsString(new Report(report.reportId(), report.collectedAt(), report.os(),
                report.openPorts(), null, report.failedLogins(), problems)).getBytes(StandardCharsets.UTF_8);
    }

    private static void log(String text) {
        System.out.println(LocalTime.now().truncatedTo(ChronoUnit.SECONDS) + " " + text);
    }

    private static void exit(String reason) {
        System.err.println(reason);
        System.exit(1);
    }
}
