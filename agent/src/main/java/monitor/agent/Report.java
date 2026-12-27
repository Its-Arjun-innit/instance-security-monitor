package monitor.agent;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** What the API expects. A null list means "could not be read"; the reason is then in problems. */
record Report(UUID reportId, Instant collectedAt, String os, List<OpenPort> openPorts,
              List<RunningProcess> processes, List<FailedLogin> failedLogins, List<String> problems) {

    record OpenPort(int port, String address, Long pid) {}

    record RunningProcess(long pid, String name, String user) {}

    record FailedLogin(String eventId, Instant occurredAt, String username, String sourceIp) {}

    /**
     * Attackers choose some of these strings, such as login names. Without this, an over-long name
     * or a control character could make the API reject the whole report and hide everything in it.
     */
    static String clean(String text, int maxLength) {
        String printable = text.replaceAll("[\\p{Cntrl}\\p{Cs}]", "?").strip();
        if (printable.isEmpty()) {
            return "-";
        }
        return printable.codePointCount(0, printable.length()) <= maxLength ? printable
                : printable.substring(0, printable.offsetByCodePoints(0, maxLength));
    }
}
