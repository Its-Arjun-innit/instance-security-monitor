package monitor.detector;

import java.time.Instant;
import java.util.List;

/** The parts of a stored report the rules use. A null list means the agent could not read that data. */
record Report(List<OpenPort> openPorts, List<RunningProcess> processes, List<FailedLogin> failedLogins) {

    record OpenPort(int port, String address, Long pid) {
        boolean reachableFromOutside() {
            return !(address.startsWith("127.") || address.equals("::1") || address.startsWith("::ffff:127."));
        }
    }

    record RunningProcess(long pid, String name) {}

    record FailedLogin(String eventId, Instant occurredAt, String username, String sourceIp) {}
}
