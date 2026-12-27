package monitor.agent;

import java.io.StringReader;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilderFactory;

import monitor.agent.Report.FailedLogin;
import monitor.agent.Report.OpenPort;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Turns command output into report data. Kept free of I/O so each format can be tested on any machine. */
final class Parsers {
    private static final JsonMapper JSON = new JsonMapper();
    private static final Pattern TASK = Pattern.compile("^\"(.*?)\",\"(\\d+)\",");

    // The name is whatever the attacker typed, so it may itself contain "from 1.2.3.4 port 5".
    // The greedy group and the closing $ make the last, genuine address win.
    private static final Pattern SSH_FAILURE = Pattern.compile(
            "^Failed (?:password|keyboard-interactive\\S*) for (?:invalid user )?(.*) from (\\S+) port \\d+(?: ssh2)?$",
            Pattern.DOTALL);

    // Also drops the byte order mark wevtutil starts with. Escaped control characters are illegal in XML and would make the parser reject every event.
    private static final Pattern BAD_XML = Pattern.compile("&#(?:x0*[01]?[0-9a-fA-F]|0*(?:[12]?[0-9]|3[01]));"
            + "|[^\\t\\n\\r\\x20-\\uD7FF\\uE000-\\uFEFE\\uFF00-\\uFFFD\\x{10000}-\\x{10FFFF}]");

    private Parsers() {}

    /** The state column is translated on non-English Windows; a listening socket's remote port is always 0. */
    static List<OpenPort> netstat(String output) {
        List<OpenPort> ports = new ArrayList<>();
        for (String line : output.lines().toList()) {
            String[] columns = line.strip().split("\\s+");
            if (columns.length >= 5 && columns[0].equals("TCP") && columns[2].endsWith(":0")) {
                ports.add(port(columns[1], Long.valueOf(columns[columns.length - 1])));
            }
        }
        return ports;
    }

    static List<OpenPort> ss(String output) {
        return output.lines().map(line -> line.strip().split("\\s+")).filter(columns -> columns.length >= 5)
                .map(columns -> port(columns[3], null)).toList();
    }

    private static OpenPort port(String socket, Long pid) {
        int colon = socket.lastIndexOf(':');
        String address = socket.substring(0, colon).replaceAll("[\\[\\]]|%.*", "");
        return new OpenPort(Integer.parseInt(socket.substring(colon + 1)), address, pid);
    }

    static Map<Long, String> tasklist(String output) {
        Map<Long, String> names = new LinkedHashMap<>();
        for (String line : output.lines().toList()) {
            Matcher task = TASK.matcher(line);
            if (task.find()) {
                names.put(Long.valueOf(task.group(2)), task.group(1));
            }
        }
        return names;
    }

    static List<FailedLogin> securityEvents(String xml) throws Exception {
        String safe = BAD_XML.matcher(xml).replaceAll("");
        if (safe.isBlank()) {
            return List.of();
        }
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var events = factory.newDocumentBuilder().parse(new InputSource(new StringReader(safe)))
                .getElementsByTagName("Event");
        List<FailedLogin> logins = new ArrayList<>();
        for (int i = 0; i < events.getLength(); i++) {
            Element event = (Element) events.item(i);
            String time = ((Element) event.getElementsByTagName("TimeCreated").item(0)).getAttribute("SystemTime");
            String record = event.getElementsByTagName("EventRecordID").item(0).getTextContent();
            // The record number restarts when the log is cleared, so the time is part of the id.
            logins.add(new FailedLogin(record + "@" + time, Instant.parse(time),
                    Report.clean(data(event, "TargetUserName"), 100), Report.clean(data(event, "IpAddress"), 100)));
        }
        return logins;
    }

    private static String data(Element event, String name) {
        var items = event.getElementsByTagName("Data");
        for (int i = 0; i < items.getLength(); i++) {
            if (((Element) items.item(i)).getAttribute("Name").equals(name)) {
                return items.item(i).getTextContent();
            }
        }
        return "";
    }

    static List<FailedLogin> journal(String output) {
        List<FailedLogin> logins = new ArrayList<>();
        for (String line : output.lines().filter(text -> !text.isBlank()).toList()) {
            JsonNode entry = JSON.readTree(line);
            Matcher failure = SSH_FAILURE.matcher(message(entry.path("MESSAGE")));
            if (failure.matches()) {
                long micros = Long.parseLong(entry.path("__REALTIME_TIMESTAMP").asString());
                logins.add(new FailedLogin(entry.path("__CURSOR").asString(),
                        Instant.EPOCH.plus(micros, ChronoUnit.MICROS),
                        Report.clean(failure.group(1), 100), Report.clean(failure.group(2), 100)));
            }
        }
        return logins;
    }

    /** journalctl prints a message with unprintable characters as an array of byte values. */
    private static String message(JsonNode message) {
        if (!message.isArray()) {
            return message.asString("");
        }
        byte[] bytes = new byte[message.size()];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) message.get(i).asInt();
        }
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }
}
