package monitor.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.util.UUID;

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(properties = {"spring.datasource.password=unused", "spring.security.user.password=test-only"})
@AutoConfigureMockMvc
class ApiTest {
    static final EmbeddedPostgres PG = startPostgres();

    @Autowired MockMvc mvc;
    @Autowired JdbcClient db;
    String token;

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
    void addMachine() {
        db.sql("TRUNCATE agents CASCADE").update();
        token = Tokens.create();
        db.sql("INSERT INTO agents (name, token_hash) VALUES ('web-1', ?)").param(Tokens.hash(token)).update();
    }

    static String report(UUID id, String ports) {
        return """
                {"reportId":"%s","collectedAt":"2026-01-01T00:00:00Z","os":"Linux","openPorts":%s,
                 "processes":null,"failedLogins":[],"problems":["processes: denied"]}""".formatted(id, ports);
    }

    ResultActions send(String token, String body) throws Exception {
        return mvc.perform(post("/api/agent/reports").header("Authorization", "Bearer " + token)
                .contentType("application/json").content(body));
    }

    int reports() {
        return db.sql("SELECT count(*) FROM reports").query(Integer.class).single();
    }

    @Test
    void savesAReportOnceEvenWhenResent() throws Exception {
        String body = report(UUID.randomUUID(), "[{\"port\":22,\"address\":\"0.0.0.0\",\"pid\":7}]");
        send(token, body).andExpect(status().isAccepted());
        send(token, body).andExpect(status().isAccepted());

        assertThat(reports()).isEqualTo(1);
        assertThat(db.sql("SELECT (payload->'openPorts'->0->>'port')::int FROM reports").query(Integer.class).single())
                .isEqualTo(22);
        mvc.perform(get("/api/machines").with(user("admin")))
                .andExpect(jsonPath("$[0].problems[0]").value("processes: denied"))
                .andExpect(jsonPath("$[0].lastSeenAt").isNotEmpty())
                .andExpect(jsonPath("$[0].waiting").value(1));
    }

    @Test
    void rejectsMissingAndWrongTokens() throws Exception {
        String body = report(UUID.randomUUID(), "[]");
        mvc.perform(post("/api/agent/reports").contentType("application/json").content(body))
                .andExpect(status().isUnauthorized());
        send(Tokens.create(), body).andExpect(status().isUnauthorized());
        // A dashboard login is not an agent token.
        mvc.perform(post("/api/agent/reports").with(user("admin")).with(csrf())
                .contentType("application/json").content(body)).andExpect(status().isUnauthorized());
        assertThat(reports()).isZero();
    }

    @Test
    void rejectsBadReports() throws Exception {
        UUID id = UUID.randomUUID();
        send(token, report(id, "[{\"port\":70000,\"address\":\"0.0.0.0\"}]")).andExpect(status().isBadRequest());
        send(token, report(id, "[{\"port\":22,\"address\":\"\"}]")).andExpect(status().isBadRequest());
        send(token, report(id, "[null]")).andExpect(status().isBadRequest());
        send(token, report(id, "[{\"port\":22,\"address\":\"\\u0000\"}]")).andExpect(status().isBadRequest());
        send(token, "not json").andExpect(status().isBadRequest());
        send(token, " ".repeat(AgentFilter.MAX_BYTES + 1)).andExpect(status().isContentTooLarge());
        assertThat(reports()).isZero();
    }

    @Test
    void dashboardNeedsLoginAndCsrfToken() throws Exception {
        for (String path : new String[] {"/api/me", "/api/alerts", "/api/machines"}) {
            mvc.perform(get(path)).andExpect(status().isUnauthorized());
            // An agent token must not open the dashboard.
            mvc.perform(get(path).header("Authorization", "Bearer " + token)).andExpect(status().isUnauthorized());
        }
        mvc.perform(post("/api/machines").with(user("admin")).contentType("application/json")
                .content("{\"name\":\"x\"}")).andExpect(status().isForbidden());
        mvc.perform(post("/api/login").with(csrf()).param("username", "admin").param("password", "wrong"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/login").with(csrf()).param("username", "admin").param("password", "test-only"))
                .andExpect(status().isNoContent());
    }

    @Test
    void replacingATokenStopsTheOldOne() throws Exception {
        long id = db.sql("SELECT id FROM agents").query(Long.class).single();
        mvc.perform(post("/api/machines/{id}/token", id).with(user("admin")).with(csrf())).andExpect(status().isOk());
        send(token, report(UUID.randomUUID(), "[]")).andExpect(status().isUnauthorized());
    }

    @Test
    void managesMachinesAndAlerts() throws Exception {
        mvc.perform(post("/api/machines").with(user("admin")).with(csrf()).contentType("application/json")
                .content("{\"name\":\"web-1\"}")).andExpect(status().isConflict());

        long id = db.sql("SELECT id FROM agents").query(Long.class).single();
        mvc.perform(put("/api/machines/{id}/expected-ports", id).with(user("admin")).with(csrf())
                .contentType("application/json").content("{\"ports\":[443,22,22]}")).andExpect(status().isNoContent());
        mvc.perform(get("/api/machines").with(user("admin")))
                .andExpect(jsonPath("$[0].expectedPorts[0]").value(22))
                .andExpect(jsonPath("$[0].expectedPorts.length()").value(2));

        for (String severity : new String[] {"LOW", "CRITICAL", "HIGH"}) {
            db.sql("""
                    INSERT INTO alerts (agent_id, rule, severity, subject, message, first_seen_at, last_seen_at, last_report_id)
                    VALUES (?, 'UNEXPECTED_PORT', ?, '1', 'm', now(), now(), 1)""").params(id, severity).update();
        }
        mvc.perform(get("/api/alerts").with(user("admin")))
                .andExpect(jsonPath("$[*].severity").value(org.hamcrest.Matchers.contains("CRITICAL", "HIGH", "LOW")));

        long alert = db.sql("SELECT id FROM alerts WHERE severity = 'HIGH'").query(Long.class).single();
        mvc.perform(post("/api/alerts/{id}/resolve", alert).with(user("admin")).with(csrf()))
                .andExpect(status().isNoContent());
        mvc.perform(get("/api/alerts").with(user("admin"))).andExpect(jsonPath("$.length()").value(2));
        mvc.perform(get("/api/alerts?resolved=true").with(user("admin")))
                .andExpect(jsonPath("$[0].severity").value("HIGH"));
        mvc.perform(post("/api/alerts/999999/resolve").with(user("admin")).with(csrf()))
                .andExpect(status().isNotFound()).andExpect(content().string(""));
    }
}
