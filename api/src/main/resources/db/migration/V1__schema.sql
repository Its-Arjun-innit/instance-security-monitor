CREATE TABLE agents (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name           text        NOT NULL UNIQUE,
    token_hash     bytea       NOT NULL UNIQUE,
    os             text,
    expected_ports int[],      -- NULL until the detector sets it from the first report
    problems       text[]      NOT NULL DEFAULT '{}',  -- what the agent could not read last time
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz
);

-- Doubles as the queue: a row with processed_at IS NULL is waiting for the detector.
CREATE TABLE reports (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent_id     bigint      NOT NULL REFERENCES agents (id),
    report_id    uuid        NOT NULL,  -- chosen by the agent, so a resend is harmless
    received_at  timestamptz NOT NULL DEFAULT now(),
    payload      jsonb       NOT NULL,
    processed_at timestamptz,
    attempts     int         NOT NULL DEFAULT 0,
    last_error   text,
    UNIQUE (agent_id, report_id)
);
CREATE INDEX reports_waiting ON reports (id) WHERE processed_at IS NULL;
CREATE INDEX reports_by_agent ON reports (agent_id, id DESC);

CREATE TABLE failed_logins (
    agent_id    bigint      NOT NULL REFERENCES agents (id),
    event_id    text        NOT NULL,
    occurred_at timestamptz NOT NULL,
    username    text        NOT NULL,
    source_ip   text        NOT NULL,
    PRIMARY KEY (agent_id, event_id)
);
CREATE INDEX failed_logins_by_time ON failed_logins (agent_id, occurred_at);

CREATE TABLE alerts (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent_id       bigint      NOT NULL REFERENCES agents (id),
    rule           text        NOT NULL,
    severity       text        NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'LOW')),
    subject        text        NOT NULL,  -- the port or process; tells alerts of one rule apart
    message        text        NOT NULL,
    first_seen_at  timestamptz NOT NULL,
    last_seen_at   timestamptz NOT NULL,
    last_report_id bigint      NOT NULL,  -- no foreign key: reports are deleted after 7 days
    resolved_at    timestamptz
);
CREATE INDEX alerts_by_subject ON alerts (agent_id, rule, subject, id DESC);
