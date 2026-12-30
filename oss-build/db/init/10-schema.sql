-- Encrypp backend schema. Applied once by the Postgres image on first start.

CREATE TABLE webhook_deliveries (
    delivery_id text PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now(),
    event       text NOT NULL
);

CREATE TABLE release_requests (
    id          bigserial PRIMARY KEY,
    tag         text NOT NULL UNIQUE,
    sha         text,                                  -- as claimed by the webhook; the worker re-checks it with GitHub
    source      text NOT NULL CHECK (source IN ('webhook', 'daily')),
    status      text NOT NULL DEFAULT 'requested'
                CHECK (status IN ('requested', 'claimed', 'deployed', 'published', 'rejected', 'failed')),
    detail      text NOT NULL DEFAULT '',
    attempts    integer NOT NULL DEFAULT 0,             -- runs started; the daily retry stops after a few
    checkout    text,                                    -- folder of the verified checkout while a deployed release waits for its export
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE run_steps (
    id          bigserial PRIMARY KEY,
    request_id  bigint NOT NULL REFERENCES release_requests (id),
    step        text NOT NULL,
    outcome     text NOT NULL CHECK (outcome IN ('ok', 'failed')),
    detail      text NOT NULL DEFAULT '',
    started_at  timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scheduler_state (
    name     text PRIMARY KEY,
    last_run timestamptz NOT NULL
);
