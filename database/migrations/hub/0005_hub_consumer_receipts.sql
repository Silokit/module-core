-- Consumer receipts for Hub-scoped events. Migrations only add. UNTESTED until PostgreSQL runs.
CREATE TABLE silokit_hub_consumer_receipts (
    consumer     text        NOT NULL CHECK (consumer <> ''),
    event_id     text        NOT NULL CHECK (event_id ~ '^evt_[0-9A-HJKMNP-TV-Z]{26}$'),
    processed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, event_id)
);
