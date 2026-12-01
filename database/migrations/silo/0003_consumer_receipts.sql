-- Consumer receipts (spec 7.1; contracts event/consumer-receipt): unique on (consumer, event_id),
-- committed with the consumer's local effect. Migrations only add. UNTESTED until PostgreSQL runs.
CREATE TABLE silokit_consumer_receipts (
    silo_id      text        NOT NULL,
    consumer     text        NOT NULL CHECK (consumer <> ''),
    event_id     text        NOT NULL CHECK (event_id ~ '^evt_[0-9A-HJKMNP-TV-Z]{26}$'),
    processed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, event_id)
);
ALTER TABLE silokit_consumer_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE silokit_consumer_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY silokit_silo_isolation ON silokit_consumer_receipts
    USING (silo_id = silokit_current_silo()) WITH CHECK (silo_id = silokit_current_silo());
