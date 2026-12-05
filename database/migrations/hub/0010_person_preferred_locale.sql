-- A PERSON's optional preferred locale (contracts identity 1.0.0-rc.3, rule localization.preference; D50 L2):
-- personal data in the Hub, set only through the PERSON directory, cleared on erasure. A canonical
-- `language[-Script][-REGION]` tag (contracts common/locale). Migrations only add.
ALTER TABLE silokit_persons
    ADD COLUMN preferred_locale text NULL
        CHECK (preferred_locale IS NULL OR preferred_locale ~ '^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$');
