-- Change type `configuration` (contracts deployment 0.3.0; D48 G6): a change to a sensitive setting of
-- module-configuration, approved for exactly the setting's key, Silo and value. Migrations only add.
INSERT INTO silokit_change_types (type) VALUES ('configuration');
