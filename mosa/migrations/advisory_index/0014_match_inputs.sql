-- One high-water mark per input, including withdrawn and replaced records.
CREATE TABLE input_changes (
    kind TEXT NOT NULL, first_key TEXT NOT NULL, second_key TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY (kind, first_key, second_key)
) WITHOUT ROWID;
CREATE TABLE index_identity (token TEXT PRIMARY KEY);
INSERT INTO index_identity VALUES (hex(randomblob(16)));

CREATE TRIGGER affected_packages_insert AFTER INSERT ON affected_packages BEGIN
    INSERT INTO input_changes VALUES ('package', NEW.ecosystem, NEW.name,
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;

CREATE TRIGGER affected_packages_delete AFTER DELETE ON affected_packages BEGIN
    INSERT INTO input_changes VALUES ('package', OLD.ecosystem, OLD.name,
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;

CREATE TRIGGER cpe_products_insert AFTER INSERT ON cpe_products BEGIN
    INSERT INTO input_changes VALUES ('product', NEW.vendor, NEW.product,
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;

CREATE TRIGGER cpe_products_delete AFTER DELETE ON cpe_products BEGIN
    INSERT INTO input_changes VALUES ('product', OLD.vendor, OLD.product,
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;

CREATE TRIGGER advisory_identifiers_insert AFTER INSERT ON advisory_identifiers BEGIN
    INSERT INTO input_changes VALUES ('identifier', NEW.identifier, '',
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;

CREATE TRIGGER advisory_identifiers_delete AFTER DELETE ON advisory_identifiers BEGIN
    INSERT INTO input_changes VALUES ('identifier', OLD.identifier, '',
        COALESCE((SELECT revision FROM mirror_revision WHERE id=1), 0) + 1)
    ON CONFLICT(kind, first_key, second_key) DO UPDATE SET revision=excluded.revision;
END;
