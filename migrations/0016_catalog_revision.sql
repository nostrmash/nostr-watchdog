-- The catalog revision a new check or incident was decided under.
-- Null means the row was written before this column. Existing rows are not rewritten.

ALTER TABLE check_history ADD COLUMN catalog_revision INTEGER;
ALTER TABLE incidents ADD COLUMN catalog_revision INTEGER;
