-- Which engines have seen a file is in its flags. This index answers how many
-- files of each backup they saw without reading the table, and does the work of
-- the one it replaces, which began with the same columns.
CREATE INDEX file_versions_checked ON file_versions (workload_id, first_seq, last_seq, flags);
DROP INDEX file_versions_first;
