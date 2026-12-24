-- Reading the files inside virtual machines means one long first scan. It is
-- the default for new sources only.
UPDATE sources SET config = json_set(config, '$.vm_files', 'Blocks only')
WHERE kind = 'pbs' AND json_extract(config, '$.vm_files') IS NULL;
