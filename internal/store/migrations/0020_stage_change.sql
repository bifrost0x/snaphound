-- This index served two counts per scan and slowed down every write of a scan.
DROP INDEX stage_manifest_change;
