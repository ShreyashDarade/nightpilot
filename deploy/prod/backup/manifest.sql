-- Row count + content hash per table, used to prove a restore is identical to its source.
-- Run inside the SAME snapshot as pg_dump (backup.sh), and again on the restored database (restore_verify.sh).
-- The hash is order-independent (md5 over the sorted md5 of each row's text form) and session settings are pinned so
-- the text form is the same on both sides.
SET TIME ZONE 'UTC';
SET datestyle = 'ISO, YMD';
SET intervalstyle = 'postgres';
SET extra_float_digits = 3;
SET bytea_output = 'hex';
\pset format unaligned
\pset tuples_only on
\pset fieldsep ' '
SELECT format(
  'SELECT %L, count(*), md5(coalesce(string_agg(h, '''' ORDER BY h), '''')) FROM (SELECT md5(t::text) AS h FROM %I.%I t) s',
  schemaname || '.' || tablename, schemaname, tablename)
FROM pg_tables
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
ORDER BY schemaname, tablename
\gexec
