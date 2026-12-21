#!/bin/sh
# Seed step, one-shot, runs in the database image. Restores the prepared database file once into
# each empty database, applies the migrations that are not applied yet, then marks the seed done.
# Safe to run on every start: a restored database is never restored again.
set -eu
PSQL="psql -v ON_ERROR_STOP=1 -h ${PGHOST:-db} -U ${PGUSER:-gz} -q"
until pg_isready -h "${PGHOST:-db}" -U "${PGUSER:-gz}" >/dev/null 2>&1; do sleep 1; done

seed_db() {
  db="$1"
  exists=$($PSQL -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$db'")
  [ "$exists" = "1" ] || $PSQL -d postgres -c "CREATE DATABASE $db OWNER ${PGUSER:-gz}"
  has=$($PSQL -d "$db" -tAc "SELECT to_regclass('public.cves') IS NOT NULL")
  if [ "$has" = "t" ]; then
    echo "seed: $db already restored, nothing loaded"
  else
    echo "seed: restoring /seed/groundzero_seed.sql into $db"
    $PSQL -d "$db" -f /seed/groundzero_seed.sql >/dev/null
  fi
  $PSQL -d "$db" -c "CREATE TABLE IF NOT EXISTS gz_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
  for f in /migrations/*.sql; do
    [ -e "$f" ] || continue
    name=$(basename "$f")
    done_=$($PSQL -d "$db" -tAc "SELECT 1 FROM gz_migrations WHERE name = '$name'")
    if [ "$done_" != "1" ]; then
      echo "seed: $db applying $name"
      $PSQL -d "$db" -1 -f "$f" -c "INSERT INTO gz_migrations (name) VALUES ('$name')" >/dev/null
    fi
  done
  $PSQL -d "$db" -tAc "SELECT 'seed: ' || current_database() || ' cves=' || (SELECT count(*) FROM cves) || ' devices=' || (SELECT count(*) FROM devices) || ' logs=' || (SELECT count(*) FROM sim_logs) || ' links=' || (SELECT count(*) FROM device_links)"
}

seed_db groundzero
seed_db groundzero_test
$PSQL -d groundzero -c "INSERT INTO gz_seed_state (id, done, at) VALUES (1, true, now()) ON CONFLICT (id) DO UPDATE SET done = true, at = now()"
echo "seed: done"
