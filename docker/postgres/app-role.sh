#!/bin/sh
# Least-privilege database role for the VAPTLens API (BUG-P12-04). The postgres image makes POSTGRES_USER a superuser;
# the API only needs to own its own vl_* tables. Set VL_DB_USER and VL_DB_PASSWORD in .env, then:
#   new install:      runs by itself on the first start (mounted in /docker-entrypoint-initdb.d)
#   existing install: docker compose up -d postgres   (recreates the container so this file is mounted; data stays)
#                     docker compose exec postgres sh /docker-entrypoint-initdb.d/10-app-role.sh
#                     then docker compose up -d sync   (sync connects as VL_DB_USER from then on)
# Re-runnable: it creates the role or resets its password, and hands it the vl_* tables.
set -eu
if [ -z "${VL_DB_USER:-}" ] || [ -z "${VL_DB_PASSWORD:-}" ]; then
  echo "app-role: VL_DB_USER / VL_DB_PASSWORD not set; the API keeps using ${POSTGRES_USER:-postgres}"
  exit 0
fi
case "$VL_DB_USER" in
  *[!a-z0-9_]* | [0-9]* ) echo "app-role: VL_DB_USER must be lowercase letters, digits and _" >&2; exit 1 ;;
esac
psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}" \
  -v u="$VL_DB_USER" -v pw="$VL_DB_PASSWORD" -v db="${POSTGRES_DB:-postgres}" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION', :'u')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'u') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L', :'u', :'pw') \gexec
SELECT format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', :'db', :'u') \gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'u') \gexec
SELECT format('ALTER TABLE public.%I OWNER TO %I', tablename, :'u')
  FROM pg_tables WHERE schemaname = 'public' AND tablename LIKE 'vl\_%' \gexec
SQL
echo "app-role: $VL_DB_USER owns the vl_* tables and is not a superuser"
