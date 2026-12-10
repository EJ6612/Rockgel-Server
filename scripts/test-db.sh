#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Starts a throwaway PostgreSQL for the tests and prints the variable to export.
#   ./scripts/test-db.sh          start (or reuse) the container
#   ./scripts/test-db.sh stop     remove it
set -euo pipefail
NAME=rockgel-test-db
if [[ "${1:-}" == "stop" ]]; then docker rm -f "$NAME" >/dev/null; exit 0; fi
if ! docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
  docker run -d --rm --name "$NAME" -p 127.0.0.1:55432:5432 \
    -e POSTGRES_USER=rockgel -e POSTGRES_PASSWORD=rockgel -e POSTGRES_DB=rockgel_test \
    postgres:17-alpine >/dev/null
  until docker exec "$NAME" pg_isready -U rockgel -d rockgel_test >/dev/null 2>&1; do sleep 1; done
fi
echo "export ROCKGEL_TEST_DATABASE_URL='jdbc:postgresql://127.0.0.1:55432/rockgel_test?user=rockgel&password=rockgel'"
