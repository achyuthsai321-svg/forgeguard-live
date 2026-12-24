#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${FG_OS_HOME:?Set FG_OS_HOME first}"
: "${FG_PG_BIN:?Set FG_PG_BIN first}"
test -x "$FG_PG_BIN/initdb"
test -x "$FG_OS_HOME/bin/opensearch"
test -x "$PWD/.venv/bin/alembic"
systemd-run --user --unit=forgeguard-soak --collect --working-directory="$PWD" \
  --setenv="FG_OS_HOME=$FG_OS_HOME" --setenv="FG_PG_BIN=$FG_PG_BIN" \
  --setenv="PATH=$PWD/.venv/bin:/usr/local/bin:/usr/bin:/bin" \
  /bin/bash "$PWD/scripts/lab.sh" 86400
