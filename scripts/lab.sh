#!/usr/bin/env bash
# Use only in a dedicated non-root Linux test environment.
set -euo pipefail
umask 077
unset ALL_PROXY all_proxy HTTP_PROXY http_proxy HTTPS_PROXY https_proxy
cd "$(dirname "$0")/.."
[[ $EUID != 0 ]] || { echo "Use an unprivileged lab account."; exit 1; }
: "${FG_OS_HOME:?Set FG_OS_HOME to an unpacked OpenSearch 2.18.0 Linux distribution}"
: "${FG_PG_BIN:?Set FG_PG_BIN to PostgreSQL 16 bin directory}"
DURATION=${1:-86400}
[[ $DURATION =~ ^[1-9][0-9]*$ ]] || exit 2
export PYTHONPATH="$PWD" NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1
mkdir -p .lab
R=$(mktemp -d "$PWD/.lab/run-XXXXXXXX")
export LAB_DIR="$R/output" LAB_CERT="$R/certs/node.pem" LAB_KEY="$R/certs/node-key.pem"
export OPENSEARCH_CA_CERT="$R/certs/root-ca.pem" OPENSEARCH_USERNAME=admin
export OPENSEARCH_URL=https://127.0.0.1:9200 APP_ENV=development PUBLIC_URL=https://127.0.0.1:8443
export RULES_PATH="$PWD/rules/linux.yml"
export OPENSEARCH_PATH_CONF="$R/config"
export OPENSEARCH_JAVA_HOME="$FG_OS_HOME/jdk"
export OPENSEARCH_JAVA_OPTS="-Xms512m -Xmx512m -XX:ActiveProcessorCount=2 -XX:-UseContainerSupport"
export OPENSEARCH_PASSWORD SESSION_SECRET DATABASE_URL
OPENSEARCH_PASSWORD=$(openssl rand -hex 22)
SESSION_SECRET=$(openssl rand -hex 32)
DBPASS=$(openssl rand -hex 24)
DATABASE_URL="postgresql+psycopg://fg:$DBPASS@127.0.0.1:15432/postgres"
echo "Private test directory: $R"
python - <<'PY'
import socket
for port in [15432,9200,9300,8443]:
    with socket.socket() as s:
        s.bind(("127.0.0.1",port))
PY
cp deploy/opensearch/generate-certs.sh "$R/"
bash "$R/generate-certs.sh"
cp -R "$FG_OS_HOME/config" "$R/config"
mkdir -p "$R/config/certs"
cp "$R"/certs/{node.pem,node-key.pem,root-ca.pem} "$R/config/certs/"
sed 's/network.host: 0.0.0.0/network.host: 127.0.0.1/' deploy/opensearch/opensearch.yml >"$R/config/opensearch.yml"
cat >>"$R/config/opensearch.yml" <<EOF
discovery.type: single-node
path.data: "$R/os-data"
path.logs: "$R/os-logs"
http.port: 9200
transport.port: 9300
EOF
python - <<'PY'
import bcrypt, yaml, os, pathlib
p=pathlib.Path(os.environ["OPENSEARCH_PATH_CONF"])/"opensearch-security/internal_users.yml"
u=yaml.safe_load(p.read_text())
u["admin"]["hash"]=bcrypt.hashpw(os.environ["OPENSEARCH_PASSWORD"].encode(),bcrypt.gensalt(prefix=b"2a")).decode()
p.write_text(yaml.safe_dump({k:u[k] for k in ["_meta","admin"]}))
PY
printf '%s\n' "$DBPASS" >"$R/pgpw"
"$FG_PG_BIN/initdb" -D "$R/pg" -U fg --pwfile="$R/pgpw" --auth=scram-sha-256 >"$R/init.log"
rm "$R/pgpw"
cleanup(){
 for child in $(jobs -pr); do kill "$child" 2>/dev/null || true; done
 wait || true
}
trap cleanup EXIT
"$FG_PG_BIN/postgres" -D "$R/pg" -h 127.0.0.1 -k "" -p 15432 >"$R/pg.log" 2>&1 &
"$FG_OS_HOME/bin/opensearch" >"$R/os.log" 2>&1 &
OS_PID=$!
for i in {1..100}; do
  kill -0 "$OS_PID" || { tail -15 "$R/os.log"; exit 1; }
  if python - <<'PY'
import httpx, os, ssl, sys
try:
    r=httpx.get(os.environ["OPENSEARCH_URL"]+"/_cluster/health",trust_env=False,
        auth=("admin",os.environ["OPENSEARCH_PASSWORD"]),
        verify=ssl.create_default_context(cafile=os.environ["OPENSEARCH_CA_CERT"]))
    sys.exit(0 if r.is_success and r.json()["status"] in ("yellow","green") else 1)
except httpx.HTTPError:
    sys.exit(1)
PY
  then break; fi
  sleep 2
done
alembic -c backend/alembic.ini upgrade head
python -c 'from backend.app.search import ensure_index_lifecycle; ensure_index_lifecycle()'
python -m pytest -q -m integration | tee "$R/integration.txt"
python -u -m scripts.validate_live --seconds "$DURATION" | tee "$R/validation.txt"
python -m scripts.check_soak "$LAB_DIR" --minimum "$DURATION"
