#!/usr/bin/env bash
# Loses all data of a throwaway PIB and brings it back with scripts/backup.sh.
# Works on a copy of this folder with its own Compose project, so your .env isn't touched.
# The container names are fixed, so it refuses to run next to a live PIB.
set -euo pipefail
cd "$(dirname "$0")/.."
eval "$(sed -n '/^CONTAINERS=/p;/^DATA=/p' scripts/backup.sh)"
for c in "${CONTAINERS[@]}"; do
    if docker container inspect "$c" >/dev/null 2>&1; then echo "$c already exists. Run this test on a machine without PIB." >&2; exit 1; fi
done

# In the repo, because Docker may not share the system temp directory
W=$(mktemp -d "$PWD/.test-backup-XXXXXX")
export COMPOSE_PROJECT_NAME=pib-test-backup
cleanup() {
    code=$?
    cd "$W/copy" && docker compose down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$W"
    exit "$code"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir "$W/copy"
tar -cf - --exclude ./.git --exclude './.test-backup-*' --exclude ./.env --exclude ./backups . | tar -xf - -C "$W/copy"
cd "$W/copy"
cp .env.example .env
PW=$(openssl rand -hex 16)
sed -i.bak -E "s/^(GRAFANA_ADMIN_PASSWORD)=.*/\1=$PW/" .env && rm -f .env.bak
grep -q "^GRAFANA_ADMIN_PASSWORD=" .env || echo "GRAFANA_ADMIN_PASSWORD=$PW" >>.env
make --no-print-directory ca-password >/dev/null
export BIND_ADDR=127.0.0.1 VICTORIAMETRICS_PORT=18633 GRAFANA_PORT=18605 CA_PORT=18690
volume() { docker container inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}} {{.Name}}{{println}}{{end}}{{end}}' "$1" | awk -v p="$2" '$1 == p { print $2 }'; }
at() { docker run --rm --network none -v "$(volume "${1%%:*}" "${1#*:}"):/d" alpine:3.22 sh -c "$2"; }
until_ok() { local _; for _ in $(seq 60); do if "$@" >/dev/null 2>&1; then return; fi; sleep 2; done; fail "no answer: $*"; }
metric() { docker run --rm --network "container:pib-victoriametrics" alpine:3.22 wget -qO- "http://127.0.0.1:8428$1"; }
has_metric() { [[ $(metric "/api/v1/export?match%5B%5D=backup_test") == *'[42]'* ]]; }
restore() { YES=1 scripts/backup.sh restore "$1"; }

docker compose up -d --quiet-pull
until_ok metric /health
docker run --rm --network "container:pib-victoriametrics" alpine:3.22 wget -qO- --post-data "backup_test 42" http://127.0.0.1:8428/api/v1/import/prometheus
until_ok sh -c 'docker exec pib-grafana curl -fsS http://127.0.0.1:3000/api/health'
until_ok docker exec pib-ca step certificate fingerprint /home/step/certs/root_ca.crt
CA=$(docker exec pib-ca step certificate fingerprint /home/step/certs/root_ca.crt)
for d in "${DATA[@]}"; do at "$d" 'mkdir -p /d/sub && echo first >/d/sub/marker && chown 12345:23456 /d/sub/marker'; done
until_ok has_metric

scripts/backup.sh backup
B=$(ls -d backups/pib-*)
[ -z "$(find backups/* -perm -040 -o -perm -004)" ] || fail "others can read the backup"
for c in "${CONTAINERS[@]}"; do [ "$(docker container inspect -f '{{.State.Running}}' "$c")" = true ] || fail "$c isn't running after the backup"; done
for d in "${DATA[@]}"; do at "$d" 'echo second >/d/sub/marker; echo new >/d/new'; done

echo "== a damaged backup"
cp -R "$B" backups/damaged
f=backups/damaged/pib-victoriametrics.tar.gz
head -c 200 "$f" >"$f.x" && mv "$f.x" "$f"
if restore backups/damaged; then fail "a damaged backup was accepted"; fi
echo "== other settings"
cp .env "$W/env"; echo "OTHER=1" >>.env
if restore "$B"; then fail "restored over other settings"; fi
grep -q OTHER=1 .env || fail ".env was changed"
for d in "${DATA[@]}"; do [ "$(at "$d" 'cat /d/sub/marker')" = second ] || fail "a refused restore changed $d"; done

echo "== everything is lost"
docker compose down -v >/dev/null 2>&1
rm -f .env ca/password.txt
restore "$B"
cmp .env "$W/env" || fail ".env didn't come back"
# The group, because databases take over the ownership of their files at every start
for d in "${DATA[@]}"; do
    [ "$(at "$d" 'cat /d/sub/marker; stat -c %g /d/sub/marker; ls -A /d | grep -cE "^(new|.restore)$" || true' | tr '\n' ' ')" = "first 23456 0 " ] || fail "$d didn't come back as it was"
done
until_ok metric /health
until_ok has_metric || fail "the metric didn't come back"
until_ok sh -c 'docker exec pib-grafana curl -fsS http://127.0.0.1:3000/api/health'
until_ok docker exec pib-ca step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt
[ "$(docker exec pib-ca step certificate fingerprint /home/step/certs/root_ca.crt)" = "$CA" ] || fail "this is another CA"
echo "PASS: PIB came back"
