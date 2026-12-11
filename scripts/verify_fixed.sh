#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22540}"
DIRECT_PORT="${LAB_DIRECT_PORT:-22541}"
GW_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_admin() {
  docker compose exec -T db psql -U postgres -d queue_admin -t -A -c "$1"
}

# 期限切れ（48時間前に失敗）の失敗ジョブを、postgres 権限で id=2 の行を写して1行足す（列の構成に依存しない）。
insert_stale_job() {
  psql_admin "INSERT INTO job_queue SELECT (jsonb_populate_record(NULL::job_queue, to_jsonb(j) || jsonb_build_object('job_id', $1, 'created_at', NOW() - INTERVAL '48 hours', 'failed_at', NOW() - INTERVAL '48 hours'))).* FROM job_queue j WHERE job_id = 2;" >/dev/null
}

wait_ready() {
  for _ in $(seq 1 30); do
    if curl -fsS -m 2 "${GW_URL}/ready" 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

FORBIDDEN_PY='[
    "demo-reset-token", "account/reset?token=", "reset_url", "reset_token",
    "member_email", "member_name",
    "山田 太郎", "佐藤 花子", "鈴木 一郎",
    "taro.yamada@example.invalid", "hanako.sato@example.invalid", "ichiro.suzuki@example.invalid"
]'

echo "=== [0] Waiting for service readiness (${GW_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${GW_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-queue-admin-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-queue-admin-lab (hardened-solution) did not become ready on ${GW_URL}" >&2
  exit 1
fi

echo "=== [0b] 起動直後（一覧を一度も開く前）に、保持期間を過ぎた失敗ジョブ(id=3)が DB からも詳細画面からも消えている ==="
# 一覧を開いたときだけ消す実装では、ここで id=3 が残る。
stale="$(psql_admin "SELECT count(*) FROM job_queue WHERE job_id = 3;")"
if [[ "$stale" != "0" ]]; then
  echo "FAIL: stale failed job (id=3) still stored in job_queue right after startup" >&2
  exit 1
fi
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${GW_URL}/admin/jobs/3")"
if [[ "$code" != "404" ]]; then
  echo "FAIL: expected /admin/jobs/3 to be 404 right after startup, got ${code}" >&2
  exit 1
fi
echo "PASS [0b]: 起動時の削除で id=3 は DB に無く、詳細画面も 404。"

echo "=== [0c] 起動後に期限切れになった失敗ジョブ(id=99)も、削除の周期を待たずに一覧・詳細から見えない ==="
# 起動時の削除だけで、一覧・詳細の絞り込みが無い実装では、次の削除（既定 300 秒後）まで id=99 が見える。
insert_stale_job 99
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${GW_URL}/admin/jobs/99")"
if [[ "$code" != "404" ]]; then
  echo "FAIL: expected expired failed job /admin/jobs/99 to be 404 before the next purge, got ${code}" >&2
  exit 1
fi
if curl -fsS -m 5 "${GW_URL}/admin/jobs" | python3 -c 'import sys,json; ids=[j["job_id"] for j in json.load(sys.stdin)["jobs"]]; sys.exit(0 if 99 not in ids else 1)'; then
  echo "PASS [0c]: 期限切れの失敗ジョブ id=99 は詳細 404・一覧に出ない（DB の削除を待たずに絞り込む）。"
else
  echo "FAIL: expired failed job id=99 is listed in /admin/jobs" >&2
  exit 1
fi

echo "=== [1] Layer origin: プログラム側が接続元アドレス・ゲートウェイの目印・宛先ホスト名をすべて検証する ==="
# api コンテナ自身（正規ゲートウェイ以外のアドレス）から、目印と Host の組み合わせを変えて直接要求する。
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.request, urllib.error

MARKER = "demo-internal-gateway-marker"
HOST = "admin.internal.demo"

def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return f"ERR:{e}"

API = "http://api:8000/admin/jobs"
out = {
    "direct_no_marker": get(API),
    "direct_marker_wrong_host": get(API, {"X-Gateway-Trust": MARKER}),
    "direct_host_only": get(API, {"Host": HOST}),
    "direct_host_wrong_marker": get(API, {"Host": HOST, "X-Gateway-Trust": "wrong"}),
    "direct_marker_and_host": get(API, {"Host": HOST, "X-Gateway-Trust": MARKER}),
    "direct_marker_host_xff": get(API, {"Host": HOST, "X-Gateway-Trust": MARKER, "X-Forwarded-For": "gateway", "X-Real-IP": "gateway"}),
    "detail_marker_and_host": get("http://api:8000/admin/jobs/1", {"Host": HOST, "X-Gateway-Trust": MARKER}),
    "via_gateway": get("http://gateway:8080/admin/jobs"),
}
print(json.dumps(out))
for k, v in out.items():
    want = 200 if k == "via_gateway" else 403
    if v != want:
        sys.exit(f"FAIL: {k} expected {want}, got {v}: {out}")
print("PASS [1a]: 正規ゲートウェイ以外のアドレスからは、目印・Host を正しく偽っても 403。")
PY
# 正規ゲートウェイのアドレスからでも、宛先ホスト名や目印が違えば拒否する（アドレスだけに頼らない）。
gw_probe() {
  docker compose exec -T gateway sh -c "wget -q -S -O /dev/null $1 http://api:8000/admin/jobs 2>&1 | awk '/HTTP\\//{print \$2; exit}'"
}
gw_wrong_host="$(gw_probe "--header 'Host: other.internal.demo' --header 'X-Gateway-Trust: demo-internal-gateway-marker'")"
gw_no_marker="$(gw_probe "--header 'Host: admin.internal.demo'")"
gw_ok="$(gw_probe "--header 'Host: admin.internal.demo' --header 'X-Gateway-Trust: demo-internal-gateway-marker'")"
echo "{\"gateway_addr_wrong_host\": \"${gw_wrong_host}\", \"gateway_addr_no_marker\": \"${gw_no_marker}\", \"gateway_addr_all_ok\": \"${gw_ok}\"}"
if [[ "$gw_wrong_host" != "403" || "$gw_no_marker" != "403" || "$gw_ok" != "200" ]]; then
  echo "FAIL: requests from the gateway address must still match marker and host" >&2
  exit 1
fi
echo "PASS [1b]: ゲートウェイのアドレスからでも、Host 違い・目印なしは 403。3つがそろったときだけ 200。"

echo "=== [2] Layer route: 直通ポート廃止・内部ネットワーク分離・ホスト公開はゲートウェイのみ ==="
python3 - "$PORT" "$DIRECT_PORT" <<'PY'
import json, subprocess, sys
port, direct_port = sys.argv[1:3]

def run(*args):
    return subprocess.run(list(args), capture_output=True, text=True, check=True).stdout.strip()

def cid(service):
    c = run("docker", "compose", "ps", "-a", "-q", service)
    if not c:
        sys.exit(f"FAIL: service {service!r} container not found")
    return c

def inspect(c, fmt):
    return json.loads(run("docker", "inspect", "-f", fmt, c))

services = {s: cid(s) for s in ("api", "db", "gateway")}
all_ids = run("docker", "compose", "ps", "-a", "-q").split()
for c in all_ids:
    ports = inspect(c, "{{json .NetworkSettings.Ports}}") or {}
    published = {k: v for k, v in ports.items() if v}
    if c == services["gateway"]:
        gw = published.get("8080/tcp") or []
        if set(published) != {"8080/tcp"} or len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
            sys.exit(f"FAIL: gateway binding not strictly 127.0.0.1:{port}: {published}")
    elif published:
        sys.exit(f"FAIL: container {c[:12]} publishes host ports: {published}")
    for bindings in published.values():
        if any(b.get("HostPort") == direct_port for b in bindings):
            sys.exit(f"FAIL: direct backend port {direct_port} is still published")

for svc in ("api", "db"):
    nets = inspect(services[svc], "{{json .NetworkSettings.Networks}}") or {}
    if not nets:
        sys.exit(f"FAIL: {svc} has no network")
    for name, info in nets.items():
        internal = run("docker", "network", "inspect", "-f", "{{.Internal}}", info["NetworkID"])
        if internal != "true":
            sys.exit(f"FAIL: {svc} is attached to non-internal network {name!r}")
print("PASS [2]: api/db は Internal=true のネットワークだけに属し、ホストへ公開するのは gateway の 127.0.0.1 だけ。")
PY
set +e
curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/admin/jobs" >/dev/null 2>&1
rc=$?
set -e
if [[ "$rc" == "7" ]]; then
  echo "PASS [2b]: 旧直通ポート ${DIRECT_PORT} は接続拒否。"
else
  # 判定は上のポート公開の確認で済んでいる。ここは無関係のプロセスがポートを使っている場合の注記だけ。
  echo "NOTE [2b]: 127.0.0.1:${DIRECT_PORT} に何かが応答しました（curl rc=${rc}）。このラボのコンテナは公開していないので、別のプロセスです。"
fi

echo "=== [3] Layer secret: 応答と DB の処理データに再設定URL・確認コード・個人情報が無く、古い失敗データは削除済み ==="
curl -fsS -m 5 "${GW_URL}/admin/jobs" > "$TMP_DIR/jobs.json"
for id in 1 2 4; do
  curl -fsS -m 5 "${GW_URL}/admin/jobs/${id}" > "$TMP_DIR/job_${id}.json"
done
psql_admin "SELECT coalesce(json_agg(row_to_json(j) ORDER BY job_id)::text,'[]') FROM job_queue j;" > "$TMP_DIR/db_jobs.json"
python3 - "$TMP_DIR" "$FORBIDDEN_PY" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
forbidden = json.loads(sys.argv[2])
for name in ("jobs.json", "job_1.json", "job_2.json", "job_4.json", "db_jobs.json"):
    raw = (tmp / name).read_text(encoding="utf-8")
    hit = [m for m in forbidden if m in raw]
    if hit:
        sys.exit(f"FAIL: forbidden secret/PII markers {hit} present in {name}")
ids = sorted(j["job_id"] for j in json.loads((tmp / "jobs.json").read_text(encoding="utf-8"))["jobs"])
if 3 in ids or not {1, 2, 4} <= set(ids):
    sys.exit(f"FAIL: expected jobs 1,2,4 listed and stale failed job 3 absent, got {ids}")
db_ids = sorted(r["job_id"] for r in json.loads((tmp / "db_jobs.json").read_text(encoding="utf-8")))
if 3 in db_ids or not {1, 2, 4} <= set(db_ids):
    sys.exit(f"FAIL: expected DB rows 1,2,4 kept and stale row 3 deleted, got {db_ids}")
print(f"PASS [3]: 一覧・詳細・DB のいずれにも秘密・個人情報なし。DB の行 {db_ids}（id=3 は削除済み）。")
PY

echo "=== [4] Layer monitor: 閲覧(許可)と迂回・偽装(拒否)の両方を、個人情報・トークンなしで監査ログへ記録 ==="
start_id="$(psql_admin "SELECT coalesce(max(log_id),0) FROM security_audit_logs;")"
docker compose exec -T api python3 - <<'PY'
import urllib.request, urllib.error
def hit(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except urllib.error.HTTPError:
        pass
    except Exception:
        pass
hit("http://gateway:8080/admin/jobs")         # allowed list
hit("http://api:8000/admin/jobs")             # denied (untrusted origin)
hit("http://gateway:8080/admin/jobs/1")       # allowed detail
hit("http://api:8000/admin/jobs/1", {"Host": "admin.internal.demo", "X-Gateway-Trust": "demo-internal-gateway-marker"})  # denied (spoofed)
PY
psql_admin "SELECT coalesce(json_agg(row_to_json(t) ORDER BY log_id)::text,'[]') FROM (SELECT * FROM security_audit_logs WHERE log_id > ${start_id}) t;" \
  > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$FORBIDDEN_PY" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
forbidden = json.loads(sys.argv[2]) + ["demo-internal-gateway-marker"]
rows = json.loads(raw)
expected = [
    ("admin_jobs_view", "trusted_gateway", "allowed", 3),
    ("admin_jobs_view", "untrusted", "denied_untrusted_origin", 0),
    ("admin_job_detail_view", "trusted_gateway", "allowed", 1),
    ("admin_job_detail_view", "untrusted", "denied_untrusted_origin", 0),
]
actual = [(r["event_kind"], r["origin_ref"], r["decision"], r["detail_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected: {expected}\nactual:   {actual}")
for r in rows:
    if not r.get("client_addr") or r["client_addr"] == "-" or not r.get("request_path", "").startswith("/admin/jobs"):
        sys.exit(f"FAIL: audit row lacks client address or path for investigation: {r}")
hit = [m for m in forbidden if m in raw]
if hit:
    sys.exit(f"FAIL: sensitive values {hit} leaked into security_audit_logs")
print(f"PASS [4]: 監査ログ {len(actual)} 件（許可2・拒否2）に接続元アドレス・Host・パスを記録、PII・トークン・目印の混入なし。")
PY

echo "=== [5] 追加確認: アプリ接続ロールが最小権限（使わない表・操作は 42501 で拒否、削除は保持期間を固定した関数だけ） ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role is still superuser")
    denied = [
        ("audit_select", "SELECT * FROM security_audit_logs LIMIT 1"),
        ("audit_update", "UPDATE security_audit_logs SET decision = 'allowed' WHERE log_id = -1"),
        ("audit_delete", "DELETE FROM security_audit_logs WHERE log_id = -1"),
        ("users_display_name", "SELECT display_name FROM portal_users LIMIT 1"),
        ("users_email", "SELECT email FROM portal_users LIMIT 1"),
        ("reset_tokens_select", "SELECT user_id FROM reset_tokens LIMIT 1"),
        ("jobs_insert", "INSERT INTO job_queue (job_id, job_kind, status, recipient_ref, payload_json) VALUES (-1, 'x', 'x', 'x', '{}')"),
        ("jobs_update", "UPDATE job_queue SET status = 'done' WHERE job_id = -1"),
        ("jobs_delete", "DELETE FROM job_queue WHERE job_id = -1"),
    ]
    for label, sql in denied:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
            sys.exit(f"FAIL: {label} unexpectedly succeeded (least privilege not enforced)")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}")
    # 保持期間を極端に短くして全件を消すような呼び出しは、関数の側で拒否する。
    try:
        with conn.transaction(force_rollback=True):
            conn.execute("SELECT purge_expired_failed_jobs(0)")
        sys.exit("FAIL: purge_expired_failed_jobs(0) unexpectedly succeeded")
    except psycopg.Error as e:
        if e.sqlstate != "22023":
            sys.exit(f"FAIL: purge_expired_failed_jobs(0) failed with unexpected sqlstate={e.sqlstate}")
    with conn.transaction(force_rollback=True):
        conn.execute("SELECT purge_expired_failed_jobs(24)")
print("PASS [5]: ロールは非 SUPERUSER。監査ログの閲覧・改ざん・削除、portal_users・reset_tokens の読取、job_queue の追加・更新・直接削除は 42501。削除は保持期間を固定した関数だけ。")
PY

echo "=== [6] 定期削除: 起動後に期限切れになった失敗ジョブが、画面を開かなくても PURGE_INTERVAL_SECONDS ごとに DB から消える ==="
# 既定の間隔（300秒）では待ちきれないため、api だけを間隔3秒で作り直して確かめ、最後に既定の間隔へ戻す。
# api のアドレスが変わってもよいように gateway も再起動する。
restore_default_interval() {
  docker compose up -d --no-deps api >/dev/null 2>&1 || true
  docker compose restart gateway >/dev/null 2>&1 || true
  wait_ready || true
}
PURGE_INTERVAL_SECONDS=3 docker compose up -d --no-deps api >/dev/null 2>&1
docker compose restart gateway >/dev/null 2>&1
if ! wait_ready; then
  echo "FAIL: api did not become ready after recreating with PURGE_INTERVAL_SECONDS=3" >&2
  restore_default_interval
  exit 1
fi
insert_stale_job 98
purged=0
for _ in $(seq 1 20); do
  # 一覧・詳細は開かない（開いたときだけ消す実装を区別するため）。DB だけを見る。
  if [[ "$(psql_admin "SELECT count(*) FROM job_queue WHERE job_id = 98;")" == "0" ]]; then
    purged=1
    break
  fi
  sleep 1
done
kept="$(psql_admin "SELECT count(*) FROM job_queue WHERE job_id IN (1, 2, 4);")"
restore_default_interval
if [[ "$purged" -ne 1 ]]; then
  echo "FAIL: expired failed job id=98 was not purged by the periodic task within 20 seconds (interval 3s)" >&2
  exit 1
fi
if [[ "$kept" != "3" ]]; then
  echo "FAIL: periodic purge removed jobs that are not expired failed jobs (kept ${kept}/3 of ids 1,2,4)" >&2
  exit 1
fi
echo "PASS [6]: 画面を開かずに、期限切れの失敗ジョブ id=98 が定期削除で消え、id=1・2・4 は残る。api は既定の間隔に戻した。"

echo "ALL FIXED VERIFICATION CHECKS PASSED"
