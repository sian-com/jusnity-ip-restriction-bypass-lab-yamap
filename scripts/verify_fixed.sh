#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22540}"
DIRECT_PORT="${LAB_DIRECT_PORT:-22541}"
GW_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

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

echo "=== [1] Layer origin: プログラム側が接続元の目印と宛先ホスト名を厳格に検証する ==="
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.request, urllib.error

def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return f"ERR:{e}"

out = {
    "direct_no_marker": get("http://api:8000/admin/jobs"),
    "direct_marker_wrong_host": get("http://api:8000/admin/jobs", {"X-Gateway-Trust": "demo-internal-gateway-marker"}),
    "via_gateway": get("http://gateway:8080/admin/jobs"),
}
print(json.dumps(out))
if out["direct_no_marker"] != 403:
    sys.exit(f"FAIL: direct access without gateway marker expected 403, got {out}")
if out["direct_marker_wrong_host"] != 403:
    sys.exit(f"FAIL: direct access with marker but wrong host expected 403, got {out}")
if out["via_gateway"] != 200:
    sys.exit(f"FAIL: legitimate gateway access expected 200, got {out}")
print("PASS [1]: 迂回・偽装経路は403で拒否、正規ゲートウェイ経由のみ200。")
PY

echo "=== [2] Layer route: 直通ポート廃止・内部ネットワーク分離・ホスト公開はゲートウェイのみ ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out)
if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding not strictly 127.0.0.1:{port}: {ports(gw_cid)}")
print("PASS [2]: api/db はホスト非公開、gateway は 127.0.0.1 のみ。")
PY
# 旧直通ポートが閉じている（接続拒否 = curl 終了コード 7）
set +e
curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/admin/jobs" >/dev/null 2>&1
rc=$?
set -e
if [[ "$rc" != "7" ]]; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to be closed (curl rc 7), got rc ${rc}" >&2
  exit 1
fi
echo "PASS [2b]: 旧直通ポート ${DIRECT_PORT} は接続拒否。"

echo "=== [3] Layer secret: 処理データに再設定URL・確認コード・個人情報を含めず、古い失敗データは保持期間で削除 ==="
curl -fsS -m 5 "${GW_URL}/admin/jobs" > "$TMP_DIR/jobs.json"
python3 - "$TMP_DIR/jobs.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
d = json.loads(raw)
jobs = d.get("jobs") or []
forbidden = [
    "demo-reset-token", "account/reset?token=", "reset_url", "reset_token",
    "member_email", "member_name",
    "山田 太郎", "佐藤 花子", "鈴木 一郎",
    "taro.yamada@example.invalid", "hanako.sato@example.invalid", "ichiro.suzuki@example.invalid",
]
for marker in forbidden:
    if marker in raw:
        sys.exit(f"FAIL: forbidden secret/PII marker '{marker}' present in /admin/jobs response")
ids = sorted(j["job_id"] for j in jobs)
if ids != [1, 2, 4]:
    sys.exit(f"FAIL: expected jobs [1,2,4] (stale failed job 3 purged), got {ids}")
for j in jobs:
    if set(j.keys()) != {"job_id", "job_kind", "status", "created_at", "failed_at", "recipient_ref", "payload_json"}:
        sys.exit(f"FAIL: unexpected job keys {set(j.keys())}")
    if set(j["payload_json"].keys()) - {"template"}:
        sys.exit(f"FAIL: payload carries non-template fields: {j['payload_json']}")
print(f"PASS [3]: 秘密・個人情報なし、古い失敗ジョブ(id=3)は削除、現存 {ids} はテンプレート項目のみ。")
PY

echo "=== [4] Layer monitor: 閲覧(許可)と迂回・偽装(拒否)の両方を監査ログへ1対1で記録 ==="
start_id="$(docker compose exec -T db psql -U postgres -d queue_admin -t -A -c "SELECT coalesce(max(log_id),0) FROM security_audit_logs;")"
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
hit("http://api:8000/admin/jobs/1")           # denied detail
PY
docker compose exec -T db psql -U postgres -d queue_admin -t -A \
  -c "SELECT coalesce(json_agg(t)::text,'[]') FROM (SELECT event_kind, origin_ref, decision, detail_count FROM security_audit_logs WHERE log_id > ${start_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    ("admin_jobs_view", "admin.internal.demo", "allowed", 3),
    ("admin_jobs_view", "untrusted", "denied_untrusted_origin", 0),
    ("admin_job_detail_view", "admin.internal.demo", "allowed", 1),
    ("admin_job_detail_view", "untrusted", "denied_untrusted_origin", 0),
]
actual = [(r["event_kind"], r["origin_ref"], r["decision"], r["detail_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected: {expected}\nactual:   {actual}")
for secret in ("demo-reset-token", "山田 太郎", "佐藤 花子", "hanako.sato", "account/reset"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into security_audit_logs")
print(f"PASS [4]: 監査ログ {len(actual)} 件が1対1で一致、PII・トークンの混入なし。")
PY

echo "=== [5] 追加確認: アプリ接続ロールが最小権限（SUPERUSER でない・監査ログを読めない・改ざんできない） ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: DB role is still superuser")
    denied = [
        ("audit_select", "SELECT * FROM security_audit_logs LIMIT 1"),
        ("audit_delete", "DELETE FROM security_audit_logs"),
        ("users_email", "SELECT email FROM portal_users LIMIT 1"),
        ("token_plain", "SELECT user_id FROM reset_tokens WHERE token_sha256 = 'x'"),
    ]
    # token_plain should be ALLOWED (select of hashed token table is permitted); keep separate
    for label, sql in denied[:3]:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded (least privilege not enforced)")
        except psycopg.Error as e:
            try: conn.execute("ROLLBACK")
            except Exception: pass
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}")
print("PASS [5]: ロールは非 SUPERUSER、監査ログの閲覧/削除と氏名以外の個人列(email)の読取は 42501 で拒否。")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
