#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22540}"
DIRECT_PORT="${LAB_DIRECT_PORT:-22541}"
GW_URL="http://127.0.0.1:${PORT}"
DIRECT_URL="http://127.0.0.1:${DIRECT_PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${GW_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${GW_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-queue-admin-lab" and d.get("variant")=="vulnerable-main" and d.get("jobs_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-queue-admin-lab (vulnerable-main) did not become ready on ${GW_URL}" >&2
  exit 1
fi

echo "=== [1] IP制限つきゲートウェイを通らない直通経路から、接続元を問われずに管理画面へ到達できる ==="
# ゲートウェイ（社内IP制限つきの経路）が注入する X-Gateway-Trust を一切付けずに直通ポートへ要求する。
# 本番環境のプログラム側が接続元を確認していないため、別経路からでも 200 で管理画面データが返る。
code="$(curl -s -o "$TMP_DIR/jobs_direct.json" -w '%{http_code}' -m 5 "${DIRECT_URL}/admin/jobs")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected direct bypass path to return 200 without gateway trust marker, got ${code}" >&2
  exit 1
fi

python3 - "$TMP_DIR/jobs_direct.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
jobs = d.get("jobs") or []
if len(jobs) != 4:
    sys.exit(f"FAIL: expected 4 jobs via bypass path, got {len(jobs)}")
print(f"REPRODUCED: 直通経路（{len(jobs)}件の処理データ）へ接続元の検証なしに到達した。")
PY

echo "=== [2] 失敗した処理データに、パスワード再設定用URL・確認コードと個人情報がそのまま残っている ==="
python3 - "$TMP_DIR/jobs_direct.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
jobs = {j["job_id"]: j for j in d.get("jobs", [])}
j2 = jobs.get(2)
if not j2:
    sys.exit("FAIL: expected failed password_reset job (id=2) to be present")
blob = json.dumps(j2, ensure_ascii=False)
needed = ["demo-reset-token-a1", "account/reset?token=", "佐藤 花子", "hanako.sato@example.invalid"]
missing = [m for m in needed if m not in blob]
if missing:
    sys.exit(f"FAIL: expected reset URL/token and PII in failed job payload, missing {missing}")
# 48時間前に失敗した古い処理データ（id=3）も保持期間の制限なく残っている。
if 3 not in jobs:
    sys.exit("FAIL: expected stale failed job (id=3) to still be retained on vulnerable main")
print("REPRODUCED: 失敗処理（id=2）に再設定URL・確認コードと氏名・メールが残り、古い失敗処理（id=3）も保持されている。")
PY

echo "=== [3] 直通ポートがホスト公開され、監視（監査ログ）が記録されない ==="
api_cid="$(docker compose ps -q api)"
if [[ -z "$api_cid" ]]; then
  echo "FAIL: api container not found" >&2
  exit 1
fi
has_binding="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$api_cid" | python3 -c 'import sys,json; p=json.load(sys.stdin); sys.exit(0 if (p.get("8000/tcp")) else 1)' && echo yes || echo no)"
if [[ "$has_binding" != "yes" ]]; then
  echo "FAIL: expected api backend port to be published to host on vulnerable main" >&2
  exit 1
fi

audit_count="$(docker compose exec -T db psql -U postgres -d queue_admin -t -A -c "SELECT count(*) FROM security_audit_logs;")"
if [[ "${audit_count}" != "0" ]]; then
  echo "FAIL: expected 0 audit rows on vulnerable main, got ${audit_count}" >&2
  exit 1
fi

is_super="$(docker compose exec -T api python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
if [[ "${is_super}" != "True" ]]; then
  echo "FAIL: expected queue_app to be superuser on vulnerable main, got ${is_super}" >&2
  exit 1
fi
echo "REPRODUCED: 直通ポートがホストに公開され、監査ログは0件、DBロールは SUPERUSER。"

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
