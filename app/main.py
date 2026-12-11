import json
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
# ゲートウェイ（社内IP制限つきの正規経路）が注入する「社内からの接続である」という目印。
# 本番環境のプログラム側がこれを確実に確認していれば、別経路からの到達を弾けるはずの値。
GATEWAY_TRUST_MARKER = os.environ.get("GATEWAY_TRUST_MARKER", "demo-internal-gateway-marker")
ADMIN_HOST = os.environ.get("ADMIN_HOST", "admin.internal.demo")

app = FastAPI(title="Queue Admin Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def to_jsonable(payload):
    return json.loads(json.dumps(payload, ensure_ascii=False, default=json_default))


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM job_queue")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-queue-admin-lab",
        "variant": "vulnerable-main",
        "jobs_seeded": cnt,
    }


@app.get("/admin/jobs")
def admin_jobs(
    request: Request,
    x_gateway_trust: Optional[str] = Header(default=None),
):
    # 不具合（接続元・宛先の未検証）：
    # この管理画面はゲートウェイ（社内IP制限つきの経路）の背後に置く前提だが、
    # プログラム側では「社内からの接続か」を一切確認していない。
    # そのため、ゲートウェイを通らない別経路（直通ポート）からでも、
    # X-Gateway-Trust ヘッダーや宛先ホスト名を問わずに管理画面へ到達できる。
    #
    # 不具合（処理データへの秘密・個人情報の混入）：
    # 失敗・保留中の処理データ（payload）に、パスワード再設定用URL・確認コードや
    # 氏名・メールアドレスをそのまま含めたまま、保持期間の制限もなく一覧へ返している。
    # 監査ログ（security_audit_logs）にも閲覧イベントを記録していない。
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT job_id, job_kind, status, created_at, failed_at,
                   recipient_name, recipient_email, payload_json
            FROM job_queue
            ORDER BY job_id
            """
        )
        jobs = cur.fetchall()
    return JSONResponse(to_jsonable({"variant": "vulnerable-main", "jobs": jobs}))


@app.get("/admin/jobs/{job_id}")
def admin_job_detail(
    job_id: int,
    request: Request,
    x_gateway_trust: Optional[str] = Header(default=None),
):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT job_id, job_kind, status, created_at, failed_at,
                   recipient_name, recipient_email, payload_json
            FROM job_queue
            WHERE job_id = %s
            """,
            (job_id,),
        )
        job = cur.fetchone()
    if not job:
        return JSONResponse(status_code=404, content={"detail": "job_not_found"})
    return JSONResponse(to_jsonable({"job": job}))


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        "<title>Queue Admin Demo Portal</title></head><body>"
        "<h1>Queue Admin Demo Portal（教材用）</h1>"
        "<p>社内向けの処理キュー管理画面のデモです。</p>"
        "</body></html>"
    )
