import json
import logging
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
# ゲートウェイ（社内IP制限つきの正規経路）だけが注入できる「社内接続である」目印。
# クライアントが知り得ない値を、宛先ホスト名とあわせてプログラム側で厳格に検証する。
GATEWAY_TRUST_MARKER = os.environ.get("GATEWAY_TRUST_MARKER", "demo-internal-gateway-marker")
ADMIN_HOST = os.environ.get("ADMIN_HOST", "admin.internal.demo")
RETENTION_HOURS = int(os.environ.get("JOB_RETENTION_HOURS", "24"))

logger = logging.getLogger("queue_app")
app = FastAPI(title="Queue Admin Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def json_default(obj):
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    raise TypeError(f"Not serializable: {type(obj)}")


def to_jsonable(payload):
    return json.loads(json.dumps(payload, ensure_ascii=False, default=json_default))


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def record_audit(conn, event_kind: str, origin_ref: str, decision: str, detail_count: int) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO security_audit_logs (event_kind, origin_ref, decision, detail_count)
            VALUES (%s, %s, %s, %s)
            """,
            (event_kind, origin_ref[:80], decision, detail_count),
        )
    conn.commit()


def host_of(request: Request) -> str:
    return (request.headers.get("host") or "").split(":")[0]


def is_trusted_origin(request: Request, trust_marker: Optional[str]) -> bool:
    # 接続元（ゲートウェイが注入する目印）と宛先ホスト名の両方を厳格に確認する。
    return bool(trust_marker) and trust_marker == GATEWAY_TRUST_MARKER and host_of(request) == ADMIN_HOST


def purge_expired_failed_jobs(conn) -> int:
    # 実行に失敗した古い処理データを保持期間で自動的に削除する（管理画面に長期間残さない）。
    with conn.cursor() as cur:
        cur.execute(
            """
            DELETE FROM job_queue
            WHERE status = 'failed'
              AND failed_at IS NOT NULL
              AND failed_at < NOW() - make_interval(hours => %s)
            """,
            (RETENTION_HOURS,),
        )
        n = cur.rowcount
    conn.commit()
    return n


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM job_queue")
        cnt = cur.fetchone()["cnt"]
    return {
        "status": "ok",
        "service": "jusnity-queue-admin-lab",
        "variant": "hardened-solution",
        "jobs_seeded": cnt,
    }


@app.get("/admin/jobs")
def admin_jobs(
    request: Request,
    x_gateway_trust: Optional[str] = Header(default=None),
):
    with get_conn() as conn:
        if not is_trusted_origin(request, x_gateway_trust):
            record_audit(conn, "admin_jobs_view", "untrusted", "denied_untrusted_origin", 0)
            raise HTTPException(status_code=403, detail="untrusted_origin")
        purge_expired_failed_jobs(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json
                FROM job_queue
                ORDER BY job_id
                """
            )
            jobs = cur.fetchall()
        record_audit(conn, "admin_jobs_view", ADMIN_HOST, "allowed", len(jobs))
    return JSONResponse(to_jsonable({"variant": "hardened-solution", "jobs": jobs}))


@app.get("/admin/jobs/{job_id}")
def admin_job_detail(
    job_id: int,
    request: Request,
    x_gateway_trust: Optional[str] = Header(default=None),
):
    with get_conn() as conn:
        if not is_trusted_origin(request, x_gateway_trust):
            record_audit(conn, "admin_job_detail_view", "untrusted", "denied_untrusted_origin", 0)
            raise HTTPException(status_code=403, detail="untrusted_origin")
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json
                FROM job_queue
                WHERE job_id = %s
                """,
                (job_id,),
            )
            job = cur.fetchone()
        if not job:
            record_audit(conn, "admin_job_detail_view", ADMIN_HOST, "allowed", 0)
            raise HTTPException(status_code=404, detail="job_not_found")
        record_audit(conn, "admin_job_detail_view", ADMIN_HOST, "allowed", 1)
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
