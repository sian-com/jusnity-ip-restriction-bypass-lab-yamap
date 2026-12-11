import asyncio
import hmac
import ipaddress
import json
import logging
import os
import socket
from contextlib import asynccontextmanager
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
# ゲートウェイ（社内IP制限つきの正規経路）が注入する「社内接続である」目印。
# 教材では固定値をリポジトリ内（nginx.conf・compose）に置いているため、秘密ではない。
# 本番ではシークレットストアから注入して定期的にローテーションし、これ単独には頼らない
# （下の接続元アドレスと宛先ホスト名の検証とあわせて使う）。
GATEWAY_TRUST_MARKER = os.environ.get("GATEWAY_TRUST_MARKER", "demo-internal-gateway-marker")
ADMIN_HOST = os.environ.get("ADMIN_HOST", "admin.internal.demo")
# 正規のゲートウェイのホスト名。内部ネットワークの名前解決で得たアドレスだけを接続元として信頼する。
TRUSTED_GATEWAY_HOST = os.environ.get("TRUSTED_GATEWAY_HOST", "gateway")
RETENTION_HOURS = int(os.environ.get("JOB_RETENTION_HOURS", "24"))
PURGE_INTERVAL_SECONDS = max(1, int(os.environ.get("PURGE_INTERVAL_SECONDS", "300")))

logger = logging.getLogger("queue_app")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def run_retention_purge() -> None:
    # 保持期間を過ぎた失敗ジョブと古い監査ログを削除する。削除の条件は DB 側の関数に固定してあり、
    # アプリのロールには job_queue・security_audit_logs への DELETE 権限を与えていない。
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT purge_expired_failed_jobs(%s) AS n", (RETENTION_HOURS,))
        n = cur.fetchone()["n"]
        cur.execute("SELECT purge_old_audit_logs() AS n")
        m = cur.fetchone()["n"]
        conn.commit()
    if n or m:
        logger.info("retention purge: failed_jobs=%s audit_logs=%s", n, m)


async def purge_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(run_retention_purge)
        except Exception as exc:  # DB が一時的に使えなくても次の周期で再試行する
            logger.error("retention purge failed: %s", type(exc).__name__)
        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # 起動時に1回消してから受け付け、その後も定期的に消す（一覧を開いたときだけに頼らない）。
    try:
        await asyncio.to_thread(run_retention_purge)
    except Exception as exc:
        logger.error("startup retention purge failed: %s", type(exc).__name__)
    task = asyncio.create_task(purge_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Queue Admin Demo Portal", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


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


def _clip(value: str, limit: int = 80) -> str:
    # クライアントが自由に送れる値（Host・パス）は、表示できる文字だけにして長さを切ってから記録する。
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in (value or ""))
    return cleaned[:limit] or "-"


def record_audit(conn, request: Request, event_kind: str, origin_ref: str, decision: str, detail_count: int) -> None:
    # 個人情報・トークン（ゲートウェイの目印を含む）は記録しない。調査に使う接続元アドレス・Host・パスだけを残す。
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO security_audit_logs
                (event_kind, origin_ref, decision, detail_count, client_addr, request_host, request_path)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                event_kind,
                origin_ref,
                decision,
                detail_count,
                _clip(request.client.host if request.client else ""),
                _clip(request.headers.get("host", "")),
                _clip(request.url.path),
            ),
        )
    conn.commit()


def host_of(request: Request) -> str:
    return (request.headers.get("host") or "").split(":")[0]


def gateway_addresses() -> set:
    # 正規ゲートウェイの現在のアドレスを内部ネットワークの名前解決で得る（再起動でアドレスが変わっても追従する）。
    try:
        infos = socket.getaddrinfo(TRUSTED_GATEWAY_HOST, None)
    except OSError:
        return set()
    return {ipaddress.ip_address(info[4][0]) for info in infos}


def is_from_gateway(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return addr in gateway_addresses()


def is_trusted_origin(request: Request, trust_marker: Optional[str]) -> bool:
    # 接続元アドレス（正規ゲートウェイか）、ゲートウェイの目印、宛先ホスト名の3つをすべて確認する。
    # X-Forwarded-For などクライアントが偽れるヘッダーは接続元の判定に使わない（uvicorn は --no-proxy-headers）。
    marker_ok = trust_marker is not None and hmac.compare_digest(
        trust_marker.encode("utf-8"), GATEWAY_TRUST_MARKER.encode("utf-8")
    )
    host_ok = hmac.compare_digest(host_of(request).encode("utf-8"), ADMIN_HOST.encode("utf-8"))
    return marker_ok and host_ok and is_from_gateway(request)


def deny(conn, request: Request, event_kind: str):
    record_audit(conn, request, event_kind, "untrusted", "denied_untrusted_origin", 0)
    raise HTTPException(status_code=403, detail="untrusted_origin")


# 一覧・詳細とも、保持期間を過ぎた失敗ジョブは（削除の周期を待たずに）返さない。
VISIBLE_JOBS = """
    SELECT job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json
    FROM job_queue
    WHERE NOT (status = 'failed' AND failed_at IS NOT NULL
               AND failed_at < NOW() - make_interval(hours => %s))
"""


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
            deny(conn, request, "admin_jobs_view")
        with conn.cursor() as cur:
            cur.execute(VISIBLE_JOBS + " ORDER BY job_id", (RETENTION_HOURS,))
            jobs = cur.fetchall()
        record_audit(conn, request, "admin_jobs_view", "trusted_gateway", "allowed", len(jobs))
    return JSONResponse(to_jsonable({"variant": "hardened-solution", "jobs": jobs}))


@app.get("/admin/jobs/{job_id}")
def admin_job_detail(
    job_id: int,
    request: Request,
    x_gateway_trust: Optional[str] = Header(default=None),
):
    with get_conn() as conn:
        if not is_trusted_origin(request, x_gateway_trust):
            deny(conn, request, "admin_job_detail_view")
        with conn.cursor() as cur:
            cur.execute(VISIBLE_JOBS + " AND job_id = %s", (RETENTION_HOURS, job_id))
            job = cur.fetchone()
        record_audit(conn, request, "admin_job_detail_view", "trusted_gateway", "allowed", 1 if job else 0)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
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
