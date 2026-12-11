"""教材用の求人サイト（架空）の「応募の控え」照会 API。

solution ブランチ（多層の修正を入れた構成）。
- 層1：/api/receipts/{受付番号} はログインを求め、本人の控えだけを返す
- 層2：旧画面向けの /api/v1/receipt-status にも同じ本人確認を通す
- 層3：入口（gateway）と構成側（docker-compose.yml・gateway/nginx.conf）
- 層4：照会のたびに記録を残し、拒否が続く相手を検知する
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-receipt-lookup-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# 検知のしきい値：同じ相手の拒否が ALERT_WINDOW_SECONDS 秒に ALERT_THRESHOLD 回以上
ALERT_WINDOW_SECONDS = 60
ALERT_THRESHOLD = 5

app = FastAPI(title="Demo job board receipt lookup lab", docs_url=None, redoc_url=None, openapi_url=None)

RECEIPT_SQL = """
SELECT r.receipt_no, r.job_title, r.status, r.applied_at::text AS applied_at,
       m.email AS contact_email
FROM lab_receipts r JOIN lab_members m ON m.member_id = r.member_id
"""

NO_STORE = {"Cache-Control": "no-store"}


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def member_from_auth(conn, authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    return conn.execute(
        "SELECT member_id, display_name FROM lab_members WHERE api_token = %s", (token,)
    ).fetchone()


def parse_receipt_no(raw: Optional[str]) -> Optional[int]:
    if raw is None or not raw.isascii() or not raw.isdigit() or len(raw) > 9:
        return None
    return int(raw)


def client_ip(request: Request) -> str:
    # api は gateway の後ろの内部ネットワークにだけいるので、gateway が付けた X-Real-IP を使う
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")


def fetch_owned_receipt(conn, member_id: int, receipt_no: Optional[int]):
    if receipt_no is None:
        return None
    return conn.execute(
        RECEIPT_SQL + " WHERE r.receipt_no = %s AND r.member_id = %s", (receipt_no, member_id)
    ).fetchone()


def maybe_alert(conn, actor_member_id: Optional[int], ip: str) -> None:
    if actor_member_id is not None:
        actor_ref = "member:%d" % actor_member_id
        n = conn.execute(
            "SELECT count(*) AS n FROM lookup_audit_logs WHERE actor_member_id = %s"
            " AND decision LIKE 'denied%%' AND created_at > now() - make_interval(secs => %s)",
            (actor_member_id, ALERT_WINDOW_SECONDS),
        ).fetchone()["n"]
    else:
        actor_ref = "ip:%s" % ip
        n = conn.execute(
            "SELECT count(*) AS n FROM lookup_audit_logs WHERE actor_member_id IS NULL AND client_ip = %s"
            " AND decision LIKE 'denied%%' AND created_at > now() - make_interval(secs => %s)",
            (ip, ALERT_WINDOW_SECONDS),
        ).fetchone()["n"]
    if n < ALERT_THRESHOLD:
        return
    recent = conn.execute(
        "SELECT 1 FROM security_alerts WHERE actor_ref = %s AND created_at > now() - make_interval(secs => %s)",
        (actor_ref, ALERT_WINDOW_SECONDS),
    ).fetchone()
    if recent:
        return
    conn.execute(
        "INSERT INTO security_alerts (alert_kind, actor_ref, denied_count) VALUES ('lookup_enumeration', %s, %s)",
        (actor_ref, n),
    )


def record(conn, actor_member_id: Optional[int], endpoint_kind: str, target_ref: str, decision: str, ip: str) -> None:
    # 記録にはメールアドレス・トークン・氏名を入れない（受付番号と判定だけ）
    conn.execute(
        "INSERT INTO lookup_audit_logs (actor_member_id, endpoint_kind, target_ref, decision, client_ip)"
        " VALUES (%s, %s, %s, %s, %s)",
        (actor_member_id, endpoint_kind, target_ref, decision, ip),
    )
    if decision.startswith("denied"):
        maybe_alert(conn, actor_member_id, ip)


def target_of(receipt_no: Optional[int]) -> str:
    return "receipt:%d" % receipt_no if receipt_no is not None else "receipt:invalid"


def unauthorized():
    return JSONResponse({"detail": "authentication_required"}, status_code=401, headers=NO_STORE)


def not_found():
    # 他人の控えと存在しない番号を同じ応答にして、番号の有無を見分けられないようにする
    return JSONResponse({"detail": "not_found"}, status_code=404, headers=NO_STORE)


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_receipts").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "receipts_seeded": n >= 8}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><meta charset='utf-8'>"
        "<title>Demo job board (lab)</title>"
        "<h1>応募の控えの確認（教材用の架空サイト）</h1>"
        "<p>ログインしたうえで、自分の応募の控えだけを確認できます。</p>"
    )


@app.get("/api/receipts/{receipt_no}")
def get_receipt(receipt_no: str, request: Request, authorization: Optional[str] = Header(default=None)):
    rno = parse_receipt_no(receipt_no)
    ip = client_ip(request)
    with db() as conn:
        member = member_from_auth(conn, authorization)
        if not member:
            record(conn, None, "receipt_detail", target_of(rno), "denied_unauthenticated", ip)
            return unauthorized()
        row = fetch_owned_receipt(conn, member["member_id"], rno)
        if not row:
            record(conn, member["member_id"], "receipt_detail", target_of(rno), "denied_not_found", ip)
            return not_found()
        record(conn, member["member_id"], "receipt_detail", target_of(rno), "allowed", ip)
    return JSONResponse({"receipt": row}, headers=NO_STORE)


@app.get("/api/v1/receipt-status")
def legacy_receipt_status(request: Request, receipt_no: Optional[str] = None, authorization: Optional[str] = Header(default=None)):
    rno = parse_receipt_no(receipt_no)
    ip = client_ip(request)
    with db() as conn:
        member = member_from_auth(conn, authorization)
        if not member:
            record(conn, None, "receipt_status_legacy", target_of(rno), "denied_unauthenticated", ip)
            return unauthorized()
        row = fetch_owned_receipt(conn, member["member_id"], rno)
        if not row:
            record(conn, member["member_id"], "receipt_status_legacy", target_of(rno), "denied_not_found", ip)
            return not_found()
        record(conn, member["member_id"], "receipt_status_legacy", target_of(rno), "allowed", ip)
    return JSONResponse({"receipt_no": row["receipt_no"], "status": row["status"]}, headers=NO_STORE)


@app.get("/api/me/receipts")
def my_receipts(request: Request, authorization: Optional[str] = Header(default=None)):
    ip = client_ip(request)
    with db() as conn:
        member = member_from_auth(conn, authorization)
        if not member:
            record(conn, None, "receipt_list", "member:self", "denied_unauthenticated", ip)
            return unauthorized()
        rows = conn.execute(
            RECEIPT_SQL + " WHERE r.member_id = %s ORDER BY r.receipt_no", (member["member_id"],)
        ).fetchall()
        record(conn, member["member_id"], "receipt_list", "member:self", "allowed", ip)
    return JSONResponse({"receipts": rows}, headers=NO_STORE)
