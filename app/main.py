"""教材用の求人サイト（架空）の「応募の控え」照会 API。

main ブランチは脆弱性のある構成。公式発表は不備の中身を公表していないため、
ここでの「受付番号だけで控えを照会できる仕様」は説明のための仮定であり、
実際のシステムの再現ではない。
"""
import os
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-receipt-lookup-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Demo job board receipt lookup lab")

RECEIPT_SQL = """
SELECT r.receipt_no, r.job_title, r.status, r.applied_at::text AS applied_at,
       m.email AS contact_email
FROM lab_receipts r JOIN lab_members m ON m.member_id = r.member_id
"""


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
        "<p>応募完了メールのリンク（/api/receipts/{受付番号}）から控えを確認できます。</p>"
    )


# 仕様の不備（教材の仮定）：応募完了メールのリンクから未ログインでも控えを見られるよう、
# 受付番号（連番）だけで照会でき、本人かどうかを確かめない。応答に会員のメールアドレスが入る。
@app.get("/api/receipts/{receipt_no}")
def get_receipt(receipt_no: int):
    with db() as conn:
        row = conn.execute(RECEIPT_SQL + " WHERE r.receipt_no = %s", (receipt_no,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"receipt": row}


# 旧画面向けに残っている同じ作りの照会経路（同じ仕様の不備を持つ）
@app.get("/api/v1/receipt-status")
def legacy_receipt_status(receipt_no: int):
    with db() as conn:
        row = conn.execute(RECEIPT_SQL + " WHERE r.receipt_no = %s", (receipt_no,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"receipt_no": row["receipt_no"], "status": row["status"], "contact_email": row["contact_email"]}


# 正常系：ログインした会員が自分の応募の控えを一覧で見る
@app.get("/api/me/receipts")
def my_receipts(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        member = member_from_auth(conn, authorization)
        if not member:
            raise HTTPException(status_code=401, detail="authentication_required")
        rows = conn.execute(
            RECEIPT_SQL + " WHERE r.member_id = %s ORDER BY r.receipt_no", (member["member_id"],)
        ).fetchall()
    return {"receipts": rows}
