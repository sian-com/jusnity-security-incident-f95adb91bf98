"""教材用のデモ企業サイト＋簡易CMS（脆弱な main ブランチ版）。架空データのみを扱う。"""
import base64
import binascii
import hashlib
import hmac
import html
import os
import re
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SITE_NAME = "デモ企業サイト（架空）"
SLUG_RE = re.compile(r"^[a-z0-9-]{1,40}$")

app = FastAPI(title="Lab Corporate Site Demo")


class PageUpdate(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body_html: str = Field(min_length=1, max_length=20000)


class InquiryIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=60)
    email: str = Field(min_length=3, max_length=120)
    message: str = Field(min_length=1, max_length=2000)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def verify_password(stored: str, password: str) -> bool:
    try:
        algo, iterations, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(calc.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


def parse_basic(authorization: Optional[str]) -> Optional[tuple[str, str]]:
    if not authorization or not authorization.startswith("Basic "):
        return None
    try:
        raw = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    if ":" not in raw:
        return None
    username, password = raw.split(":", 1)
    return username, password


def authenticate(conn: psycopg.Connection, creds: Optional[tuple[str, str]]) -> Optional[dict]:
    if creds is None:
        return None
    username, password = creds
    with conn.cursor() as cur:
        cur.execute(
            "SELECT username, password_hash, role, is_active FROM cms_accounts WHERE username = %s",
            (username,),
        )
        row = cur.fetchone()
    if row and row["is_active"] and verify_password(row["password_hash"], password):
        return row
    return None


def fetch_page(conn: psycopg.Connection, slug: str) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute("SELECT slug, title, body_html FROM site_pages WHERE slug = %s", (slug,))
        return cur.fetchone()


def render_page(row: dict) -> HTMLResponse:
    # 脆弱：CMSに保存された本文HTMLを無害化せずにそのまま公開ページへ埋め込む
    doc = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        f"<title>{html.escape(row['title'])}｜{SITE_NAME}</title></head><body>"
        f"<header><a href='/'>{SITE_NAME}</a></header>"
        f"<main id='page-body'><h1>{html.escape(row['title'])}</h1>{row['body_html']}</main>"
        "<footer>Jusnity 学習用ラボ（架空データ）</footer></body></html>"
    )
    return HTMLResponse(content=doc)


def not_found_page() -> HTMLResponse:
    return HTMLResponse(content="<!doctype html><html lang='ja'><body><p>ページが見つかりません</p></body></html>", status_code=404)


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(slug) AS cnt FROM site_pages")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-corp-site-lab", "variant": "vulnerable-main", "pages_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def home():
    with get_conn() as conn:
        row = fetch_page(conn, "home")
    return render_page(row) if row else not_found_page()


@app.get("/pages/{slug}", response_class=HTMLResponse)
def public_page(slug: str):
    if not SLUG_RE.fullmatch(slug):
        return not_found_page()
    with get_conn() as conn:
        row = fetch_page(conn, slug)
    return render_page(row) if row else not_found_page()


@app.post("/api/inquiries", status_code=201)
def create_inquiry(payload: InquiryIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO inquiry_contacts (full_name, email, message) VALUES (%s, %s, %s)",
            (payload.full_name, payload.email, payload.message),
        )
    return {"status": "received"}


@app.put("/cms/api/pages/{slug}")
def cms_update_page(slug: str, payload: PageUpdate, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        # 脆弱：既定パスワードのままの管理者アカウントが有効で、役割（role）も確認していない
        account = authenticate(conn, parse_basic(authorization))
        if account is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication_required"},
                headers={"WWW-Authenticate": 'Basic realm="lab-cms"'},
            )
        if not SLUG_RE.fullmatch(slug) or fetch_page(conn, slug) is None:
            return JSONResponse(status_code=404, content={"detail": "page_not_found"})
        # 脆弱：本文に script・meta refresh・iframe などが含まれていても検査せずに保存する
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE site_pages SET title = %s, body_html = %s, updated_by = %s, updated_at = NOW() WHERE slug = %s",
                (payload.title, payload.body_html, account["username"], slug),
            )
        # 脆弱：誰がいつどのページを更新したか・失敗したログイン試行を cms_audit_logs に一切記録しない
        conn.commit()
    return {"status": "updated", "slug": slug}
