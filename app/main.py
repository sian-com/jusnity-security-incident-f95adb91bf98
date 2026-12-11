"""教材用のデモ企業サイト＋簡易CMS（多層修正済みの solution ブランチ版）。架空データのみを扱う。"""
import base64
import binascii
import hashlib
import hmac
import html
import logging
import os
import re
from html.parser import HTMLParser
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SITE_NAME = "デモ企業サイト（架空）"
SLUG_RE = re.compile(r"^[a-z0-9-]{1,40}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

# 層1：ページを書き換えられる役割
EDIT_ROLES = frozenset({"admin", "editor"})

# 層2：保存時に拒否するマークアップ（実行・自動遷移・埋め込み・イベント属性・危険なURL）
DISALLOWED_MARKUP = re.compile(
    r"<\s*/?\s*(script|iframe|frame|frameset|object|embed|meta|link|style|base|form|svg|math|template)\b"
    r"|\bon[a-z]+\s*="
    r"|javascript\s*:"
    r"|vbscript\s*:"
    r"|data\s*:\s*text/html",
    re.I,
)

# 層2：公開ページに付けるセキュリティヘッダー
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'none'; object-src 'none'; frame-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}
NO_STORE = {"Cache-Control": "no-store"}

logger = logging.getLogger("lab_site")

# 層3：API 仕様ページ（/docs・/redoc・/openapi.json）を公開しない
app = FastAPI(title="Lab Corporate Site Demo", docs_url=None, redoc_url=None, openapi_url=None)


class PageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=120)
    body_html: str = Field(min_length=1, max_length=20000)


class InquiryIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(min_length=1, max_length=60)
    email: str = Field(min_length=3, max_length=120)
    message: str = Field(min_length=1, max_length=2000)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


# ---------------------------------------------------------------------------
# 層2：出力時の許可リスト無害化（DB が直接書き換えられた場合にも実行可能なマークアップを出さない）
# ---------------------------------------------------------------------------
ALLOWED_TAGS = frozenset({"p", "h2", "h3", "ul", "ol", "li", "strong", "em", "br", "a", "small"})
VOID_TAGS = frozenset({"br"})
DROP_CONTENT_TAGS = frozenset({
    "script", "style", "iframe", "frame", "frameset", "noframes", "object", "embed", "template",
    "noscript", "svg", "math", "title", "textarea", "select", "xmp", "plaintext",
})
SAFE_HREF_RE = re.compile(r"^/(?!/)[A-Za-z0-9/_\-.#?=&]*$")


class _AllowListSanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.open_tags: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in DROP_CONTENT_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth or tag not in ALLOWED_TAGS:
            return
        if tag == "a":
            href = next((v for k, v in attrs if k == "href" and v), None)
            if href and SAFE_HREF_RE.fullmatch(href):
                self.out.append(f'<a href="{html.escape(href, quote=True)}">')
            else:
                self.out.append("<a>")
        else:
            self.out.append(f"<{tag}>")
        if tag not in VOID_TAGS:
            self.open_tags.append(tag)

    def handle_startendtag(self, tag, attrs):
        if tag in DROP_CONTENT_TAGS:
            return
        self.handle_starttag(tag, attrs)
        if tag in self.open_tags and tag not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in DROP_CONTENT_TAGS:
            self.skip_depth = max(0, self.skip_depth - 1)
            return
        if self.skip_depth or tag not in ALLOWED_TAGS or tag in VOID_TAGS or tag not in self.open_tags:
            return
        while self.open_tags:
            t = self.open_tags.pop()
            self.out.append(f"</{t}>")
            if t == tag:
                break

    def handle_data(self, data):
        if not self.skip_depth:
            self.out.append(html.escape(data, quote=False))

    def result(self) -> str:
        self.close()
        while self.open_tags:
            self.out.append(f"</{self.open_tags.pop()}>")
        return "".join(self.out)


def sanitize_html(fragment: str) -> str:
    s = _AllowListSanitizer()
    s.feed(fragment)
    return s.result()


# ---------------------------------------------------------------------------
# 共通処理
# ---------------------------------------------------------------------------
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
    if not authorization or not authorization.startswith("Basic ") or len(authorization) > 512:
        return None
    try:
        raw = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    if ":" not in raw:
        return None
    username, password = raw.split(":", 1)
    if not username or not password:
        return None
    return username, password


def authenticate(conn: psycopg.Connection, creds: Optional[tuple[str, str]]) -> Optional[dict]:
    if creds is None:
        return None
    username, password = creds
    if not USERNAME_RE.fullmatch(username):
        return None
    with conn.cursor() as cur:
        cur.execute(
            "SELECT username, password_hash, role, is_active FROM cms_accounts WHERE username = %s",
            (username,),
        )
        row = cur.fetchone()
    # 層1：無効化されたアカウント（既定パスワードのまま残っていた初期管理者など）は認証しない
    if row and row["is_active"] is True and verify_password(row["password_hash"], password):
        return row
    return None


def fetch_page(conn: psycopg.Connection, slug: str) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute("SELECT slug, title, body_html FROM site_pages WHERE slug = %s", (slug,))
        return cur.fetchone()


def record_audit(
    conn: psycopg.Connection,
    attempted_username: Optional[str],
    target_slug: str,
    decision: str,
    content_sha256: Optional[str],
    client_ip: Optional[str],
) -> None:
    # 層4：パスワード・Authorization ヘッダー・本文そのものは記録しない
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO cms_audit_logs (attempted_username, action, target_slug, decision, content_sha256, client_ip)
            VALUES (%s, 'page_update', %s, %s, %s, %s)
            """,
            (attempted_username, target_slug, decision, content_sha256, client_ip),
        )


def client_ip_of(request: Request) -> Optional[str]:
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    return ip[:64] if ip else None


def render_page(row: dict) -> HTMLResponse:
    body = sanitize_html(row["body_html"])
    doc = (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        f"<title>{html.escape(row['title'])}｜{SITE_NAME}</title></head><body>"
        f"<header><a href='/'>{SITE_NAME}</a></header>"
        f"<main id='page-body'><h1>{html.escape(row['title'])}</h1>{body}</main>"
        "<footer>Jusnity 学習用ラボ（架空データ）</footer></body></html>"
    )
    return HTMLResponse(content=doc, headers=SECURITY_HEADERS)


def not_found_page() -> HTMLResponse:
    return HTMLResponse(
        content="<!doctype html><html lang='ja'><body><p>ページが見つかりません</p></body></html>",
        status_code=404,
        headers=SECURITY_HEADERS,
    )


def cms_error(status: int, detail: str, extra: Optional[dict] = None) -> JSONResponse:
    headers = dict(NO_STORE)
    if extra:
        headers.update(extra)
    return JSONResponse(status_code=status, content={"detail": detail}, headers=headers)


# ---------------------------------------------------------------------------
# エンドポイント
# ---------------------------------------------------------------------------
@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(slug) AS cnt FROM site_pages")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-corp-site-lab", "variant": "hardened-solution", "pages_seeded": cnt}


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
def cms_update_page(
    slug: str,
    payload: PageUpdate,
    request: Request,
    authorization: Optional[str] = Header(default=None),
):
    client_ip = client_ip_of(request)
    target = slug if SLUG_RE.fullmatch(slug) else "<invalid>"
    creds = parse_basic(authorization)
    attempted = creds[0] if creds and USERNAME_RE.fullmatch(creds[0]) else None

    with get_conn() as conn:
        # 層1：認証（既定パスワードの初期管理者は無効化済み）
        account = authenticate(conn, creds)
        if account is None:
            record_audit(conn, attempted, target, "denied_unauthenticated", None, client_ip)
            conn.commit()
            return cms_error(401, "authentication_required", {"WWW-Authenticate": 'Basic realm="lab-cms"'})

        # 層1：役割の確認（閲覧専用アカウントは更新できない）
        if account["role"] not in EDIT_ROLES:
            record_audit(conn, account["username"], target, "denied_forbidden", None, client_ip)
            conn.commit()
            return cms_error(403, "forbidden_role")

        if target == "<invalid>" or fetch_page(conn, slug) is None:
            record_audit(conn, account["username"], target, "not_found", None, client_ip)
            conn.commit()
            return cms_error(404, "page_not_found")

        digest = hashlib.sha256(payload.body_html.encode("utf-8")).hexdigest()

        # 層2：実行・自動遷移・埋め込みにつながるマークアップは保存しない
        if DISALLOWED_MARKUP.search(payload.body_html) or DISALLOWED_MARKUP.search(payload.title):
            record_audit(conn, account["username"], target, "rejected_content", digest, client_ip)
            conn.commit()
            return cms_error(422, "disallowed_markup")

        with conn.cursor() as cur:
            cur.execute(
                "UPDATE site_pages SET title = %s, body_html = %s, updated_by = %s, updated_at = NOW() WHERE slug = %s",
                (payload.title, payload.body_html, account["username"], slug),
            )
        record_audit(conn, account["username"], target, "allowed", digest, client_ip)
        conn.commit()
    return JSONResponse(content={"status": "updated", "slug": slug}, headers=NO_STORE)
