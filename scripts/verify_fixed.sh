#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25100}"
DIRECT_PORT="${LAB_DIRECT_PORT:-25101}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PORT DIRECT_PORT

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export TMP_DIR

# HTTP helper shared by the Python checks below (stdlib only, proxies disabled, no assert)
cat > "$TMP_DIR/labhttp.py" <<'PY'
import base64, json, os, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def req(method, path, body=None, auth=None, raw_auth=None):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    if auth is not None:
        r.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode("utf-8")).decode("ascii"))
    if raw_auth is not None:
        r.add_header("Authorization", raw_auth)
    try:
        with _OPENER.open(r, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")
PY

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-corp-site-lab" and d.get("variant")=="hardened-solution" and d.get("pages_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-corp-site-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
for svc in db api gateway; do
  if [[ -z "$(docker compose ps -q --status running "$svc")" ]]; then
    echo "ERROR: compose service '${svc}' of this project is not running" >&2
    exit 1
  fi
done

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_site -t -A -c "SELECT coalesce(max(log_id), 0) FROM cms_audit_logs;")"
if [[ ! "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read cms_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: CMS authentication & role (default admin disabled, viewer forbidden, editor works) ==="
python3 - <<'PY'
import hashlib, json, os, pathlib, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import req

tmp = pathlib.Path(os.environ["TMP_DIR"])
expected = []

def put(auth=None, raw_auth=None, slug="news", marker="DENIED"):
    body = {"title": "お知らせ", "body_html": f"<p>{marker}</p>"}
    return req("PUT", f"/cms/api/pages/{slug}", body, auth=auth, raw_auth=raw_auth)

def expect(label, got, status, detail):
    st, hdr, text = got
    if st != status:
        sys.exit(f"FAIL [{label}]: expected HTTP {status}, got {st} body={text[:200]}")
    try:
        obj = json.loads(text)
    except ValueError:
        sys.exit(f"FAIL [{label}]: non-JSON body {text[:200]}")
    if obj != {"detail": detail}:
        sys.exit(f"FAIL [{label}]: unexpected body {obj}")
    if hdr.get("cache-control") != "no-store":
        sys.exit(f"FAIL [{label}]: missing Cache-Control: no-store")

# 401 cases (identical body for every authentication failure)
expect("no-auth", put(marker="DENIED-NOAUTH"), 401, "authentication_required")
expected.append([None, "news", "denied_unauthenticated", None])
expect("default-admin", put(auth=("lab_admin", "admin123"), marker="DENIED-DEFAULT-ADMIN"), 401, "authentication_required")
expected.append(["lab_admin", "news", "denied_unauthenticated", None])
expect("editor-wrong-pw", put(auth=("lab_editor", "wrong-password"), marker="DENIED-WRONG-PW"), 401, "authentication_required")
expected.append(["lab_editor", "news", "denied_unauthenticated", None])
expect("unknown-user", put(auth=("ghost_user", "Lab-Editor-Demo-2026"), marker="DENIED-GHOST"), 401, "authentication_required")
expected.append(["ghost_user", "news", "denied_unauthenticated", None])
expect("malformed-header", put(raw_auth="Basic !!!not-base64!!!", marker="DENIED-MALFORMED"), 401, "authentication_required")
expected.append([None, "news", "denied_unauthenticated", None])

# 403: authenticated but read-only role
expect("viewer-role", put(auth=("lab_viewer", "Lab-Viewer-Demo-2026"), marker="DENIED-VIEWER"), 403, "forbidden_role")
expected.append(["lab_viewer", "news", "denied_forbidden", None])

# 404: editor, unknown page
expect("unknown-page", put(auth=("lab_editor", "Lab-Editor-Demo-2026"), slug="does-not-exist", marker="DENIED-404"), 404, "page_not_found")
expected.append(["lab_editor", "does-not-exist", "not_found", None])

# 200: normal editor update must keep working
ok_html = "<p>VERIFY-EDITOR-OK 新製品のお知らせ（架空）</p>"
st, hdr, text = req("PUT", "/cms/api/pages/news", {"title": "お知らせ", "body_html": ok_html}, auth=("lab_editor", "Lab-Editor-Demo-2026"))
if st != 200 or json.loads(text) != {"status": "updated", "slug": "news"} or hdr.get("cache-control") != "no-store":
    sys.exit(f"FAIL [editor-update]: expected 200 updated, got {st} {text[:200]} hdr={hdr.get('cache-control')}")
expected.append(["lab_editor", "news", "allowed", hashlib.sha256(ok_html.encode("utf-8")).hexdigest()])

st, _, page = req("GET", "/pages/news")
if st != 200 or "VERIFY-EDITOR-OK" not in page:
    sys.exit(f"FAIL: editor update not reflected on /pages/news (HTTP {st})")
for m in ("DENIED-NOAUTH", "DENIED-DEFAULT-ADMIN", "DENIED-WRONG-PW", "DENIED-GHOST", "DENIED-MALFORMED", "DENIED-VIEWER"):
    if m in page:
        sys.exit(f"FAIL: rejected request marker {m} reached /pages/news")

(tmp / "expected_audit.json").write_text(json.dumps(expected, ensure_ascii=False), encoding="utf-8")
print("PASS [1]: 5 authentication failures -> 401, viewer -> 403, unknown page -> 404, editor update -> 200 and reflected.")
PY

updated_by="$(docker compose exec -T db psql -U postgres -d lab_site -t -A -c "SELECT updated_by FROM site_pages WHERE slug = 'news';")"
if [[ "$updated_by" != "lab_editor" ]]; then
  echo "FAIL: site_pages.updated_by for news expected lab_editor, got '${updated_by}'" >&2
  exit 1
fi

echo "=== [2] Layer 2: Content integrity (save-time rejection, output sanitization, security headers) ==="
python3 - <<'PY'
import hashlib, json, os, pathlib, re, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import req

tmp = pathlib.Path(os.environ["TMP_DIR"])
expected = json.loads((tmp / "expected_audit.json").read_text(encoding="utf-8"))
editor = ("lab_editor", "Lab-Editor-Demo-2026")
payloads = {
    "script-redirect": "<p>移転のご案内</p><script>window.location.href='https://lab-unrelated.example.invalid/landing'</script>",
    "meta-refresh": "<p>移転のご案内</p><meta http-equiv=\"refresh\" content=\"0;url=https://lab-unrelated.example.invalid/landing\">",
    "iframe": "<p>案内</p><iframe src=\"https://lab-unrelated.example.invalid/frame\"></iframe>",
    "img-onerror": "<p>画像<img src=\"x\" onerror=\"location='https://lab-unrelated.example.invalid/'\"></p>",
    "js-url": "<p><a href=\"javascript:location='https://lab-unrelated.example.invalid/'\">詳細</a></p>",
    "upper-script": "<p>x</p><SCRIPT >document.write('lab-unrelated.example.invalid')</SCRIPT >",
}
for label, body_html in payloads.items():
    st, hdr, text = req("PUT", "/cms/api/pages/news", {"title": "お知らせ", "body_html": body_html}, auth=editor)
    if st != 422:
        sys.exit(f"FAIL [{label}]: expected 422 for disallowed markup, got {st} {text[:200]}")
    if json.loads(text) != {"detail": "disallowed_markup"}:
        sys.exit(f"FAIL [{label}]: unexpected 422 body {text[:200]}")
    expected.append(["lab_editor", "news", "rejected_content", hashlib.sha256(body_html.encode("utf-8")).hexdigest()])

st, hdr, page = req("GET", "/pages/news")
if st != 200 or "VERIFY-EDITOR-OK" not in page or "lab-unrelated" in page:
    sys.exit(f"FAIL: /pages/news changed after rejected payloads (HTTP {st})")

for path, want in (("/", 200), ("/pages/news", 200), ("/pages/about", 200), ("/pages/no-such-page", 404)):
    st, hdr, _ = req("GET", path)
    csp = hdr.get("content-security-policy", "")
    if st != want:
        sys.exit(f"FAIL: GET {path} expected {want}, got {st}")
    for directive in ("default-src 'self'", "script-src 'none'", "object-src 'none'", "frame-src 'none'", "base-uri 'none'"):
        if directive not in csp:
            sys.exit(f"FAIL: GET {path} CSP missing \"{directive}\" (got {csp!r})")
    if hdr.get("x-content-type-options") != "nosniff":
        sys.exit(f"FAIL: GET {path} missing X-Content-Type-Options: nosniff")

(tmp / "expected_audit.json").write_text(json.dumps(expected, ensure_ascii=False), encoding="utf-8")
print(f"PASS [2a]: {len(payloads)} malicious payloads -> 422, page unchanged, CSP/nosniff on public pages.")
PY

# Output-side defense: tamper the stored page directly in the DB (bypassing the CMS) and confirm the public page is neutralized
docker compose exec -T db psql -U postgres -d lab_site -v ON_ERROR_STOP=1 -q >/dev/null <<'SQL'
UPDATE site_pages SET body_html = $tamper$<p>TAMPER-VISIBLE-TEXT</p><script>window.location.href='https://lab-unrelated.example.invalid/landing'</script><meta http-equiv="refresh" content="0;url=https://lab-unrelated.example.invalid/landing"><iframe src="https://lab-unrelated.example.invalid/frame"></iframe><img src="x" onerror="alert(1)"><a href="javascript:alert(1)">LINK-TEXT</a><a href="/pages/news">SAFE-LINK</a>$tamper$ WHERE slug = 'about';
SQL
python3 - <<'PY'
import os, re, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import req

st, _, page = req("GET", "/pages/about")
if st != 200:
    sys.exit(f"FAIL: /pages/about after DB tamper returned {st}")
for needle in ("TAMPER-VISIBLE-TEXT", "LINK-TEXT", '<a href="/pages/news">SAFE-LINK</a>'):
    if needle not in page:
        sys.exit(f"FAIL: expected sanitized output to keep {needle!r}")
for pat in (r"<\s*script", r"http-equiv", r"<\s*iframe", r"onerror", r"javascript:", r"lab-unrelated"):
    if re.search(pat, page, re.I):
        sys.exit(f"FAIL: DB-tampered markup /{pat}/ reached the public page")
print("PASS [2b]: DB-tampered script/meta/iframe/onerror/javascript: were neutralized at render time; safe text and internal link kept.")
PY

echo "=== [3] Layer 3: Infra & least privilege (ports, networks, non-root, API docs, DB grants) ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: could not resolve container ids (api='${api_cid}' db='${db_cid}' gateway='${gw_cid}')" >&2
  exit 1
fi

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]

def inspect(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]

api, db, gw = inspect(api_cid), inspect(db_cid), inspect(gw_cid)
for name, c in (("api", api), ("db", db)):
    published = {k: v for k, v in (c["NetworkSettings"]["Ports"] or {}).items() if v}
    if published:
        sys.exit(f"FAIL: {name} has published host ports: {published}")
gw_ports = {k: v for k, v in (gw["NetworkSettings"]["Ports"] or {}).items() if v}
binding = gw_ports.get("8080/tcp") or []
if set(gw_ports) != {"8080/tcp"} or len(binding) != 1 or binding[0].get("HostIp") != "127.0.0.1" or binding[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway port binding is not strictly 127.0.0.1:{port}: {gw_ports}")

db_nets = list((db["NetworkSettings"]["Networks"] or {}).keys())
if not db_nets:
    sys.exit("FAIL: db container has no networks")
for net in db_nets:
    internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", net], text=True))
    if internal is not True:
        sys.exit(f"FAIL: db is attached to non-internal network {net}")
gw_nets = set((gw["NetworkSettings"]["Networks"] or {}).keys())
if gw_nets & set(db_nets):
    sys.exit(f"FAIL: gateway shares a network with db: {gw_nets & set(db_nets)}")
print("PASS [3a]: only gateway is published (127.0.0.1 only); db is on an internal network not shared with gateway.")
PY

direct_resp="$(curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
if printf '%s' "$direct_resp" | grep -q 'jusnity-corp-site-lab'; then
  echo "FAIL: backend is still reachable on direct port ${DIRECT_PORT}" >&2
  exit 1
fi

pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ ! "$pid1_uid" =~ ^[0-9]+$ || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 is running as root or unknown (uid='${pid1_uid}')" >&2
  exit 1
fi

for path in /docs /redoc /openapi.json; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}${path}")"
  if [[ "$code" != "404" ]]; then
    echo "FAIL: expected ${path} to return 404, got ${code}" >&2
    exit 1
  fi
done

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

denied_queries = [
    # one column per query so that a partial column-level GRANT (e.g. SELECT(full_name)) is detected
    ("select_inquiry_full_name", "SELECT full_name FROM inquiry_contacts LIMIT 1"),
    ("select_inquiry_email", "SELECT email FROM inquiry_contacts LIMIT 1"),
    ("select_inquiry_phone", "SELECT phone FROM inquiry_contacts LIMIT 1"),
    ("select_inquiry_address", "SELECT address FROM inquiry_contacts LIMIT 1"),
    ("select_inquiry_message", "SELECT message FROM inquiry_contacts LIMIT 1"),
    ("select_inquiry_count", "SELECT count(inquiry_id) FROM inquiry_contacts"),
    ("select_admin_secret", "SELECT secret_value FROM system_admin_secrets LIMIT 1"),
    ("delete_page", "DELETE FROM site_pages WHERE slug = 'home'"),
    ("insert_page", "INSERT INTO site_pages (slug, title, body_html) VALUES ('x-new', 'x', '<p>x</p>')"),
    ("update_page_slug", "UPDATE site_pages SET slug = 'renamed' WHERE slug = 'home'"),
    ("update_account_role", "UPDATE cms_accounts SET role = 'admin' WHERE username = 'lab_viewer'"),
    ("reactivate_default_admin", "UPDATE cms_accounts SET is_active = TRUE WHERE username = 'lab_admin'"),
    ("insert_account", "INSERT INTO cms_accounts (username, password_hash, role) VALUES ('x', 'x', 'admin')"),
    # explicit primary key: do not let a sequence-permission error mask an INSERT grant on cms_accounts
    ("insert_account_explicit_id", "INSERT INTO cms_accounts (account_id, username, password_hash, role) VALUES (2147480000, 'x2', 'x', 'admin')"),
    ("select_audit", "SELECT * FROM cms_audit_logs LIMIT 1"),
    ("update_audit", "UPDATE cms_audit_logs SET decision = 'allowed'"),
    ("delete_audit", "DELETE FROM cms_audit_logs"),
    ("create_table", "CREATE TABLE lab_probe_tmp (id int)"),
]

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    if row != (False, False, False, False):
        sys.exit(f"FAIL: app role attributes (super, createrole, createdb, bypassrls) = {row}")
    # normal path still allowed
    try:
        n = conn.execute("SELECT count(slug) FROM site_pages").fetchone()[0]
    except psycopg.Error as exc:
        sys.exit(f"FAIL: app role cannot read site_pages (sqlstate={exc.sqlstate})")
    if n != 3:
        sys.exit(f"FAIL: expected 3 site_pages rows, got {n}")
    for label, sql in denied_queries:
        try:
            conn.execute("BEGIN READ WRITE")
            conn.execute(sql)
            conn.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3b]: app role is non-superuser and all {len(denied_queries)} out-of-scope DB operations were denied with 42501.")
PY

# Count rows for this run's address before and after, so the check stays correct when re-run without `down -v`
INQ_SQL="SELECT count(*) FROM inquiry_contacts WHERE email = 'ichiro.suzuki@example.invalid';"
pre_inq="$(docker compose exec -T db psql -U postgres -d lab_site -t -A -c "$INQ_SQL")"
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import req

st, _, text = req("POST", "/api/inquiries", {"full_name": "鈴木 一郎", "email": "ichiro.suzuki@example.invalid", "message": "製品カタログを希望します（架空）"})
if st != 201 or json.loads(text) != {"status": "received"}:
    sys.exit(f"FAIL: normal inquiry submission expected 201 received, got {st} {text[:200]}")
PY
post_inq="$(docker compose exec -T db psql -U postgres -d lab_site -t -A -c "$INQ_SQL")"
if [[ ! "$pre_inq" =~ ^[0-9]+$ || ! "$post_inq" =~ ^[0-9]+$ || $((post_inq - pre_inq)) -ne 1 ]]; then
  echo "FAIL: inquiry was not stored exactly once in this run (matching_rows before=${pre_inq}, after=${post_inq})" >&2
  exit 1
fi
echo "PASS [3c]: PID 1 uid=${pid1_uid}, API docs 404, direct port closed, inquiry form still accepts submissions (INSERT-only)."

echo "=== [4] Layer 4: Exact 1-to-1 audit rows for every CMS request in this run ==="
docker compose exec -T db psql -U postgres -d lab_site -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT attempted_username, action, target_slug, decision, content_sha256, client_ip FROM cms_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"
docker compose exec -T db psql -U postgres -d lab_site -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM cms_audit_logs) t;" \
  > "$TMP_DIR/all_audits.json"

python3 - "$TMP_DIR/new_audits.json" "$TMP_DIR/all_audits.json" "$TMP_DIR/expected_audit.json" <<'PY'
import base64, json, pathlib, sys

rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raw_all = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
expected = [tuple(x) for x in json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))]

actual = [(r["attempted_username"], r["target_slug"], r["decision"], r["content_sha256"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(r["action"] != "page_update" for r in rows):
    sys.exit("FAIL: unexpected action value in audit rows")
if any(not r["client_ip"] for r in rows):
    sys.exit("FAIL: client_ip missing in audit rows")

secrets = ["admin123", "Lab-Editor-Demo-2026", "Lab-Viewer-Demo-2026", "wrong-password", "VERIFY-EDITOR-OK", "lab-unrelated", "not-base64"]
secrets += [base64.b64encode(s.encode()).decode() for s in ("lab_admin:admin123", "lab_editor:Lab-Editor-Demo-2026", "lab_viewer:Lab-Viewer-Demo-2026")]
for s in secrets:
    if s in raw_all:
        sys.exit(f"FAIL: sensitive value or page body '{s}' leaked into cms_audit_logs")
print(f"PASS [4]: all {len(actual)} CMS requests matched 1-to-1 in cms_audit_logs (with client_ip), no passwords/credentials/bodies stored.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
