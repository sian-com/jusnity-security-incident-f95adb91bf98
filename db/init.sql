-- 教材用の架空データのみ。実在の企業・個人・サイトとは関係ありません。

-- 公開サイトのアプリ接続ロール：SUPERUSER・ロール作成・DB作成の権限を持たない
CREATE ROLE site_app LOGIN PASSWORD 'site_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- 公開ページ（CMSで編集し、公開サイトでそのまま表示する）
CREATE TABLE site_pages (
    slug TEXT PRIMARY KEY CHECK (slug ~ '^[a-z0-9-]{1,40}$'),
    title TEXT NOT NULL,
    body_html TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'seed',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO site_pages (slug, title, body_html) VALUES
    ('home', 'トップページ', '<p>デモ企業サイト（架空）へようこそ。</p><ul><li><a href="/pages/news">お知らせ</a></li><li><a href="/pages/about">会社概要</a></li></ul>'),
    ('news', 'お知らせ', '<p>2026年4月1日：デモ用のお知らせ（架空）を掲載しました。</p>'),
    ('about', '会社概要', '<p>所在地：東京都サンプル区サンプル町1-2-3（架空）</p><p>代表電話：090-0000-0001（架空）</p>');

-- CMSアカウント（パスワードは PBKDF2-SHA256。値は教材用の固定デモ値）
--   lab_admin  : 既定パスワードのまま残っていた初期管理者。無効化し、パスワードもログイン不能な値に置き換える
--   lab_editor : 編集担当（パスワード Lab-Editor-Demo-2026）
--   lab_viewer : 閲覧専用の確認担当（パスワード Lab-Viewer-Demo-2026）
CREATE TABLE cms_accounts (
    account_id SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'editor', 'viewer')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO cms_accounts (username, password_hash, role, is_active) VALUES
    ('lab_admin', '!locked-default-credential', 'admin', FALSE),
    ('lab_editor', 'pbkdf2_sha256$100000$ed12c2b92c3ccb1b88d11a510e49b667$dffdcc154215b6f5b981fa97f0d4660a392de3a9b72d3a93b18ef97b05c4bbcd', 'editor', TRUE),
    ('lab_viewer', 'pbkdf2_sha256$100000$b9a4fff14a27ae7985b92bb006e87f5d$cd5a1cf2337dee1e1bcaf367492acb4476d3e4ad1c1fb4df85f7e9b181657814', 'viewer', TRUE);

-- 問い合わせフォームの受付データ（公開サイトは書き込むだけでよく、読み出す必要はない）
CREATE TABLE inquiry_contacts (
    inquiry_id SERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    address TEXT,
    message TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO inquiry_contacts (full_name, email, phone, address, message) VALUES
    ('山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区サンプル町4-5-6', '製品資料の送付を希望します（架空）'),
    ('佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区サンプル台7-8-9', '採用説明会の日程を知りたいです（架空）');

-- CMS操作の監査ログ（パスワード・Authorization ヘッダー・本文そのものは記録しない）
CREATE TABLE cms_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempted_username TEXT,
    action TEXT NOT NULL CHECK (action IN ('page_update')),
    target_slug TEXT NOT NULL CHECK (char_length(target_slug) BETWEEN 1 AND 64),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_forbidden', 'rejected_content', 'not_found')),
    content_sha256 TEXT CHECK (content_sha256 IS NULL OR content_sha256 ~ '^[0-9a-f]{64}$'),
    client_ip TEXT
);

-- サイト運営とは無関係な内部秘密（公開サイトのアプリから読めてはいけない）
CREATE TABLE system_admin_secrets (
    secret_key TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

INSERT INTO system_admin_secrets (secret_key, secret_value) VALUES
    ('internal_deploy_key', 'DUMMY_LAB_INTERNAL_SECRET_DO_NOT_EXPOSE');

-- 最小権限：PUBLIC からの既定権限を外し、公開サイトに必要な列・操作だけを site_app に許可する
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- 公開ページ：表示に必要な列の参照と、CMS更新に必要な列の更新のみ（DELETE・INSERT・slug の変更は不可）
GRANT SELECT (slug, title, body_html) ON site_pages TO site_app;
GRANT UPDATE (title, body_html, updated_by, updated_at) ON site_pages TO site_app;

-- CMSアカウント：認証に必要な列の参照のみ（アカウントの追加・役割やパスワードの変更は不可）
GRANT SELECT (username, password_hash, role, is_active) ON cms_accounts TO site_app;

-- 問い合わせ：受付の書き込みのみ（公開サイトから過去の問い合わせは読めない）
GRANT INSERT (full_name, email, message) ON inquiry_contacts TO site_app;
GRANT USAGE ON SEQUENCE inquiry_contacts_inquiry_id_seq TO site_app;

-- 監査ログ：追記（INSERT）のみ。アプリロールからの閲覧・改ざん・削除は不可
GRANT INSERT (attempted_username, action, target_slug, decision, content_sha256, client_ip) ON cms_audit_logs TO site_app;
GRANT USAGE ON SEQUENCE cms_audit_logs_log_id_seq TO site_app;

-- system_admin_secrets には何も許可しない
