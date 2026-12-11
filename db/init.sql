-- 教材用の架空データベース初期化スクリプト（solution：最小権限・接続元検証の前提・
-- 処理データの非保持化・保持期間短縮・追記専用の監査ログ）。
-- 実在の人物・企業・製品・認証情報は一切含まない。

-- アプリ接続ロールは最小権限（SUPERUSER を外す）。
CREATE ROLE queue_app WITH
    LOGIN
    PASSWORD 'queue_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE queue_admin FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE queue_admin TO queue_app;
GRANT USAGE ON SCHEMA public TO queue_app;

CREATE TABLE portal_users (
    user_id INTEGER PRIMARY KEY,
    login_name TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL
);

INSERT INTO portal_users (user_id, login_name, display_name, email, role) VALUES
    (1, 'staff_alpha', '山田 太郎', 'taro.yamada@example.invalid', 'staff'),
    (2, 'staff_bravo', '佐藤 花子', 'hanako.sato@example.invalid', 'staff'),
    (3, 'staff_charlie', '鈴木 一郎', 'ichiro.suzuki@example.invalid', 'staff');

-- 処理キュー。処理データ（payload）には個人情報・再設定URL・確認コードを含めない設計。
-- 宛先は匿名化した参照（recipient_ref）だけを持つ。
CREATE TABLE job_queue (
    job_id INTEGER PRIMARY KEY,
    job_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failed_at TIMESTAMPTZ,
    recipient_ref TEXT NOT NULL,     -- 匿名化参照（氏名・メールは保持しない）
    payload_json JSONB NOT NULL      -- テンプレート識別子など非機微な項目のみ
);

INSERT INTO job_queue (job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json) VALUES
    (1, 'notify_mail', 'done', NOW() - INTERVAL '2 hours', NULL, 'member#1',
     '{"template": "climb_notice"}'),
    (2, 'password_reset_mail', 'failed', NOW() - INTERVAL '1 hour', NOW() - INTERVAL '1 hour', 'member#2',
     '{"template": "password_reset"}'),
    (3, 'password_reset_mail', 'failed', NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours', 'member#3',
     '{"template": "password_reset"}'),
    (4, 'notify_mail', 'pending', NOW() - INTERVAL '30 minutes', NULL, 'member#1',
     '{"template": "watch_notice"}');

-- パスワード再設定トークンは処理データに平文で残さず、ハッシュ化して別表で短寿命・1回限りに管理する
-- （教材用に足した関連対策）。
CREATE TABLE reset_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO reset_tokens (token_sha256, user_id, expires_at, used) VALUES
    (encode(sha256('demo-reset-token-a1'::bytea), 'hex'), 2, NOW() - INTERVAL '30 minutes', FALSE);

-- 追記専用の監査ログ。アプリロールからの閲覧・改ざん・削除は許可しない。
CREATE TABLE security_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_kind TEXT NOT NULL CHECK (event_kind IN ('admin_jobs_view', 'admin_job_detail_view')),
    origin_ref TEXT NOT NULL CHECK (char_length(origin_ref) BETWEEN 1 AND 80),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_untrusted_origin')),
    detail_count INTEGER NOT NULL DEFAULT 0 CHECK (detail_count >= 0)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- アプリに必要な最小の権限だけを列・操作単位で付与する。
GRANT SELECT (user_id, login_name, display_name, role) ON portal_users TO queue_app;
GRANT SELECT (job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json) ON job_queue TO queue_app;
-- 失敗データの保持期間短縮（自動削除）のため job_queue の DELETE のみ許可する。
GRANT DELETE ON job_queue TO queue_app;
-- 再設定トークンは検証（存在・期限・使用済みの確認）と使用済みフラグの更新だけ許可し、平文は保持しない。
GRANT SELECT (token_sha256, user_id, expires_at, used) ON reset_tokens TO queue_app;
GRANT UPDATE (used) ON reset_tokens TO queue_app;

-- 監査ログは追記（INSERT）のみ。閲覧・改ざん・削除は許可しない。
GRANT INSERT (event_kind, origin_ref, decision, detail_count) ON security_audit_logs TO queue_app;
GRANT USAGE, SELECT ON SEQUENCE security_audit_logs_log_id_seq TO queue_app;
