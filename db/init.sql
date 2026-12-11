-- 教材用の架空データベース初期化スクリプト（vulnerable-main）。
-- 実在の人物・企業・製品・認証情報は一切含まない。すべて架空のサンプルデータ。

-- 不具合（過大権限）：アプリ接続ロールが SUPERUSER のまま。
CREATE ROLE queue_app WITH SUPERUSER LOGIN PASSWORD 'queue_app_demo_pass';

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

-- 処理キュー（メール・通知の送信などを順番に実行する裏側のツールの処理データ）
CREATE TABLE job_queue (
    job_id INTEGER PRIMARY KEY,
    job_kind TEXT NOT NULL,
    status TEXT NOT NULL,            -- 'pending' / 'failed' / 'done'
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failed_at TIMESTAMPTZ,           -- 失敗した処理の失敗時刻（保持期間の判定に使う想定）
    recipient_name TEXT,             -- 個人情報（氏名）
    recipient_email TEXT,            -- 個人情報（メールアドレス）
    payload_json JSONB NOT NULL      -- 処理の中身（main では再設定URL・確認コード・個人情報を同梱）
);

INSERT INTO job_queue (job_id, job_kind, status, created_at, failed_at, recipient_name, recipient_email, payload_json) VALUES
    (1, 'notify_mail', 'done', NOW() - INTERVAL '2 hours', NULL,
     '山田 太郎', 'taro.yamada@example.invalid',
     '{"template": "activity_notice", "subject": "サンプル通知", "body_vars": {"nickname": "taro-demo"}}'),
    (2, 'password_reset_mail', 'failed', NOW() - INTERVAL '10 minutes', NOW() - INTERVAL '10 minutes',
     '佐藤 花子', 'hanako.sato@example.invalid',
     '{"template": "password_reset", "member_name": "佐藤 花子", "member_email": "hanako.sato@example.invalid", "reset_token": "demo-reset-token-a1", "reset_url": "https://portal.example.invalid/account/reset?token=demo-reset-token-a1"}'),
    (3, 'password_reset_mail', 'failed', NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours',
     '鈴木 一郎', 'ichiro.suzuki@example.invalid',
     '{"template": "password_reset", "member_name": "鈴木 一郎", "member_email": "ichiro.suzuki@example.invalid", "reset_token": "demo-reset-token-b2", "reset_url": "https://portal.example.invalid/account/reset?token=demo-reset-token-b2"}'),
    (4, 'notify_mail', 'pending', NOW() - INTERVAL '30 minutes', NULL,
     '山田 太郎', 'taro.yamada@example.invalid',
     '{"template": "weekly_digest", "subject": "週次まとめ（サンプル）", "body_vars": {"nickname": "taro-demo"}}');

-- 教材用の監査ログ表。main ではアプリが一切書き込まない（監視の空白）。
CREATE TABLE security_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_kind TEXT NOT NULL,
    origin_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail_count INTEGER NOT NULL DEFAULT 0
);
