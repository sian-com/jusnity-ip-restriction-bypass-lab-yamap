-- 教材用の架空データベース初期化スクリプト（solution：最小権限・処理データの非保持化・
-- 保持期間による削除・追記専用の監査ログ）。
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
-- 宛先は仮名化した参照（recipient_ref）だけを持ち、送信時に別の仕組みで解決する前提。
-- 教材の値（member#N）は portal_users.user_id と同じ連番で、突き合わせれば人に結び付く（匿名ではない）。
-- 本番では推測できない ID を使う。
CREATE TABLE job_queue (
    job_id INTEGER PRIMARY KEY,
    job_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failed_at TIMESTAMPTZ,
    recipient_ref TEXT NOT NULL,     -- 仮名化した参照（氏名・メールは保持しない）
    payload_json JSONB NOT NULL      -- テンプレート識別子など非機微な項目のみ
);

INSERT INTO job_queue (job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json) VALUES
    (1, 'notify_mail', 'done', NOW() - INTERVAL '2 hours', NULL, 'member#1',
     '{"template": "activity_notice"}'),
    (2, 'password_reset_mail', 'failed', NOW() - INTERVAL '10 minutes', NOW() - INTERVAL '10 minutes', 'member#2',
     '{"template": "password_reset"}'),
    (3, 'password_reset_mail', 'failed', NOW() - INTERVAL '48 hours', NOW() - INTERVAL '48 hours', 'member#3',
     '{"template": "password_reset"}'),
    (4, 'notify_mail', 'pending', NOW() - INTERVAL '30 minutes', NULL, 'member#1',
     '{"template": "weekly_digest"}');

-- パスワード再設定トークンは処理データに平文で残さず、ハッシュだけを別表で短寿命・1回限りに管理する
-- （教材用に足した関連対策）。再設定の処理自体は本ラボの範囲外で、アプリのロールには権限を与えない。
-- 下の値は、main ブランチの init.sql にある教材用の既知の架空トークンの SHA-256（solution ブランチには平文を置かない）。
-- ソルトなしなので既知の値からは引ける。本番ではトークンを推測できない乱数にし、鍵付きハッシュなどで保管する。
CREATE TABLE reset_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO reset_tokens (token_sha256, user_id, expires_at, used) VALUES
    ('adc5bec62df1a5a7afecd6a40b13a52049989fe3908820f4feacfec58d558598', 2, NOW() - INTERVAL '30 minutes', FALSE);

-- 追記専用の監査ログ。アプリロールからの閲覧・改ざん・削除は許可しない。
-- 許可と拒否は decision 列で区別する（許可は allowed、拒否は denied で始まる値）。
CREATE TABLE security_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_kind TEXT NOT NULL CHECK (event_kind IN ('admin_jobs_view', 'admin_job_detail_view')),
    origin_ref TEXT NOT NULL CHECK (origin_ref IN ('trusted_gateway', 'untrusted')),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_untrusted_origin')),
    detail_count INTEGER NOT NULL DEFAULT 0 CHECK (detail_count >= 0),
    client_addr TEXT NOT NULL CHECK (char_length(client_addr) BETWEEN 1 AND 80),
    request_host TEXT NOT NULL CHECK (char_length(request_host) BETWEEN 1 AND 80),
    request_path TEXT NOT NULL CHECK (char_length(request_path) BETWEEN 1 AND 80)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 保持期間を過ぎた失敗ジョブだけを消す関数。削除の対象（status='failed' かつ failed_at が保持期間より前）は
-- 関数の中に固定し、アプリには job_queue への DELETE 権限を与えずに、この関数の実行だけを許可する。
CREATE FUNCTION purge_expired_failed_jobs(retention_hours INTEGER) RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    n INTEGER;
BEGIN
    IF retention_hours IS NULL OR retention_hours < 1 OR retention_hours > 720 THEN
        RAISE EXCEPTION 'retention_hours must be between 1 and 720' USING ERRCODE = '22023';
    END IF;
    DELETE FROM job_queue
    WHERE status = 'failed'
      AND failed_at IS NOT NULL
      AND failed_at < NOW() - make_interval(hours => retention_hours);
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END;
$$;

-- 監査ログ自体の保持期限（90日）。期間は関数の中に固定する。
CREATE FUNCTION purge_old_audit_logs() RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    n INTEGER;
BEGIN
    DELETE FROM security_audit_logs WHERE occurred_at < NOW() - INTERVAL '90 days';
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END;
$$;

REVOKE ALL ON FUNCTION purge_expired_failed_jobs(INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION purge_old_audit_logs() FROM PUBLIC;

-- アプリに必要な最小の権限だけを列・操作単位で付与する（README の「残る権限」に列挙）。
GRANT SELECT (job_id, job_kind, status, created_at, failed_at, recipient_ref, payload_json) ON job_queue TO queue_app;
GRANT EXECUTE ON FUNCTION purge_expired_failed_jobs(INTEGER) TO queue_app;
GRANT EXECUTE ON FUNCTION purge_old_audit_logs() TO queue_app;

-- 監査ログは追記（INSERT）のみ。閲覧・改ざん・削除は許可しない。
GRANT INSERT (event_kind, origin_ref, decision, detail_count, client_addr, request_host, request_path)
    ON security_audit_logs TO queue_app;
GRANT USAGE ON SEQUENCE security_audit_logs_log_id_seq TO queue_app;
