begin;

-- OTP login is now stored as a keyed digest and has database-enforced limits.
alter table public.passkeys add column if not exists otp_code_hash text;
alter table public.passkeys add column if not exists otp_request_token text;
alter table public.passkeys add column if not exists otp_attempts integer not null default 0;
alter table public.passkeys add column if not exists otp_sent_at timestamptz;
alter table public.passkeys add column if not exists otp_window_started_at timestamptz;
alter table public.passkeys add column if not exists otp_sends integer not null default 0;
alter table public.auth_nonces add column if not exists attempts integer not null default 0;

create schema if not exists private;
create table if not exists private.api_rate_limits (
    bucket_key text primary key,
    window_started_at timestamptz not null,
    request_count integer not null
);
revoke all on schema private from public, anon, authenticated;
revoke all on table private.api_rate_limits from public, anon, authenticated;
grant usage on schema private to service_role;
grant select, insert, update, delete on table private.api_rate_limits to service_role;

create or replace function public.consume_api_rate_limit(p_bucket text, p_limit integer, p_window_seconds integer)
returns boolean language plpgsql security invoker set search_path = ''
as $$
declare now_utc timestamptz := clock_timestamp(); next_count integer;
begin
    insert into private.api_rate_limits(bucket_key, window_started_at, request_count)
      values (p_bucket, now_utc, 1)
    on conflict (bucket_key) do update set
      request_count = case
        when private.api_rate_limits.window_started_at <= now_utc - make_interval(secs => p_window_seconds) then 1
        else private.api_rate_limits.request_count + 1 end,
      window_started_at = case
        when private.api_rate_limits.window_started_at <= now_utc - make_interval(secs => p_window_seconds) then now_utc
        else private.api_rate_limits.window_started_at end
    returning request_count into next_count;
    return next_count <= p_limit;
end;
$$;
revoke all on function public.consume_api_rate_limit(text,integer,integer) from public, anon, authenticated;
grant execute on function public.consume_api_rate_limit(text,integer,integer) to service_role;

-- Invalidate previously issued plaintext OTPs during rollout.
update public.passkeys set otp_code = null, otp_expires_at = null,
    otp_code_hash = null, otp_attempts = 0;
update public.passkeys set pin_otp_code = null, pin_otp_expires_at = null,
    pin_otp_face_token = null, pin_otp_email = null, pin_change_attempts = 0;

create or replace function public.consume_pin_change(
    p_wallet text, p_face_token text, p_otp text, p_new_recovery text
) returns text language plpgsql security invoker set search_path = ''
as $$
declare
    face_nonce text := 'pin_change:' || p_wallet || ':' || p_face_token;
    challenge_expiry timestamptz; current_otp_hash text; otp_face_token text;
    otp_email text; current_email text; otp_expiry timestamptz; attempts integer;
begin
    select expires_at into challenge_expiry from public.auth_nonces where nonce = face_nonce for update;
    if not found or challenge_expiry <= clock_timestamp() then return 'face_expired'; end if;
    select pin_otp_code, pin_otp_expires_at, pin_change_attempts, pin_otp_face_token, pin_otp_email, recovery_email
      into current_otp_hash, otp_expiry, attempts, otp_face_token, otp_email, current_email
      from public.passkeys where wallet_address = p_wallet for update;
    if not found then return 'vault_missing'; end if;
    if attempts >= 5 then return 'otp_locked'; end if;
    if otp_face_token is distinct from p_face_token then return 'challenge_mismatch'; end if;
    if otp_email is distinct from current_email then return 'email_changed'; end if;
    if otp_expiry is null or otp_expiry <= clock_timestamp() then return 'otp_expired'; end if;
    if current_otp_hash is distinct from p_otp then
        update public.passkeys set pin_change_attempts = pin_change_attempts + 1 where wallet_address = p_wallet;
        return 'otp_wrong';
    end if;
    delete from public.auth_nonces where nonce = face_nonce;
    update public.passkeys set encrypted_key_recovery = p_new_recovery,
        pin_otp_code = null, pin_otp_expires_at = null, pin_otp_face_token = null,
        pin_otp_email = null, pin_change_attempts = 0 where wallet_address = p_wallet;
    return 'ok';
end;
$$;

create or replace function public.issue_login_otp(p_wallet text, p_otp_hash text, p_request_token text)
returns text language plpgsql security invoker set search_path = ''
as $$
declare vault public.passkeys%rowtype; now_utc timestamptz := clock_timestamp();
begin
    select * into vault from public.passkeys where wallet_address = p_wallet for update;
    if not found then return 'vault_missing'; end if;
    if vault.otp_sent_at is not null and vault.otp_sent_at > now_utc - interval '60 seconds' then
        return 'cooldown';
    end if;
    if vault.otp_window_started_at is null or vault.otp_window_started_at < now_utc - interval '15 minutes' then
        update public.passkeys set otp_window_started_at = now_utc, otp_sends = 1,
            otp_sent_at = now_utc, otp_code_hash = p_otp_hash, otp_code = null,
            otp_request_token = p_request_token,
            otp_expires_at = now_utc + interval '5 minutes', otp_attempts = 0
        where wallet_address = p_wallet;
        return 'ok';
    end if;
    if vault.otp_sends >= 3 then return 'limited'; end if;
    update public.passkeys set otp_sends = otp_sends + 1, otp_sent_at = now_utc,
        otp_code_hash = p_otp_hash, otp_code = null,
        otp_request_token = p_request_token,
        otp_expires_at = now_utc + interval '5 minutes', otp_attempts = 0
    where wallet_address = p_wallet;
    return 'ok';
end;
$$;

create or replace function public.consume_login_otp(
    p_wallet text, p_otp_hash text, p_request_token text, p_otp_challenge text, p_recovery_challenge text
) returns text language plpgsql security invoker set search_path = ''
as $$
declare vault public.passkeys%rowtype; request_expiry timestamptz; now_utc timestamptz := clock_timestamp();
begin
    select expires_at into request_expiry from public.auth_nonces
      where nonce = p_otp_challenge for update;
    if not found or request_expiry <= now_utc then return 'request_expired'; end if;
    select * into vault from public.passkeys where wallet_address = p_wallet for update;
    if not found then return 'vault_missing'; end if;
    if vault.otp_attempts >= 5 then return 'otp_locked'; end if;
    if vault.otp_request_token is distinct from p_request_token then return 'challenge_mismatch'; end if;
    if vault.otp_expires_at is null or vault.otp_expires_at <= now_utc or vault.otp_code_hash is null then
        return 'otp_expired';
    end if;
    if vault.otp_code_hash is distinct from p_otp_hash then
        update public.passkeys set otp_attempts = otp_attempts + 1 where wallet_address = p_wallet;
        return 'otp_wrong';
    end if;
    delete from public.auth_nonces where nonce = p_otp_challenge;
    update public.passkeys set otp_code_hash = null, otp_request_token = null, otp_code = null, otp_expires_at = null, otp_attempts = 0
      where wallet_address = p_wallet;
    insert into public.auth_nonces(nonce, expires_at)
      values (p_recovery_challenge, now_utc + interval '5 minutes');
    return 'ok';
end;
$$;

create or replace function public.consume_recovery_challenge(p_wallet text, p_challenge text)
returns timestamptz language plpgsql security invoker set search_path = ''
as $$
declare challenge_expiry timestamptz;
begin
    if p_challenge not like ('recovery:' || p_wallet || ':%') then return null; end if;
    delete from public.auth_nonces where nonce = p_challenge returning expires_at into challenge_expiry;
    if challenge_expiry is null or challenge_expiry <= clock_timestamp() then return null; end if;
    return challenge_expiry;
end;
$$;

create or replace function public.register_recovery_failure(p_wallet text, p_challenge text)
returns boolean language plpgsql security invoker set search_path = ''
as $$
declare current_attempts integer;
begin
    update public.auth_nonces set attempts = attempts + 1
      where nonce = p_challenge and nonce like ('recovery:' || p_wallet || ':%')
        and expires_at > clock_timestamp()
      returning attempts into current_attempts;
    if current_attempts is null then return false; end if;
    if current_attempts >= 5 then delete from public.auth_nonces where nonce = p_challenge; end if;
    return current_attempts < 5;
end;
$$;

create or replace function public.consume_email_change_otp(p_wallet text, p_otp_hash text)
returns text language plpgsql security invoker set search_path = ''
as $$
declare vault public.passkeys%rowtype; now_utc timestamptz := clock_timestamp();
begin
    select * into vault from public.passkeys where wallet_address = p_wallet for update;
    if not found then return 'vault_missing'; end if;
    if vault.otp_attempts >= 5 then return 'otp_locked'; end if;
    if vault.otp_code_hash is null or vault.otp_expires_at is null or vault.otp_expires_at <= now_utc then return 'otp_expired'; end if;
    if vault.otp_code_hash is distinct from p_otp_hash then
        update public.passkeys set otp_attempts = otp_attempts + 1 where wallet_address = p_wallet;
        return 'otp_wrong';
    end if;
    update public.passkeys set otp_code_hash = null, otp_code = null, otp_expires_at = null, otp_attempts = 0
      where wallet_address = p_wallet;
    return 'ok';
end;
$$;

create or replace function public.issue_email_change_otp(p_wallet text, p_otp_hash text)
returns text language plpgsql security invoker set search_path = ''
as $$
declare vault public.passkeys%rowtype; now_utc timestamptz := clock_timestamp();
begin
    select * into vault from public.passkeys where wallet_address = p_wallet for update;
    if not found or nullif(btrim(vault.recovery_email), '') is null then return 'vault_missing'; end if;
    if vault.otp_sent_at is not null and vault.otp_sent_at > now_utc - interval '60 seconds' then return 'cooldown'; end if;
    if vault.otp_window_started_at is null or vault.otp_window_started_at < now_utc - interval '15 minutes' then
        update public.passkeys set otp_window_started_at = now_utc, otp_sends = 1, otp_sent_at = now_utc,
            otp_code_hash = p_otp_hash, otp_request_token = null, otp_code = null,
            otp_expires_at = now_utc + interval '5 minutes', otp_attempts = 0 where wallet_address = p_wallet;
        return 'ok';
    end if;
    if vault.otp_sends >= 3 then return 'limited'; end if;
    update public.passkeys set otp_sends = otp_sends + 1, otp_sent_at = now_utc,
        otp_code_hash = p_otp_hash, otp_request_token = null, otp_code = null,
        otp_expires_at = now_utc + interval '5 minutes', otp_attempts = 0 where wallet_address = p_wallet;
    return 'ok';
end;
$$;

revoke all on function public.issue_login_otp(text,text,text) from public, anon, authenticated;
revoke all on function public.consume_pin_change(text,text,text,text) from public, anon, authenticated;
revoke all on function public.consume_login_otp(text,text,text,text,text) from public, anon, authenticated;
revoke all on function public.consume_recovery_challenge(text,text) from public, anon, authenticated;
revoke all on function public.register_recovery_failure(text,text) from public, anon, authenticated;
revoke all on function public.consume_email_change_otp(text,text) from public, anon, authenticated;
revoke all on function public.issue_email_change_otp(text,text) from public, anon, authenticated;
grant execute on function public.issue_login_otp(text,text,text) to service_role;
grant execute on function public.consume_pin_change(text,text,text,text) to service_role;
grant execute on function public.consume_login_otp(text,text,text,text,text) to service_role;
grant execute on function public.consume_recovery_challenge(text,text) to service_role;
grant execute on function public.register_recovery_failure(text,text) to service_role;
grant execute on function public.consume_email_change_otp(text,text) to service_role;
grant execute on function public.issue_email_change_otp(text,text) to service_role;

alter table public.photos enable row level security;
alter table public.auth_nonces enable row level security;
revoke all on table public.photos, public.auth_nonces from public, anon, authenticated;

notify pgrst, 'reload schema';
commit;
