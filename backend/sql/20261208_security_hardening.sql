begin;

-- Keep objects accessible only through the authenticated backend API.
update storage.buckets set public = false where id = 'vault_images';

alter table public.passkeys add column if not exists pin_change_attempts integer not null default 0;
alter table public.passkeys add column if not exists pin_otp_sent_at timestamptz;
alter table public.passkeys add column if not exists pin_otp_code text;
alter table public.passkeys add column if not exists pin_otp_face_token text;
alter table public.passkeys add column if not exists pin_otp_email text;
alter table public.passkeys add column if not exists pin_otp_expires_at timestamptz;
alter table public.passkeys add column if not exists pin_otp_window_started_at timestamptz;
alter table public.passkeys add column if not exists pin_otp_sends integer not null default 0;

-- Remove any old public/client policy specifically granting access to this bucket.
do $$
declare pol record;
begin
    for pol in
        select policyname from pg_policies
         where schemaname = 'storage' and tablename = 'objects'
           and (qual ilike '%vault_images%' or with_check ilike '%vault_images%')
           and (roles @> array['anon']::name[] or roles @> array['authenticated']::name[] or roles @> array['public']::name[])
    loop
        execute format('drop policy %I on storage.objects', pol.policyname);
    end loop;
end;
$$;

-- Consume a biometric nonce atomically so duplicate/concurrent requests cannot both pass.
create or replace function public.consume_auth_nonce(p_nonce text)
returns timestamptz language plpgsql security invoker set search_path = ''
as $$
declare consumed_expiry timestamptz;
begin
    delete from public.auth_nonces where nonce = p_nonce returning expires_at into consumed_expiry;
    return consumed_expiry;
end;
$$;
revoke all on function public.consume_auth_nonce(text) from public, anon, authenticated;
grant execute on function public.consume_auth_nonce(text) to service_role;

create or replace function public.consume_pin_change(
    p_wallet text,
    p_face_token text,
    p_otp text,
    p_new_recovery text
) returns text
language plpgsql security invoker set search_path = ''
as $$
declare
    face_nonce text := 'pin_change:' || p_wallet || ':' || p_face_token;
    challenge_expiry timestamptz;
    current_otp text;
    otp_face_token text;
    otp_email text;
    current_email text;
    otp_expiry timestamptz;
    attempts integer;
begin
    select expires_at into challenge_expiry
      from public.auth_nonces where nonce = face_nonce for update;
    if not found or challenge_expiry <= clock_timestamp() then
        return 'face_expired';
    end if;
    select pin_otp_code, pin_otp_expires_at, pin_change_attempts, pin_otp_face_token, pin_otp_email, recovery_email
      into current_otp, otp_expiry, attempts, otp_face_token, otp_email, current_email
      from public.passkeys where wallet_address = p_wallet for update;
    if not found then return 'vault_missing'; end if;
    if attempts >= 5 then return 'otp_locked'; end if;
    if otp_face_token is distinct from p_face_token then
        return 'challenge_mismatch';
    end if;
    if otp_email is distinct from current_email then
        return 'email_changed';
    end if;
    if otp_expiry is null or otp_expiry <= clock_timestamp() then return 'otp_expired'; end if;
    if current_otp is distinct from p_otp then
        update public.passkeys set pin_change_attempts = pin_change_attempts + 1 where wallet_address = p_wallet;
        return 'otp_wrong';
    end if;

    delete from public.auth_nonces where nonce = face_nonce;
    update public.passkeys
       set encrypted_key_recovery = p_new_recovery,
           pin_otp_code = null,
           pin_otp_expires_at = null,
           pin_otp_face_token = null,
           pin_otp_email = null,
           pin_change_attempts = 0
     where wallet_address = p_wallet;
    return 'ok';
end;
$$;

revoke all on function public.consume_pin_change(text,text,text,text) from public, anon, authenticated;
grant execute on function public.consume_pin_change(text,text,text,text) to service_role;

create or replace function public.issue_vault_otp(p_wallet text, p_face_token text, p_otp text)
returns jsonb language plpgsql security invoker set search_path = ''
as $$
declare vault public.passkeys%rowtype; current_time_utc timestamptz := clock_timestamp(); face_expiry timestamptz;
begin
    select expires_at into face_expiry from public.auth_nonces
      where nonce = 'pin_change:' || p_wallet || ':' || p_face_token for update;
    if not found or face_expiry <= current_time_utc then
        return jsonb_build_object('status', 'face_expired');
    end if;
    select * into vault from public.passkeys where wallet_address = p_wallet for update;
    if not found or nullif(btrim(vault.recovery_email), '') is null then
        return jsonb_build_object('status', 'vault_missing');
    end if;
    if vault.pin_otp_sent_at > current_time_utc - interval '60 seconds' then
        return jsonb_build_object('status', 'cooldown');
    end if;
    if vault.pin_otp_window_started_at is null or vault.pin_otp_window_started_at < current_time_utc - interval '15 minutes' then
        update public.passkeys set pin_otp_window_started_at = current_time_utc, pin_otp_sends = 1,
            pin_otp_sent_at = current_time_utc, pin_otp_code = p_otp, pin_otp_face_token = p_face_token,
            pin_otp_email = vault.recovery_email,
            pin_otp_expires_at = current_time_utc + interval '5 minutes', pin_change_attempts = 0
        where wallet_address = p_wallet;
        return jsonb_build_object('status', 'ok', 'email', vault.recovery_email);
    end if;
    if vault.pin_otp_sends >= 3 then return jsonb_build_object('status', 'limited'); end if;
    update public.passkeys set pin_otp_sends = pin_otp_sends + 1, pin_otp_sent_at = current_time_utc,
        pin_otp_code = p_otp, pin_otp_face_token = p_face_token, pin_otp_email = vault.recovery_email,
        pin_otp_expires_at = current_time_utc + interval '5 minutes'
    where wallet_address = p_wallet;
    return jsonb_build_object('status', 'ok', 'email', vault.recovery_email);
end;
$$;
revoke all on function public.issue_vault_otp(text,text,text) from public, anon, authenticated;
grant execute on function public.issue_vault_otp(text,text,text) to service_role;
notify pgrst, 'reload schema';
commit;
