-- v1.12.0: stay signed in until logout, password change or account deletion
-- (already applied to project arisgysslrrtmcyubmen on 2026-12-15)

-- viewer sessions no longer expire
create or replace function public.viewer_login(p_username text, p_password text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare u public.app_users; t text; exp timestamptz := 'infinity';
begin
  select * into u from public.app_users
   where lower(username) = lower(trim(p_username)) and active and pw_hash = crypt(p_password, pw_hash);
  if not found then perform pg_sleep(0.4); return null; end if;
  delete from public.app_sessions where expires_at < now();
  t := encode(gen_random_bytes(24), 'hex');
  insert into public.app_sessions(token, user_id, expires_at) values (t, u.id, exp);
  update public.app_users set last_login = now() where id = u.id;
  return json_build_object('token', t, 'username', u.username, 'display_name', u.display_name, 'role', u.role, 'expires_at', null);
end $$;
update public.app_sessions set expires_at = 'infinity' where expires_at > now();

-- admin_save_user: sessions are now cleared only when the password changes
-- (full body as in patch-1.11.sql, with the session delete wrapped in
--  "if coalesce(p_password,'') <> '' then ... end if;").
-- Deleting an account removes its sessions through ON DELETE CASCADE.
