-- v1.11.0: owner can view account passwords + owner-only admin functions
-- (already applied to project arisgysslrrtmcyubmen on 2026-12-15)

-- readable passwords, kept apart from app_users and closed to the API roles
create table if not exists public.app_user_secrets(
  user_id uuid primary key references public.app_users(id) on delete cascade,
  pw_plain text not null,
  updated_at timestamptz not null default now()
);
alter table public.app_user_secrets enable row level security;
revoke all on public.app_user_secrets from public, anon, authenticated;

-- only the owner's Supabase Auth account may manage users
create or replace function public.app_is_owner() returns boolean
language sql stable security definer set search_path = public, auth as $$
  select coalesce(auth.uid() = 'd4a9a106-3749-4ceb-a48c-e07ee50e91cd'::uuid, false) $$;
revoke all on function public.app_is_owner() from public, anon;
grant execute on function public.app_is_owner() to authenticated;

drop function if exists public.admin_list_users();
create function public.admin_list_users()
returns table(id uuid, username text, display_name text, role text, active boolean, created_at timestamptz, last_login timestamptz, pw_plain text)
language plpgsql security definer set search_path = public as $$
begin
  if not public.app_is_owner() then raise exception 'not_allowed'; end if;
  return query select a.id, a.username, a.display_name, a.role, a.active, a.created_at, a.last_login, s.pw_plain
    from public.app_users a left join public.app_user_secrets s on s.user_id = a.id order by a.created_at;
end $$;
revoke all on function public.admin_list_users() from public, anon;
grant execute on function public.admin_list_users() to authenticated;

create or replace function public.admin_delete_user(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.app_is_owner() then raise exception 'not_allowed'; end if;
  delete from public.app_users where id = p_id;
end $$;

create or replace function public.admin_save_user(p_id uuid, p_username text, p_display_name text, p_password text, p_active boolean, p_role text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare new_id uuid; r text := coalesce(p_role, 'user');
begin
  if not public.app_is_owner() then raise exception 'not_allowed'; end if;
  if coalesce(trim(p_username), '') = '' then raise exception 'username_required'; end if;
  if r not in ('admin','user') then raise exception 'bad_role'; end if;
  if coalesce(p_password, '') <> '' and length(p_password) < 4 then raise exception 'password_too_short'; end if;
  if p_id is null then
    if coalesce(p_password, '') = '' then raise exception 'password_required'; end if;
    insert into public.app_users(username, display_name, pw_hash, active, role)
      values (trim(p_username), coalesce(trim(p_display_name), ''), crypt(p_password, gen_salt('bf')), coalesce(p_active, true), r)
      returning app_users.id into new_id;
  else
    update public.app_users set username = trim(p_username), display_name = coalesce(trim(p_display_name), ''),
      active = coalesce(p_active, true), role = r,
      pw_hash = case when coalesce(p_password, '') = '' then pw_hash else crypt(p_password, gen_salt('bf')) end
    where app_users.id = p_id;
    delete from public.app_sessions where user_id = p_id;
    new_id := p_id;
  end if;
  if coalesce(p_password, '') <> '' then
    insert into public.app_user_secrets(user_id, pw_plain) values (new_id, p_password)
      on conflict (user_id) do update set pw_plain = excluded.pw_plain, updated_at = now();
  end if;
  return new_id;
end $$;
