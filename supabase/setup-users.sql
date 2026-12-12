-- ระบบผู้ใช้ + สิทธิ์ (รันหลัง schema.sql / รันซ้ำได้)
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.app_users (
  id uuid primary key default gen_random_uuid(),
  username text not null,
  display_name text not null default '',
  pw_hash text not null,
  role text not null default 'user',
  active boolean not null default true,
  created_at timestamptz not null default now(),
  last_login timestamptz
);
alter table public.app_users add column if not exists role text not null default 'user';
alter table public.app_users drop constraint if exists app_users_role_check;
alter table public.app_users add constraint app_users_role_check check (role in ('admin','user'));
create unique index if not exists app_users_username_key on public.app_users (lower(username));

create table if not exists public.app_sessions (
  token text primary key,
  user_id uuid not null references public.app_users(id) on delete cascade,
  expires_at timestamptz not null
);

alter table public.app_users enable row level security;
alter table public.app_sessions enable row level security;
revoke all on public.app_users, public.app_sessions from anon, authenticated;

drop policy if exists "everyone can read" on public.employees;
drop policy if exists "everyone can read" on public.leave_records;
revoke select on public.employees, public.leave_records from anon;
grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.employees, public.leave_records to authenticated;

create or replace function public.session_user_row(p_token text)
returns public.app_users language plpgsql security definer set search_path = public as $$
declare u public.app_users;
begin
  select a.* into u from public.app_sessions s join public.app_users a on a.id = s.user_id
   where s.token = p_token and s.expires_at > now() and a.active;
  if not found then raise exception 'invalid_session'; end if;
  return u;
end $$;

create or replace function public.viewer_login(p_username text, p_password text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare u public.app_users; t text; exp timestamptz := now() + interval '30 days';
begin
  select * into u from public.app_users
   where lower(username) = lower(trim(p_username)) and active and pw_hash = crypt(p_password, pw_hash);
  if not found then perform pg_sleep(0.4); return null; end if;
  delete from public.app_sessions where expires_at < now();
  t := encode(gen_random_bytes(24), 'hex');
  insert into public.app_sessions(token, user_id, expires_at) values (t, u.id, exp);
  update public.app_users set last_login = now() where id = u.id;
  return json_build_object('token', t, 'username', u.username, 'display_name', u.display_name, 'role', u.role, 'expires_at', exp);
end $$;

create or replace function public.viewer_logout(p_token text)
returns void language sql security definer set search_path = public as $$
  delete from public.app_sessions where token = p_token;
$$;

create or replace function public.viewer_data(p_token text)
returns json language plpgsql security definer set search_path = public as $$
declare
  u public.app_users := public.session_user_row(p_token);
  today date := (now() at time zone 'Asia/Bangkok')::date;
begin
  if u.role = 'admin' then
    return json_build_object('role', u.role,
      'employees', (select coalesce(json_agg(e order by e.sort, e.code), '[]'::json) from public.employees e),
      'records', (select coalesce(json_agg(r order by r.start_date desc), '[]'::json) from public.leave_records r
                   where r.type in ('l1','l2','l3','l4')));
  end if;
  return json_build_object('role', u.role,
    'employees', (select coalesce(json_agg(e), '[]'::json) from public.employees e where lower(e.code) = lower(u.username)),
    'records', (select coalesce(json_agg(r order by r.start_date desc), '[]'::json) from public.leave_records r
                 join public.employees e on e.id = r.emp_id
                 where lower(e.code) = lower(u.username) and r.type in ('l1','l2','l3','l4')),
    'others', (select coalesce(json_agg(json_build_object('id', e.id, 'code', e.code, 'first_name', e.first_name,
                   'last_name', e.last_name, 'sort', e.sort) order by e.sort), '[]'::json)
                 from public.employees e
                where lower(e.code) <> lower(u.username)
                  and exists (select 1 from public.leave_records r where r.emp_id = e.id
                               and r.type in ('l1','l3') and r.end_date >= today)),
    'shared', (select coalesce(json_agg(json_build_object('id', r.id, 'emp_id', r.emp_id, 'type', r.type,
                   'start_date', greatest(r.start_date, today), 'end_date', r.end_date,
                   'half', r.half, 'note', '', 'created_at', r.created_at)), '[]'::json)
                 from public.leave_records r join public.employees e on e.id = r.emp_id
                where lower(e.code) <> lower(u.username)
                  and r.type in ('l1','l3') and r.end_date >= today));
end $$;

create or replace function public.staff_add_record(p_token text, p_id text, p_emp_id text, p_type text,
  p_start date, p_end date, p_half boolean, p_note text)
returns void language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
begin
  if u.role <> 'admin' or p_type not in ('l1','l2','l3','l4') then raise exception 'not_allowed'; end if;
  insert into public.leave_records(id, emp_id, type, start_date, end_date, half, note)
    values (p_id, p_emp_id, p_type, p_start, p_end, coalesce(p_half, false), coalesce(p_note, ''));
end $$;

create or replace function public.staff_delete_record(p_token text, p_id text)
returns void language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
begin
  if u.role <> 'admin' then raise exception 'not_allowed'; end if;
  delete from public.leave_records where id = p_id and type in ('l1','l2','l3','l4');
end $$;

drop function if exists public.admin_list_users();
create function public.admin_list_users()
returns table (id uuid, username text, display_name text, role text, active boolean, created_at timestamptz, last_login timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  return query select a.id, a.username, a.display_name, a.role, a.active, a.created_at, a.last_login
    from public.app_users a order by a.created_at;
end $$;

drop function if exists public.admin_save_user(uuid, text, text, text, boolean);
create or replace function public.admin_save_user(p_id uuid, p_username text, p_display_name text,
  p_password text, p_active boolean, p_role text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare new_id uuid; r text := coalesce(p_role, 'user');
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  if coalesce(trim(p_username), '') = '' then raise exception 'username_required'; end if;
  if r not in ('admin','user') then raise exception 'bad_role'; end if;
  if coalesce(p_password, '') <> '' and length(p_password) < 4 then raise exception 'password_too_short'; end if;
  if p_id is null then
    if coalesce(p_password, '') = '' then raise exception 'password_required'; end if;
    insert into public.app_users(username, display_name, pw_hash, active, role)
      values (trim(p_username), coalesce(trim(p_display_name), ''), crypt(p_password, gen_salt('bf')), coalesce(p_active, true), r)
      returning app_users.id into new_id;
    return new_id;
  end if;
  update public.app_users set username = trim(p_username), display_name = coalesce(trim(p_display_name), ''),
    active = coalesce(p_active, true), role = r,
    pw_hash = case when coalesce(p_password, '') = '' then pw_hash else crypt(p_password, gen_salt('bf')) end
  where app_users.id = p_id;
  delete from public.app_sessions where user_id = p_id;
  return p_id;
end $$;

create or replace function public.admin_delete_user(p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  delete from public.app_users where id = p_id;
end $$;

revoke execute on function public.session_user_row(text) from public, anon, authenticated;
revoke execute on function public.viewer_login(text,text), public.viewer_logout(text), public.viewer_data(text),
  public.staff_add_record(text,text,text,text,date,date,boolean,text), public.staff_delete_record(text,text),
  public.admin_list_users(), public.admin_save_user(uuid,text,text,text,boolean,text), public.admin_delete_user(uuid) from public;
grant execute on function public.viewer_login(text,text), public.viewer_logout(text), public.viewer_data(text),
  public.staff_add_record(text,text,text,text,date,date,boolean,text), public.staff_delete_record(text,text) to anon, authenticated;
grant execute on function public.admin_list_users(), public.admin_save_user(uuid,text,text,text,boolean,text),
  public.admin_delete_user(uuid) to authenticated;

notify pgrst, 'reload schema';
