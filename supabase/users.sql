-- ระบบบัญชีผู้ใช้ที่เจ้าของสร้างเอง (ชื่อผู้ใช้ + รหัสผ่าน)
-- รันไฟล์นี้หลังจาก schema.sql — รันซ้ำได้

create extension if not exists pgcrypto with schema extensions;

-- ตารางผู้ใช้ และ session การเข้าสู่ระบบ
create table if not exists public.app_users (
  id uuid primary key default gen_random_uuid(),
  username text not null,
  display_name text not null default '',
  pw_hash text not null,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  last_login timestamptz
);
create unique index if not exists app_users_username_key on public.app_users (lower(username));

create table if not exists public.app_sessions (
  token text primary key,
  user_id uuid not null references public.app_users(id) on delete cascade,
  expires_at timestamptz not null
);

-- ไม่ให้ใครอ่านสองตารางนี้ตรง ๆ (ใช้ผ่านฟังก์ชันด้านล่างเท่านั้น)
alter table public.app_users enable row level security;
alter table public.app_sessions enable row level security;
revoke all on public.app_users, public.app_sessions from anon, authenticated;

-- ปิดการอ่านข้อมูลแบบไม่ล็อกอิน: ข้อมูลการลาอ่านได้เฉพาะเจ้าของ หรือผู้ใช้ที่ล็อกอินผ่านฟังก์ชัน
drop policy if exists "everyone can read" on public.employees;
drop policy if exists "everyone can read" on public.leave_records;
revoke select on public.employees, public.leave_records from anon;
grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.employees, public.leave_records to authenticated;

-- ผู้ใช้เข้าสู่ระบบ
create or replace function public.viewer_login(p_username text, p_password text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare u public.app_users; t text; exp timestamptz := now() + interval '30 days';
begin
  select * into u from public.app_users
   where lower(username) = lower(trim(p_username)) and active
     and pw_hash = crypt(p_password, pw_hash);
  if not found then
    perform pg_sleep(0.4);
    return null;
  end if;
  delete from public.app_sessions where expires_at < now();
  t := encode(gen_random_bytes(24), 'hex');
  insert into public.app_sessions(token, user_id, expires_at) values (t, u.id, exp);
  update public.app_users set last_login = now() where id = u.id;
  return json_build_object('token', t, 'username', u.username, 'display_name', u.display_name, 'expires_at', exp);
end $$;

create or replace function public.viewer_logout(p_token text)
returns void language sql security definer set search_path = public as $$
  delete from public.app_sessions where token = p_token;
$$;

-- ผู้ใช้ดึงข้อมูล (ต้องมี session ที่ยังไม่หมดอายุ)
create or replace function public.viewer_data(p_token text)
returns json language plpgsql security definer set search_path = public as $$
begin
  if not exists (
    select 1 from public.app_sessions s join public.app_users u on u.id = s.user_id
     where s.token = p_token and s.expires_at > now() and u.active
  ) then
    raise exception 'invalid_session';
  end if;
  return json_build_object(
    'employees', (select coalesce(json_agg(e order by e.sort, e.code), '[]'::json) from public.employees e),
    'records',   (select coalesce(json_agg(r order by r.start_date desc), '[]'::json) from public.leave_records r)
  );
end $$;

-- เจ้าของจัดการผู้ใช้ (ต้องล็อกอินบัญชีเจ้าของใน Supabase Auth)
drop function if exists public.admin_list_users();
create function public.admin_list_users()
returns table (id uuid, username text, display_name text, active boolean, created_at timestamptz, last_login timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  return query select a.id, a.username, a.display_name, a.active, a.created_at, a.last_login
    from public.app_users a order by a.created_at;
end $$;

create or replace function public.admin_save_user(p_id uuid, p_username text, p_display_name text, p_password text, p_active boolean)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare new_id uuid;
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  if coalesce(trim(p_username), '') = '' then raise exception 'username_required'; end if;
  if p_password is not null and p_password <> '' and length(p_password) < 4 then raise exception 'password_too_short'; end if;
  if p_id is null then
    if coalesce(p_password, '') = '' then raise exception 'password_required'; end if;
    insert into public.app_users(username, display_name, pw_hash, active)
      values (trim(p_username), coalesce(trim(p_display_name), ''), crypt(p_password, gen_salt('bf')), coalesce(p_active, true))
      returning app_users.id into new_id;
    return new_id;
  end if;
  update public.app_users set
    username = trim(p_username),
    display_name = coalesce(trim(p_display_name), ''),
    active = coalesce(p_active, true),
    pw_hash = case when coalesce(p_password, '') = '' then pw_hash else crypt(p_password, gen_salt('bf')) end
  where app_users.id = p_id;
  if not coalesce(p_active, true) or coalesce(p_password, '') <> '' then
    delete from public.app_sessions where user_id = p_id;
  end if;
  return p_id;
end $$;

create or replace function public.admin_delete_user(p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  delete from public.app_users where id = p_id;
end $$;

-- สิทธิ์เรียกฟังก์ชัน
revoke execute on function public.viewer_login(text, text), public.viewer_logout(text), public.viewer_data(text),
  public.admin_list_users(), public.admin_save_user(uuid, text, text, text, boolean), public.admin_delete_user(uuid) from public;
grant execute on function public.viewer_login(text, text), public.viewer_logout(text), public.viewer_data(text) to anon, authenticated;
grant execute on function public.admin_list_users(), public.admin_save_user(uuid, text, text, text, boolean), public.admin_delete_user(uuid) to authenticated;
