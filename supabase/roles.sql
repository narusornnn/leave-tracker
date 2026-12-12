-- สิทธิ์ผู้ใช้: admin / user  (รันหลัง schema.sql และ users.sql — รันซ้ำได้)
-- admin : บันทึกและลบการลาได้ ดูประวัติได้ทุกคน แต่จัดการรายชื่อพนักงานไม่ได้
-- user  : ดูได้เฉพาะสถิติของรหัสพนักงานที่ตรงกับชื่อผู้ใช้ของตัวเอง

alter table public.app_users add column if not exists role text not null default 'user';
alter table public.app_users drop constraint if exists app_users_role_check;
alter table public.app_users add constraint app_users_role_check check (role in ('admin', 'user'));

-- ตรวจ session แล้วคืนข้อมูลผู้ใช้ (ใช้ภายในเท่านั้น)
create or replace function public.session_user_row(p_token text)
returns public.app_users language plpgsql security definer set search_path = public as $$
declare u public.app_users;
begin
  select a.* into u from public.app_sessions s join public.app_users a on a.id = s.user_id
   where s.token = p_token and s.expires_at > now() and a.active;
  if not found then raise exception 'invalid_session'; end if;
  return u;
end $$;

-- เข้าสู่ระบบ: คืนสิทธิ์ด้วย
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
  return json_build_object('token', t, 'username', u.username, 'display_name', u.display_name, 'role', u.role, 'expires_at', exp);
end $$;

-- ดึงข้อมูลตามสิทธิ์: user เห็นเฉพาะรหัสพนักงานของตัวเอง
create or replace function public.viewer_data(p_token text)
returns json language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
begin
  if u.role = 'admin' then
    return json_build_object(
      'role', u.role,
      'employees', (select coalesce(json_agg(e order by e.sort, e.code), '[]'::json) from public.employees e),
      'records',   (select coalesce(json_agg(r order by r.start_date desc), '[]'::json) from public.leave_records r));
  end if;
  return json_build_object(
    'role', u.role,
    'employees', (select coalesce(json_agg(e order by e.sort), '[]'::json) from public.employees e where lower(e.code) = lower(u.username)),
    'records',   (select coalesce(json_agg(r order by r.start_date desc), '[]'::json) from public.leave_records r
                   join public.employees e on e.id = r.emp_id where lower(e.code) = lower(u.username)));
end $$;

-- admin บันทึกการลา
create or replace function public.staff_add_record(p_token text, p_id text, p_emp_id text, p_type text,
  p_start date, p_end date, p_half boolean, p_note text)
returns void language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
begin
  if u.role <> 'admin' then raise exception 'not_allowed'; end if;
  insert into public.leave_records(id, emp_id, type, start_date, end_date, half, note)
    values (p_id, p_emp_id, p_type, p_start, p_end, coalesce(p_half, false), coalesce(p_note, ''));
end $$;

-- admin ลบการลา
create or replace function public.staff_delete_record(p_token text, p_id text)
returns void language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
begin
  if u.role <> 'admin' then raise exception 'not_allowed'; end if;
  delete from public.leave_records where id = p_id;
end $$;

-- เจ้าของจัดการผู้ใช้ (เพิ่มสิทธิ์)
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
create or replace function public.admin_save_user(p_id uuid, p_username text, p_display_name text, p_password text, p_active boolean, p_role text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare new_id uuid; r text := coalesce(p_role, 'user');
begin
  if auth.uid() is null then raise exception 'not_allowed'; end if;
  if coalesce(trim(p_username), '') = '' then raise exception 'username_required'; end if;
  if r not in ('admin', 'user') then raise exception 'bad_role'; end if;
  if p_password is not null and p_password <> '' and length(p_password) < 4 then raise exception 'password_too_short'; end if;
  if p_id is null then
    if coalesce(p_password, '') = '' then raise exception 'password_required'; end if;
    insert into public.app_users(username, display_name, pw_hash, active, role)
      values (trim(p_username), coalesce(trim(p_display_name), ''), crypt(p_password, gen_salt('bf')), coalesce(p_active, true), r)
      returning app_users.id into new_id;
    return new_id;
  end if;
  update public.app_users set
    username = trim(p_username),
    display_name = coalesce(trim(p_display_name), ''),
    active = coalesce(p_active, true),
    role = r,
    pw_hash = case when coalesce(p_password, '') = '' then pw_hash else crypt(p_password, gen_salt('bf')) end
  where app_users.id = p_id;
  -- เปลี่ยนรหัส ปิดใช้งาน หรือเปลี่ยนสิทธิ์ = ให้ออกจากระบบทันที
  delete from public.app_sessions where user_id = p_id;
  return p_id;
end $$;

-- สิทธิ์เรียกฟังก์ชัน
revoke execute on function public.session_user_row(text) from public, anon, authenticated;
revoke execute on function public.viewer_login(text, text), public.viewer_data(text),
  public.staff_add_record(text, text, text, text, date, date, boolean, text), public.staff_delete_record(text, text),
  public.admin_list_users(), public.admin_save_user(uuid, text, text, text, boolean, text) from public;
grant execute on function public.viewer_login(text, text), public.viewer_data(text),
  public.staff_add_record(text, text, text, text, date, date, boolean, text), public.staff_delete_record(text, text) to anon, authenticated;
grant execute on function public.admin_list_users(), public.admin_save_user(uuid, text, text, text, boolean, text) to authenticated;
