-- v1.18.0: สิทธิ์ใหม่ "ครอบครัว" (family) — ดูได้เฉพาะปฏิทินกะงานและวันหยุด
--   * viewer_data ไม่ส่งรายชื่อพนักงานหรือวันลาใด ๆ ให้สิทธิ์นี้
--   * staff_add_record / staff_delete_record ยอมเฉพาะ admin อยู่แล้ว จึงไม่ต้องแก้
-- รันใน Supabase → SQL Editor (project arisgysslrrtmcyubmen) — รันซ้ำได้
begin;

alter table public.app_users drop constraint if exists app_users_role_check;
alter table public.app_users add constraint app_users_role_check check (role in ('admin', 'user', 'family'));

create or replace function public.admin_save_user(p_id uuid, p_username text, p_display_name text, p_password text, p_active boolean, p_role text)
returns uuid language plpgsql security definer set search_path = public, extensions as $$
declare new_id uuid; r text := coalesce(p_role, 'user');
begin
  if not public.app_is_owner() then raise exception 'not_allowed'; end if;
  if coalesce(trim(p_username), '') = '' then raise exception 'username_required'; end if;
  if r not in ('admin','user','family') then raise exception 'bad_role'; end if;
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
    if coalesce(p_password, '') <> '' then delete from public.app_sessions where user_id = p_id; end if;
    new_id := p_id;
  end if;
  if coalesce(p_password, '') <> '' then
    insert into public.app_user_secrets(user_id, pw_plain) values (new_id, p_password)
      on conflict (user_id) do update set pw_plain = excluded.pw_plain, updated_at = now();
  end if;
  return new_id;
end $$;

create or replace function public.viewer_data(p_token text)
returns json language plpgsql security definer set search_path = public as $$
declare
  u public.app_users := public.session_user_row(p_token);
  today date := (now() at time zone 'Asia/Bangkok')::date;
begin
  -- ครอบครัว: กะงานและวันหยุดอยู่ในตัวแอป ไม่ต้องส่งข้อมูลพนักงานหรือวันลา
  if u.role = 'family' then
    return json_build_object('role', u.role, 'employees', '[]'::json, 'records', '[]'::json);
  end if;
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

notify pgrst, 'reload schema';

commit;
