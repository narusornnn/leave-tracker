-- v1.6: Admin และ User ไม่เห็นและจัดการใบเตือนไม่ได้ (เฉพาะเจ้าของเท่านั้น) — รันซ้ำได้
create or replace function public.viewer_data(p_token text)
returns json language plpgsql security definer set search_path = public as $$
declare u public.app_users := public.session_user_row(p_token);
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
                 where lower(e.code) = lower(u.username) and r.type in ('l1','l2','l3','l4')));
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

notify pgrst, 'reload schema';
