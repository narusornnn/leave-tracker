-- v1.8: User เห็นลาพักร้อน/ลากิจของคนอื่นในปฏิทิน เฉพาะวันนี้และอนาคต (ไม่รวมหมายเหตุ) — รันซ้ำได้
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

notify pgrst, 'reload schema';
