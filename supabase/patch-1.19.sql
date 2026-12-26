-- v1.19.0 — รันใน Supabase → SQL Editor (project arisgysslrrtmcyubmen) — รันซ้ำได้
--   1) วันลาของคนเดียวกันทับวันกันไม่ได้ แม้คนละประเภท ยกเว้นครึ่งวัน + ครึ่งวัน (รวมไม่เกิน 1 วัน)
--      ใบเตือน: เหมือนเดิม (ประเภทเดียวกันทับวันกันไม่ได้)
--   2) เปลี่ยนรหัสพนักงาน → ชื่อผู้ใช้ของบัญชี User คนนั้นเปลี่ยนตาม
begin;

create or replace function public.leave_records_no_dup() returns trigger
language plpgsql set search_path = public as $$
declare n_all int; n_full int;
begin
  -- กันสองเครื่องบันทึกคนเดียวกันพร้อมกัน
  perform pg_advisory_xact_lock(hashtext('leave_records:' || new.emp_id));
  select count(*), count(*) filter (where not x.half) into n_all, n_full
    from public.leave_records x
   where x.emp_id = new.emp_id and x.id <> new.id
     and x.start_date <= new.end_date and new.start_date <= x.end_date
     and case when new.type like 'w%' then x.type = new.type else x.type like 'l%' end;
  if n_all > 0 and (new.type like 'w%' or not new.half or n_full > 0 or n_all > 1) then
    raise exception 'duplicate_record' using errcode = 'P0001';
  end if;
  return new;
end $$;
-- ทริกเกอร์ leave_records_no_dup (patch-1.14.sql) เรียกฟังก์ชันนี้อยู่แล้ว

create or replace function public.employees_code_to_username() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  update public.app_users set username = new.code
   where role = 'user' and lower(username) = lower(old.code);
  return new;
end $$;
revoke all on function public.employees_code_to_username() from public, anon, authenticated;
drop trigger if exists employees_code_to_username on public.employees;
create trigger employees_code_to_username after update of code on public.employees
  for each row when (old.code is distinct from new.code)
  execute function public.employees_code_to_username();

commit;
