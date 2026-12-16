-- v1.16.0: vacation (l1) cap per day
--   * Admin (staff_add_record) cannot add a vacation on a day that already has 3 people.
--   * Only the owner (Supabase Auth, app_is_owner()) can add the 4th person.
--   * Nobody can add a 5th person.
-- Run once in Supabase → SQL Editor (project arisgysslrrtmcyubmen).
create or replace function public.leave_records_vac_cap() returns trigger
language plpgsql set search_path = public as $$
declare d date; n int; cap int;
begin
  if new.type <> 'l1' then return new; end if;
  cap := case when public.app_is_owner() then 4 else 3 end;
  for d in select generate_series(new.start_date, new.end_date, interval '1 day')::date loop
    select count(distinct x.emp_id) into n from public.leave_records x
     where x.type = 'l1' and x.emp_id <> new.emp_id and x.id <> new.id
       and x.start_date <= d and d <= x.end_date;
    if n >= cap then
      raise exception 'vacation_full' using errcode = 'P0001', detail = d::text;
    end if;
  end loop;
  return new;
end $$;
drop trigger if exists leave_records_vac_cap on public.leave_records;
create trigger leave_records_vac_cap before insert on public.leave_records
  for each row execute function public.leave_records_vac_cap();
