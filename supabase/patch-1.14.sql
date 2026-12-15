-- v1.14.0: block duplicate leave records (same employee, same type, overlapping dates)
-- (already applied to project arisgysslrrtmcyubmen on 2026-12-15)
create or replace function public.leave_records_no_dup() returns trigger
language plpgsql set search_path = public as $$
begin
  if exists (select 1 from public.leave_records x
             where x.emp_id = new.emp_id and x.type = new.type and x.id <> new.id
               and x.start_date <= new.end_date and new.start_date <= x.end_date) then
    raise exception 'duplicate_record' using errcode = 'P0001';
  end if;
  return new;
end $$;
drop trigger if exists leave_records_no_dup on public.leave_records;
create trigger leave_records_no_dup before insert on public.leave_records
  for each row execute function public.leave_records_no_dup();
