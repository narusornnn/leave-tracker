-- patch-1.15-security: lock down direct table access (applied 2026-12-16)
-- 1) employees / leave_records: only the owner (app_is_owner()) may read/write
--    through the table API. Admin/User keep working via SECURITY DEFINER
--    functions (viewer_*, staff_*), which bypass RLS.
-- 2) anon: no direct table privileges at all (TRUNCATE/REFERENCES/TRIGGER removed).
--    authenticated: only SELECT/INSERT/UPDATE/DELETE (still gated by RLS).

drop policy if exists "owner can write" on public.employees;
create policy "owner only" on public.employees
  for all to authenticated
  using ((select public.app_is_owner()))
  with check ((select public.app_is_owner()));

drop policy if exists "owner can write" on public.leave_records;
create policy "owner only" on public.leave_records
  for all to authenticated
  using ((select public.app_is_owner()))
  with check ((select public.app_is_owner()));

revoke all on table public.employees, public.leave_records,
  public.app_users, public.app_user_secrets, public.app_sessions from anon;
revoke truncate, references, trigger on table public.employees, public.leave_records from authenticated;
revoke all on table public.app_users, public.app_user_secrets, public.app_sessions from authenticated;
