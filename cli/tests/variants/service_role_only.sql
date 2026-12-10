-- SAFE: policies for service_role only are invisible to API callers.
create policy "Service role full access" on public.admin_settings for all to service_role using (true) with check (true);
create policy "waitlist: service reads" on public.waitlist for select to service_role using (true);
