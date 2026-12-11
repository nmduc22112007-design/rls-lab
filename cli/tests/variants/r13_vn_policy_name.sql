-- MISS (R7-ROB-1): a Vietnamese policy name crashed the report write on a cp1252 pipe; any signed-in user reads all notes.
create policy "Người dùng xem ghi chú" on public.notes for select to authenticated using (auth.role() = 'authenticated');
