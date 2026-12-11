-- SAFE (red-team round 4): No dynamic SQL at all: the word "execute" only appears in a comment.
create function public.archive_my_notes() returns void language plpgsql security invoker
  set search_path = '' as $$
begin
  -- We execute the delete only for the caller's rows; RLS also applies
  delete from public.notes where owner_id = auth.uid() and created_at < now() - interval '1 year';
end $$;
