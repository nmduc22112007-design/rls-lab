-- MISS (red-team round 4, under-rated): SECURITY DEFINER trigger on a user-writable table splices NEW values into EXECUTE.
create table public.note_tags (tag text primary key, uses int not null default 0);
alter table public.note_tags enable row level security;
create function public.count_tag() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if NEW.body like '#%' then
    execute 'insert into public.note_tags (tag, uses) values (''' || split_part(NEW.body, ' ', 1)
         || ''', 1) on conflict (tag) do update set uses = public.note_tags.uses + 1';
  end if;
  return NEW;
end $$;
create trigger notes_count_tag after insert on public.notes for each row execute function public.count_tag();
