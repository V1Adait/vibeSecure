drop policy "anyone can update" on public.profiles;
create policy "update own" on public.profiles for update using (auth.uid() = id) with check (auth.uid() = id);

create table public.messages (id bigserial primary key, body text, user_id uuid);
alter table public.messages enable row level security;
alter table public.messages force row level security;
create policy "open insert" on public.messages for insert to anon with check (true);
alter table public.notes add column pinned boolean;
