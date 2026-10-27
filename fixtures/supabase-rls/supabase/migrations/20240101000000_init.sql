create table public.profiles (id uuid primary key, name text);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "anyone can update" on public.profiles for update using (true);

-- no row level security on this one
create table public.notes (id bigserial primary key, user_id uuid, body text);

create table public.audit (id bigserial primary key, event text);
alter table public.audit enable row level security;
revoke all on public.audit from anon, authenticated;

create view public.note_titles as select id, body from public.notes;
create view public.safe_notes with (security_invoker = true) as select * from public.notes;
