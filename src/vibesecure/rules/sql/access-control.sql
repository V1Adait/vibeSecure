# ruleid: vibesecure.sql.grant-to-public
GRANT ALL ON users TO anon;

# ruleid: vibesecure.sql.grant-to-public
grant select, insert
  on public.notes
  to public;

# ok: vibesecure.sql.grant-to-public
GRANT SELECT ON users TO authenticated;

# ok: vibesecure.sql.grant-to-public
-- GRANT ALL ON users TO anon;
SELECT 1;

# ruleid: vibesecure.sql.permissive-policy
CREATE POLICY "all rows" ON notes FOR SELECT USING (true);

# ruleid: vibesecure.sql.permissive-policy
create policy "any insert" on notes for insert
  with check ( true );

# ok: vibesecure.sql.permissive-policy
CREATE POLICY "own rows" ON notes FOR SELECT USING (auth.uid() = user_id);

# ruleid: vibesecure.sql.disable-rls
ALTER TABLE notes DISABLE ROW LEVEL SECURITY;

# ok: vibesecure.sql.disable-rls
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

create function public.get_all() returns setof notes
# ruleid: vibesecure.sql.security-definer-without-search-path
language sql security definer
as $$ select * from notes $$;

# ok: vibesecure.sql.security-definer-without-search-path
create function public.get_mine() returns setof notes
language sql security definer set search_path = ''
as $$ select * from public.notes where user_id = auth.uid() $$;

# ok: vibesecure.sql.security-definer-without-search-path
create function public.get_plain() returns int language sql security invoker as $$ select 1 $$;

# ruleid: vibesecure.sql.superuser-role
CREATE ROLE admin_role SUPERUSER LOGIN;

# ok: vibesecure.sql.superuser-role
CREATE ROLE app_role NOSUPERUSER LOGIN;
