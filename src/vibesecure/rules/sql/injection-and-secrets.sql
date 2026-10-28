create function run_query(q text) returns void language plpgsql as $$
begin
  # ruleid: vibesecure.sql.dynamic-sql-concatenation
  execute 'select * from ' || q;
end;
$$;

create function safe_query(tbl text) returns void language plpgsql as $$
begin
  # ok: vibesecure.sql.dynamic-sql-concatenation
  execute format('select * from %I', tbl);
end;
$$;

# ruleid: vibesecure.sql.hardcoded-role-password
CREATE ROLE app_user LOGIN PASSWORD 'hunter2-not-real';

# ok: vibesecure.sql.hardcoded-role-password
CREATE ROLE app_user2 LOGIN;
