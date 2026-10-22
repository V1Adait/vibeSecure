CREATE TABLE users (id serial PRIMARY KEY, name text, email text);
-- RLS is never enabled on this table.
GRANT ALL ON users TO anon;

CREATE POLICY "everyone reads" ON users FOR SELECT USING (true);

CREATE FUNCTION run_query(q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'select * from ' || q;
END;
$$;
