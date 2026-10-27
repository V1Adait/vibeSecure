create table notes (
  id bigserial primary key,
  user_id uuid,
  text text not null
);
-- no "alter table notes enable row level security": the anon key can read and write every row
