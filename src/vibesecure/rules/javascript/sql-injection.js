function badSql(req, db) {
  // ruleid: vibesecure.js.sql-injection
  db.query("SELECT * FROM users WHERE id = " + req.params.id);
}

function okSql(req, db) {
  // ok: vibesecure.js.sql-injection
  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
}
