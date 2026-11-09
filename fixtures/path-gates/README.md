# path-gates

Three routes put a request value into a shell command. What protects each lives outside the code the value passes
through: a route dependency (`run_admin`), a check called before the command (`run_token`), and a check called only
after it (`run_logged`, which protects nothing). Used to test that a path review item shows the gates code knows run
before the operation, lets the reviewer ask for more code by id, and never counts code that runs after it as a defence.
