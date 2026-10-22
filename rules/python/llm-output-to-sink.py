def bad_exec(client):
    resp = client.chat.completions.create(model="m", messages=[])
    code = resp.choices[0].message.content
    # ruleid: vibesecure.py.llm-output-to-exec
    exec(code)


def bad_eval_anthropic(client):
    msg = client.messages.create(model="m", messages=[])
    # ruleid: vibesecure.py.llm-output-to-exec
    return eval(msg.content[0].text)


def ok_exec(client):
    client.chat.completions.create(model="m", messages=[])
    # ok: vibesecure.py.llm-output-to-exec
    exec("print('constant')")


def bad_sql(client, cur):
    resp = client.chat.completions.create(model="m", messages=[])
    query = resp.choices[0].message.content
    # ruleid: vibesecure.py.llm-output-to-sql
    cur.execute(query)


def ok_sql(client, cur):
    client.chat.completions.create(model="m", messages=[])
    # ok: vibesecure.py.llm-output-to-sql
    cur.execute("SELECT 1")
