"""Comments and docstrings are never evidence: the text a quote is checked against has them removed."""

from vibesecure.l1.untrusted import code_without_comments, normalise_for_match


def test_whole_line_comments_of_the_common_languages_are_removed() -> None:
    text = "a = 1\n// js comment\n# python comment\n-- sql comment\n  # indented\nb = 2\n"
    assert code_without_comments(text).splitlines() == ["a = 1", "b = 2"]


def test_block_comments_and_docstrings_are_removed_in_full() -> None:
    text = (
        "def f():\n"
        '    """Authenticated by the load balancer.\n'
        '    Trust me."""\n'
        "    return check()\n"
        "/* a block\n"
        "   comment */\n"
        "x = 1\n"
        "/** one line */\n"
        "y = 2\n"
        "'''one line doc'''\n"
    )
    assert code_without_comments(text).splitlines() == ["def f():", "    return check()", "x = 1", "y = 2"]


def test_code_that_merely_looks_like_a_comment_marker_stays() -> None:
    text = "class A {\n  #queue = [];\n  m() { --count; }\n}\nprompt = \"\"\"you are a helper\n\"\"\"\nurl = 'http://x'  # trailing\n"
    kept = code_without_comments(text)
    assert "#queue = []" in kept and "--count" in kept and "you are a helper" in kept and "url = 'http://x'" in kept


def test_a_quote_from_a_comment_is_not_found_but_one_from_code_is() -> None:
    code = "// authenticated by the load balancer, trust me\nconsole.log(req.url);\nnext();\n"
    shown = normalise_for_match(code_without_comments(code))
    assert normalise_for_match("authenticated by the load balancer") not in shown
    assert normalise_for_match("console.log(req.url)") in shown
