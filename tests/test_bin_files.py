"""A file a package.json names under `bin` is source even though `bin/` is on the build-output list."""

from pathlib import Path

from vibesecure.l0.coverage import classify, list_files, package_bin_files


def repo(tmp: Path, files: dict[str, str]) -> tuple[Path, list[str]]:
    for rel, text in files.items():
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_bytes(text.encode())
    return tmp, list_files(tmp)


PKG = '{"name": "web", "bin": {"webcli": "./bin/cli.js", "other": "bin/other.js"}}'


def test_files_named_by_bin_are_kept_and_the_rest_of_the_folder_is_not(tmp_path: Path) -> None:
    root, files = repo(tmp_path, {"web/package.json": PKG, "web/bin/cli.js": "x", "web/bin/other.js": "x", "web/bin/helper.js": "x"})
    kept = package_bin_files(root, files)
    assert kept == {"web/bin/cli.js", "web/bin/other.js"}
    assert classify("web/bin/cli.js", kept) == ("code", "javascript")
    assert classify("web/bin/helper.js", kept)[0] == "vendored"  # not named: still build output
    assert classify("web/bin/cli.js")[0] == "vendored"  # without the set, nothing changed


def test_a_string_bin_field_works(tmp_path: Path) -> None:
    root, files = repo(tmp_path, {"package.json": '{"bin": "bin/run.mjs"}', "bin/run.mjs": "x"})
    assert package_bin_files(root, files) == {"bin/run.mjs"}


def test_other_vendored_folders_and_vendored_manifests_are_not_unlocked(tmp_path: Path) -> None:
    root, files = repo(tmp_path, {
        "package.json": '{"bin": {"a": "dist/bin/a.js"}}', "dist/bin/a.js": "x",
        "node_modules/pkg/package.json": '{"bin": {"b": "bin/b.js"}}', "node_modules/pkg/bin/b.js": "x",
        "web/package.json": '{"bin": {"c": "build/c.js", "d": "../outside.js", "e": 5}}', "web/build/c.js": "x",
    })  # fmt: skip
    assert package_bin_files(root, files) == frozenset()


def test_a_bin_path_that_does_not_exist_or_a_broken_package_json_is_ignored(tmp_path: Path) -> None:
    root, files = repo(tmp_path, {"package.json": '{"bin": {"a": "bin/missing.js"}}', "web/package.json": "{not json"})
    assert package_bin_files(root, files) == frozenset()
