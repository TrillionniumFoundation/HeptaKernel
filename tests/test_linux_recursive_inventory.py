#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real DAG-inventory CLI and independently walk raw Git trees."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools/linux_recursive_inventory.py"
SPEC = spec_from_file_location("dag_inventory", TOOL)
MODULE = module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data,
                          check=True, capture_output=True).stdout


def raw_tree(repo, root):
    found = {}
    work = [(b"", root)]
    while work:
        prefix, oid = work.pop()
        remain = git(repo, "cat-file", "tree", oid)
        verify = b"tree " + str(len(remain)).encode() + b"\0" + remain
        if hashlib.sha1(verify).hexdigest() != oid:
            raise AssertionError("fixture raw Git tree disagrees with its hash")
        while remain:
            mode_and_name, _, objects = remain.partition(b"\0")
            mode, name = mode_and_name.split(b" ", 1)
            digest = objects[:20].hex()
            remain = objects[20:]
            full = prefix + name
            kind = "tree" if mode == b"40000" else "commit" if mode == b"160000" else "blob"
            found[full] = (mode.zfill(6).decode(), kind, digest)
            if kind == "tree":
                work.append((full + b"/", digest))
    return found


class DAGFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="linux-dag-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "--object-format=sha1")
        git(self.repo, "config", "user.name", "Inventory fixture")
        git(self.repo, "config", "user.email", "fixture@example.invalid")
        # `a.c` sorts before tree `a` in the Git binary root object.
        (self.repo / "a").mkdir()
        for name in (b"a.c", b"a/kernel\xff\t\n.c"):
            with open(os.fsencode(self.repo) + b"/" + name, "wb") as out:
                out.write(b"fixture\n")
        (self.repo / "exec").write_text("#!/bin/sh\n")
        (self.repo / "exec").chmod(0o755)
        (self.repo / "sym").symlink_to("a.c")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "tree content")
        starting = git(self.repo, "rev-parse", "HEAD").strip().decode()
        git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{starting},module")
        git(self.repo, "commit", "-qm", "gitlink")
        self.commit = git(self.repo, "rev-parse", "HEAD").strip().decode()
        self.tree = git(self.repo, "rev-parse", "HEAD^{tree}").strip().decode()
        git(self.repo, "tag", "-a", "vtest", "-m", "fixture tag")
        self.tag = git(self.repo, "rev-parse", "refs/tags/vtest").strip().decode()
        family = git(self.repo, "rev-parse", "HEAD:a").strip().decode()
        self.record = {
            "schema": 1, "linux": {
                "tag": "vtest", "commit": self.commit, "tag_object": self.tag,
                "version": "fixture",
            }, "inventories": {"directory_counts": [{"path": "a", "tree": family, "subdirs": 0}]},
        }
        self.lock = self.root / "fixture-lock.json"
        self.write_lock()

    def write_lock(self):
        self.lock.write_text(json.dumps(self.record))

    def run_cli(self, *opts, env=None):
        return subprocess.run([sys.executable, str(TOOL), "--repo", str(self.repo),
                               "--lock", str(self.lock), *opts], capture_output=True, env=env)

    def test_independent_tree_walk(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        summary, *records = result.stdout.splitlines(keepends=True)
        rows = [json.loads(x) for x in records]
        digest = hashlib.sha256(b"".join(records)).hexdigest()
        info = json.loads(summary)
        self.assertEqual(info["rows_sha256"], digest)
        self.assertEqual(info["root_tree"], self.tree)
        self.assertEqual(info["entry_count"], len(rows))
        self.assertFalse(info["blob_contents_verified"])
        self.assertFalse(info["semantic_inventory_complete"])
        self.assertEqual(info["rewrite_acceptance"], "HOLD")
        actual = {bytes.fromhex(r["path_hex"]): (r["mode"], r["kind"], r["oid"]) for r in rows}
        self.assertEqual(list(actual), sorted(actual))
        self.assertIn(b"a/kernel\xff\t\n.c", actual)
        self.assertEqual(actual, raw_tree(self.repo, self.tree))
        (self.repo / "a.c").write_text("uncommitted")
        # The explicit Git database remains authoritative despite ambient overrides.
        env = {**os.environ, "GIT_DIR": str(self.root / "nonexistent")}
        self.assertEqual(self.run_cli(env=env).stdout, result.stdout)
        self.assertEqual(self.run_cli("--summary-only").stdout, summary)

    def test_reject_tag_mismatch(self):
        self.record["linux"]["tag"] = "other-tag"
        self.write_lock()
        r = self.run_cli()
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"annotated tag does not bind", r.stderr)
        self.assertEqual(r.stdout, b"")

    def test_reject_family_mismatch(self):
        self.record["inventories"]["directory_counts"][0]["subdirs"] = 1
        self.write_lock()
        r = self.run_cli()
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"locked family directory count mismatch", r.stderr)
        self.assertEqual(r.stdout, b"")

    def test_reject_truncated_and_incorrect_flattened_listing(self):
        tree = self.tree.encode()
        rows = git(self.repo, "ls-tree", "-r", "-t", "-z", self.tree).split(b"\0")[:-1]
        complete = b"\0".join(rows) + b"\0"
        self.assertGreater(len(MODULE.read_rows(complete, tree)), 5)
        with self.assertRaisesRegex(ValueError, "unterminated"):
            MODULE.read_rows(complete[:-1], tree)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            MODULE.read_rows(complete[: -(len(rows[-1]) + 1)], tree)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            MODULE.read_rows(complete + rows[-1] + b"\0", tree)
        parent = next(row for row in rows if row.endswith(b"\ta"))
        with self.assertRaisesRegex(ValueError, "missing its parent tree"):
            MODULE.read_rows(complete.replace(parent + b"\0", b""), tree)


if __name__ == "__main__":
    unittest.main()
