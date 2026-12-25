#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Authored ancestry facts, raw ext2 serialization and parent-corruption cases."""
from __future__ import annotations
import copy
import functools
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import ext2_typed_openat_v1_cases as previous
import ext2_typed_openat_v2_reference as model

PARENTS = {2: 2, 3: 2, 4: 3, 9: 2}


def nodes():
    tree = previous.nodes_for_tree()
    tree[2]["entries"] = [entry for entry in tree[2]["entries"]
                           if entry[0] not in (b"empty", b"false-dot")]
    tree[2]["entries"].append((b"other", 9, 2))
    tree[9]["entries"] = [(b".", 9, 2), (b"..", 2, 2), (b"child", 6, 1)]
    return tree


@functools.lru_cache(maxsize=6)
def fixture(block_size=1024, filetype=True):
    return previous.serialize(nodes(), block_size, filetype=filetype)


def row(name, fixture, path, *, start=2, errno=None, **kwargs):
    if errno is None:
        inode, kind = model.logical_target(fixture["nodes"], PARENTS, path, start)
        kwargs.update(inode=inode, kind=kind)
    result = previous.row(name, fixture, path, start=start, errno=errno, **kwargs)
    result["exported"] = model.EXPORT
    result["origin"] = "authored-parent-tree-and-literal-corruption-facts"
    return result


def selected_cases():
    positives = (
        ("parent", b"/dir/.."), ("parent-root-slash", b"/dir/../"),
        ("parent-child", b"/dir/../file"),
        ("two-parents", b"/dir/nested/../../file"),
        ("nested-parent", b"/dir/nested/../leaf"),
        ("repeated-root-parent", b"/dir/nested/../../../../file"),
        ("dot-and-slashes", b"/./dir//nested/./../..//file"),
        ("sibling-directory", b"/dir/nested/../../other/child"),
        ("return-to-child", b"/dir/../dir/leaf"),
        ("parent-directory-trailing", b"/dir/nested/../"),
        ("relative-fixed-root", b"dir/nested/../../file"),
        ("root-clamp", b"/../../file"), ("final-dot", b"/dir/../other/."),
    )
    for block_size in (1024, 2048, 4096):
        for filetype in (True, False):
            f = fixture(block_size, filetype)
            prefix = f"{block_size}-{'type' if filetype else 'old'}-"
            for name, path in positives:
                yield row(prefix + name, f, path)
            for flags in model.previous.FLAGS:
                yield row(prefix + "flags-" + str(flags), f, b"/dir/nested/..", flags=flags)
            directory = previous.directory_context(f, 4)
            for name, path in (("relative-parent", b".."),
                               ("relative-two-parents", b"../../file"),
                               ("relative-sibling", b"../../other/child"),
                               ("relative-trailing", b"../")):
                for high in (0, 0xdeadbeef00000000):
                    yield row(prefix + name + "-" + str(high), f, path, before=directory,
                              dirfd=high, start=4)
            yield row(prefix + "absolute-ignores-bad-fd", f, b"/dir/../file", dirfd=99)
            yield row(prefix + "absolute-ignores-regular-fd", f, b"/dir/../file",
                      before=previous.regular_context(f), dirfd=0)
            for name, path, error in (
                    ("regular-parent", b"/file/..", 20),
                    ("regular-after-parent", b"/dir/../file/..", 20),
                    ("regular-trailing", b"/dir/../file/", 20),
                    ("missing-after-parent", b"/dir/../missing", 2),
                    ("symlink-after-parent", b"/dir/../sym", 40),
                    ("special-after-parent", b"/dir/../fifo", 95),
                    ("component-too-long", b"/dir/../" + b"x" * 256, 36)):
                yield row(prefix + name, f, path, errno=error)
            yield row(prefix + "relative-bad-fd", f, b"../file", dirfd=99, errno=9)
            yield row(prefix + "relative-regular-fd", f, b"../file", dirfd=0,
                      before=previous.regular_context(f), errno=20)
            directed = row(prefix + "regular-O_DIRECTORY", f, b"/dir/../file",
                           flags=model.previous.O_DIRECTORY, errno=20)
            directed["fact"]["prepare_inode"] = 5
            yield directed

    for name, parent_entries, error in (
            ("missing", [], 2), ("deleted", [(b"..", 0, 0)], 2),
            ("duplicate", [(b"..", 2, 2), (b"..", 2, 2)], 5),
            ("self", [(b"..", 3, 2)], 5),
            ("regular", [(b"..", 5, 2)], 20),
            ("symlink", [(b"..", 7, 2)], 40),
            ("special", [(b"..", 8, 2)], 95),
            ("unallocated", [(b"..", 63, 2)], 5)):
        tree = nodes()
        tree[3]["entries"] = [e for e in tree[3]["entries"] if e[0] != b".."] + parent_entries
        f = previous.serialize(tree)
        yield row("corrupt-parent-" + name, f, b"/dir/..", errno=error)
    tree = nodes()
    tree[3]["entries"] = [(n, ino, 1 if n == b".." else typ)
                           for n, ino, typ in tree[3]["entries"]]
    yield row("parent-dirent-type-ignored", previous.serialize(tree), b"/dir/../file")
    f = fixture()
    parent_at = previous.record_at(f, 3, b"..")
    yield row("parent-malformed-reclen", f, b"/dir/..", errno=5,
              image=previous.changed_image(f, parent_at + 4, 10, 2))
    # Start below root so these failures occur when admitting the selected
    # parent, rather than while admitting the initial absolute-path inode.
    directory = previous.directory_context(f, 3)
    yield row("parent-unallocated-root", f, b"..", errno=5, before=directory, dirfd=0, start=3,
              image=previous.clear_bit(f, "inode_bitmap", 1))
    yield row("parent-deleted-root", f, b"..", errno=5, before=directory, dirfd=0, start=3,
              image=previous.changed_image(f, f["inode_sites"][2] + 20, 1))
    yield row("parent-invalid-directory-size", f, b"/dir/..", errno=5,
              image=previous.changed_image(f, f["inode_sites"][3] + 4, 1023))
    # Root clamp reads no directory entries for '..'; final '/' admits the
    # complete directory image without interpreting the false parent record.
    tree = nodes()
    tree[2]["entries"] = [(name, 5 if name == b".." else inode, kind)
                           for name, inode, kind in tree[2]["entries"]]
    yield row("root-clamp-ignores-parent-record", previous.serialize(tree), b"/..")
