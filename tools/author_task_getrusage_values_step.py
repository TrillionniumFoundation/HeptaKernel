#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary getrusage selector and staged value projection."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Getrusage source checks require assertions')
TOOLS = Path(__file__).resolve().parent
PINS = {
    'author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3',
    'author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73',
}
for name, digest in PINS.items():
    assert hashlib.sha256((TOOLS / name).read_bytes()).hexdigest() == digest
sys.path.insert(0, str(TOOLS))
from author_task_rusage_values import Function
from author_task_rusage_adjusted_snapshot import borrow, end, COPY

EXPORT = 'native_task_getrusage_values_step'
PROVIDER = 'native_task_rusage_snapshot'


def source():
    f = Function(EXPORT, (('which', 'u64'), ('values', 'readbuf'), ('work', 'mutbuf')))
    checks = []
    for name, size in (('values', 264), ('work', 288)):
        actual = f.op('buffer.len', 'usize', (name,))
        checks.append(f.op('compare.eq', 'bool', (actual, f.const(size, 'usize'))))
    f.branch(f.all(checks), 'select_self', ('which', 'values', 'work'), 'invalid')
    f.block('select_self', (('self_which', 'u64'), ('self_values', 'readbuf'), ('self_work', 'mutbuf')))
    selector = f.op('int.cast', 'u32', ('self_which',), {'mode': 'wrap'})
    self_ok = f.op('compare.eq', 'bool', (selector, f.const(0, 'u32')))
    f.branch(self_ok, 'self', ('self_values', 'self_work'), 'select_children',
             (selector, 'self_values', 'self_work'))
    f.block('select_children', (('children_which', 'u32'), ('children_values', 'readbuf'), ('children_work', 'mutbuf')))
    child_ok = f.op('compare.eq', 'bool', ('children_which', f.const((1 << 32) - 1, 'u32')))
    f.branch(child_ok, 'children', ('children_values', 'children_work'), 'select_thread',
             ('children_which', 'children_values', 'children_work'))
    f.block('select_thread', (('thread_which', 'u32'), ('thread_values', 'readbuf'), ('thread_work', 'mutbuf')))
    thread_ok = f.op('compare.eq', 'bool', ('thread_which', f.const(1, 'u32')))
    f.branch(thread_ok, 'thread', ('thread_values', 'thread_work'), 'invalid')
    for name, offset in (('self', 0), ('children', 88), ('thread', 176)):
        values, work = name + '_input', name + '_output'
        f.block(name, ((values, 'readbuf'), (work, 'mutbuf')))
        selected = borrow(f, values, offset, 88, False)
        status = f.call('grv_project', 'u64', selected, work)
        end(f, selected)
        f.ret(status)
    f.invalid()

    p = Function('grv_project', (('selected', 'readbuf'), ('work', 'mutbuf')))
    staged = borrow(p, 'work', 144, 144, True)
    status = p.call(PROVIDER, 'u64', 'selected', staged)
    end(p, staged)
    zero = p.op('compare.eq', 'bool', (status, p.const(0)))
    p.branch(zero, 'commit', ('work',), 'refused', (status,))
    p.block('commit', (('commit_work', 'mutbuf'),))
    staged = borrow(p, 'commit_work', 144, 144, False)
    public = borrow(p, 'commit_work', 0, 144, True)
    p.call('grv_copy', 'u32', staged, public)
    end(p, public)
    end(p, staged)
    p.ret(p.const(0))
    p.block('refused', (('status', 'u64'),))
    p.ret('status')
    header = ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
              'exports(' + EXPORT + ')\n'
              'import ' + PROVIDER + '(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n')
    return (header + f.finish() + p.finish() + COPY.replace('rac_copy', 'grv_copy')).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--check', type=Path)
    args = parser.parse_args()
    raw = source()
    if args.check:
        assert args.check.read_bytes() == raw
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(raw)
    print('PASS_SOURCE_ONLY ' + hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    main()
