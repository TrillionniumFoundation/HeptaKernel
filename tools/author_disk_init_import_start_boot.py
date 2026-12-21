#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the import-start transport candidate from the fixed runtime101 source."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start transport derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_disk_init_callback_dispatch_boot as previous

ORIGINAL = previous.TARGET
TARGET = ROOT / 'arch/x86_64/disk_init_import_start_boot.S'
ORIGINAL_SHA256 = '076c2314491aad50d10b2520c5e8b36fbda248d0985c703c334e30f69932f577'
OLD = '''import_prepare_arguments_site:
    /* Only snapshot success reaches the ordinary HIA import handoff. */
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
import_prepare_call_site:
    call native_disk_init_import_prepare
import_prepare_call_return:
    testq %rax,%rax
    jne fatal_status
import_prepare_guard_return:
import_arguments_site:
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq import_request(%rip),%rdx
    movl $(import_request_end-import_request),%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_call_site:
    call ext2_vfs_import
import_call_return:
    testq %rax,%rax
    jne fatal_status
import_guard_return:
'''
NEW = '''import_start_arguments_site:
    /* The ordinary HIA owner sequences preparation and import after snapshot. */
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $619,%ecx
    leaq state(%rip),%r8
    movl $9024,%r9d
import_start_call_site:
    call native_disk_init_import_start
import_start_call_return:
    testq %rax,%rax
    jne fatal_status
import_start_guard_return:
import_guard_return:
'''
COPY_GUARDS = '''import_start_control_end:
.if import_start_request-exec_fetch_context != 512
.error "import request copy must follow the original runtime root"
.endif
.if import_start_request_end-import_start_request != 107
.error "import request copy must retain all 107 canonical bytes"
.endif
.if import_start_control_end-exec_fetch_context != 619
.error "import-start control authority must remain 619 bytes"
.endif
'''


def request_copy(text):
    start = text.index('import_request:\n')
    end = text.index('import_request_end:\n', start) + len('import_request_end:\n')
    canonical = text[start:end]
    names = re.findall(r'^([A-Za-z_][A-Za-z_0-9]*):', canonical, re.M)
    assert len(names) == len(set(names)) == 10
    assert names[0] == 'import_request' and names[-1] == 'import_request_end'
    renamed = {name: name.replace('import_', 'import_start_', 1) for name in names}
    pattern = r'\b(?:' + '|'.join(re.escape(name) for name in sorted(names, key=len, reverse=True)) + r')\b'
    copied = re.sub(pattern, lambda match: renamed[match[0]], canonical)
    inverse = {value: key for key, value in renamed.items()}
    inverse_pattern = r'\b(?:' + '|'.join(re.escape(name) for name in sorted(inverse, key=len, reverse=True)) + r')\b'
    assert re.sub(inverse_pattern, lambda match: inverse[match[0]], copied) == canonical
    return canonical, copied


def source():
    previous.check(ORIGINAL)
    raw = ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ORIGINAL_SHA256
    text = raw.decode('utf-8')
    assert text.count(OLD) == 1 and text.count('exec_fetch_context_end:\n') == 1
    canonical, copied = request_copy(text)
    insertion = copied + COPY_GUARDS
    result = text.replace(OLD, NEW, 1).replace('exec_fetch_context_end:\n',
             'exec_fetch_context_end:\n' + insertion, 1)
    assert result.count(canonical) == 1 and result.count(copied) == 1
    assert result.count('    call ') == 24 and text.count('    call ') == 25
    assert result.count('    call native_disk_init_import_start\n') == 1
    assert '    call native_disk_init_import_prepare\n' not in result
    assert '    call ext2_vfs_import\n' not in result
    assert result.replace(NEW, OLD, 1).replace(insertion, '', 1) == text
    return result.encode('utf-8')


def check(path=TARGET):
    expected = source()
    assert Path(path).read_bytes() == expected
    return dict(schema='heptakernel.disk-init-import-start-bootstrap-source.v1',
        original_sha256=ORIGINAL_SHA256, derived_sha256=hashlib.sha256(expected).hexdigest(),
        derived_bytes=len(expected), original_assembly_calls=25, derived_assembly_calls=24,
        root_bytes=[4194304, 619, 9024], machine_argument_words=6,
        original_runtime_root_bytes=512, request_copy_bytes=107,
        canonical_request_retained=True, exact_inverse_source_transformation=True,
        full64_snapshot_guard_retained=True, full64_import_start_guard=True,
        default_runtime_selected=False, runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--output', type=Path)
    mode.add_argument('--check', nargs='?', const=TARGET, type=Path)
    args = parser.parse_args()
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(source())
        print(json.dumps(check(args.output), sort_keys=True))
    else:
        print(json.dumps(check(args.check), sort_keys=True))


if __name__ == '__main__':
    main()
