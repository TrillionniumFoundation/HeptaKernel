#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source and ABI binding for the fixed init GS descriptor and user frame."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_views as views
from build_hia_vfs_linked_io import compile_twice
from hia_link_scalar_support import elf

SOURCE = ROOT / 'src/disk_init_user_context.hepta'
ABI = ROOT / 'compatibility/disk-init-user-context-abi.json'
EXPORT = 'native_disk_init_user_context'
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def source_paths():
    return {SOURCE, ABI, Path(__file__).resolve()}


def binding():
    source = SOURCE.read_bytes()
    prefix = (b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
              b'exports(native_disk_init_user_context)\n')
    assert source.startswith(prefix) and not re.search(rb'^import ', source, re.M)
    functions = re.findall(rb'^fn ([A-Za-z_0-9]+)\(', source, re.M)
    assert functions == [EXPORT.encode(), b'context_read', b'context_write',
                         b'context_empty', b'context_request_valid', b'context_startup_valid']
    abi = json.loads(ABI.read_bytes())
    assert abi['schema'] == 'heptakernel.disk-init-user-context-abi.v2'
    assert abi['source'] == str(SOURCE.relative_to(ROOT)) and abi['source_sha256'] == sha(source)
    assert abi['profile'] == 'hepta.hia.program.link-views.v1'
    assert abi['export'] == EXPORT and abi['result'] == 'u32'
    assert abi['arguments'] == ['request:readbuf', 'startup:readbuf', 'context:mutbuf']
    assert abi['exact_root_bytes'] == [80, 88, 192]
    assert abi['request_fields'] == ['version', 'start', 'end', 'callback',
                                     'stack_base', 'stack_top', 'context_base', 'reserved',
                                     'irq_callback', 'irq_state']
    assert (abi['request_version'], abi['request_reserved']) == (2, 0)
    assert (abi['kernel_start'], abi['kernel_end_maximum'], abi['kernel_end_alignment']) == (0x100000, 0x3ff000, 4096)
    assert (abi['context_alignment'], abi['syscall_stack_bytes'], abi['syscall_stack_alignment']) == (16, 262144, 16)
    assert abi['startup_regions'] == dict(load_reply=dict(offset=0, bytes=32),
        stack_request=dict(offset=32, bytes=40), stack_receipt=dict(offset=72, bytes=16))
    assert abi['startup_fields'] == ['entry', 'phoff', 'phentsize', 'phnum',
        'stack_base', 'stack_entry', 'phdr', 'stack_phentsize', 'stack_phnum', 'rsp', 'published']
    assert abi['context_regions'] == dict(gs_descriptor=dict(offset=0, bytes=32),
                                         initial_frame=dict(offset=32, bytes=160))
    assert abi['context_words'] == dict(callback=0, syscall_stack_top=8,
        irq_callback=16, irq_state=24, entry=152, cs=160, rflags=168, rsp=176, ss=184)
    assert (abi['irq_state_bytes'], abi['irq_state_alignment']) == (256, 16)
    assert abi['initial_general_register_bytes'] == 120
    assert abi['code_virtual_range'] == [0x40000000, 0x40001000]
    assert (abi['stack_virtual_base'], abi['stack_rsp'], abi['stack_published_bytes']) == (0x40002000, 0x40002f40, 192)
    assert (abi['phoff'], abi['phentsize'], abi['phnum'], abi['at_phdr']) == (64, 56, 2, 0x40000040)
    assert (abi['user_cs'], abi['user_ss'], abi['user_rflags']) == (0x43, 0x3b, 0x202)
    assert abi['status'] == dict(success=0, bad_shape=1, bad_request=2,
                               startup_metadata=3, context_not_empty=4)
    for name in ('all_validation_before_publication', 'readonly_roots_preserved',
        'refusal_preserves_all_roots', 'context_initially_zero',
        'context_and_stack_physical_extents_disjoint', 'callback_outside_context_and_stack',
        'caller_authenticates_numerical_pointer_provenance', 'caller_binds_callback_to_executable_text',
        'caller_complete_elf_and_stack_admission_required', 'one_bsp_exclusive_boot', 'publication_is_bytewise',
        'irq_state_extent_validated', 'irq_state_context_and_syscall_stack_disjoint',
        'both_callbacks_outside_mutable_extents', 'syscall_descriptor_prefix_unchanged',
        'irq_callback_numeric_extent_checked', 'irq_stack_provenance_bound_by_caller'):
        assert abi[name] is True, name
    for name in ('privileged_entry_performed', 'atomic_live_context_update_qualified', 'scheduling_qualified',
                 'irq_state_dereferenced'):
        assert abi[name] is False, name
    assert abi['full_linux_acceptance'] == 'HOLD'
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=abi)


def build_development(output, compiler_dir, *, source_override=None):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler_dir = Path(compiler_dir).resolve()
    qualification = views.validate_compiler(compiler_dir)
    compiler = compiler_dir / 'compiler-rebuilt-2'
    source = SOURCE.read_bytes() if source_override is None else bytes(source_override)
    row = compile_twice(compiler, output, 'user-context', source)
    assert len(row['abi']) == 1 and row['abi'][0]['kind'] == 2
    parsed = elf(Path(row['path']).read_bytes())
    assert parsed['sections']['.rela.text']['size'] == 0
    library = output / 'user-context.so'
    argv = ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
            '-o', str(library), row['path']]
    result = subprocess.run(argv, capture_output=True, timeout=30)
    (output / 'link.stdout').write_bytes(result.stdout)
    (output / 'link.stderr').write_bytes(result.stderr)
    assert result.returncode == 0, result.stderr
    linked = elf(library.read_bytes())
    assert parsed['sections']['.text']['data'] == linked['sections']['.text']['data']
    receipt = dict(binding=binding(), native=row, compiler=identity(compiler),
        compiler_qualification=qualification, linked=identity(library), link_command=argv,
        actual_runtime_graph=False, source_identical_compiles=2, external_imports=0,
        production_source=source_override is None, selected_source_sha256=sha(source))
    (output / 'report.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    return receipt
