#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind fixed page coordination to the unchanged ELF plan/fill providers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as unified
import ext2_vfs_disk_exec_build_support as baseline

SOURCE = ROOT / 'src/disk_init_elf_pages.hepta'
ABI = ROOT / 'compatibility/disk-init-elf-pages-abi.json'
PLAN_SOURCE = ROOT / 'src/elf64_page_plan.hepta'
FILL_SOURCE = ROOT / 'src/elf64_page_fill.hepta'
EXPORT = 'native_disk_init_elf_pages'
PLAN_EXPORT = 'native_disk_exec_plan'
FILL_EXPORT = 'native_disk_exec_fill'
HEADER = (b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
          b'exports(native_disk_exec_plan,native_disk_init_elf_pages)\n'
          b'import native_disk_exec_fill(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n')
sha = lambda data: hashlib.sha256(data).hexdigest()
identity = baseline.identity


def source_paths():
    return {SOURCE, ABI, PLAN_SOURCE, FILL_SOURCE, Path(__file__).resolve()}


def binding():
    """The entire predecessor plan body survives, including all predicates."""
    source = SOURCE.read_bytes()
    original = PLAN_SOURCE.read_bytes()
    header, body = original.split(b'\n', 1)
    assert header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
    assert body.count(b'fn elf64_page_plan(') == 1
    assert not re.search(rb'"function"\s*:\s*"elf64_page_plan"', body)
    adapted = body.replace(b'fn elf64_page_plan(', b'fn native_disk_exec_plan(', 1)
    prefix = HEADER + adapted
    assert source.startswith(prefix)
    coordinator = source[len(prefix):]
    assert coordinator.startswith(b'fn native_disk_init_elf_pages(')
    names = re.findall(rb'^fn ([A-Za-z_0-9]+)\(', coordinator, re.M)
    assert len(names) == len(set(names)) == 14
    assert all(name == EXPORT.encode() or name.startswith(b'pages_') for name in names)
    assert source.count(b'"function":"native_disk_exec_plan"') == 5
    assert source.count(b'"function":"native_disk_exec_fill"') == 5
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.disk-init-elf-pages-abi.v1'
    assert contract['source'] == str(SOURCE.relative_to(ROOT))
    assert contract['source_sha256'] == sha(source)
    assert contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert contract['exports'] == [PLAN_EXPORT, EXPORT]
    assert contract['imports'] == [FILL_EXPORT]
    assert contract['export'] == EXPORT and contract['result'] == 'u32'
    assert contract['arguments'] == ['envelope:mutbuf', 'pages:mutbuf', 'work:mutbuf']
    assert contract['envelope_bytes'] == [216, 65576]
    assert contract['image_offset'] == 40 and contract['image_bytes'] == [176, 65536]
    assert (contract['page_bytes'], contract['work_bytes']) == (20480, 488)
    assert contract['regions'] == dict(selectors=[0, 80], plans=[80, 200],
        plan_status=[280, 40], fill_receipts=[320, 80], fill_status=[400, 40], summary=[440, 48])
    assert contract['summary_fields'] == ['version', 'phase', 'index', 'plan_calls', 'fill_calls', 'status']
    assert contract['phase'] == dict(plan=1, fill=2, complete=3)
    assert contract['status'] == dict(success=0, plan_provider=[1, 7],
        fill_provider_bias=16, bad_shape=64, work_not_empty=65)
    assert contract['selectors'] == [[0, 0], [1, 0], [1, 1], [1, 2], [1, 3]]
    assert contract['page_order'] == ['code', 'data0', 'data1', 'data2', 'data3']
    assert contract['retained_plan'] == dict(source=str(PLAN_SOURCE.relative_to(ROOT)),
        source_sha256=sha(original), body_sha256=sha(body))
    for name in ('work_initially_zero', 'all_five_plans_before_first_page_write',
        'readonly_payload_preserved', 'external_roots_disjoint',
        'caller_complete_elf_and_fixed_layout_admission_required',
        'internal_plan_body_preserved_except_public_name',
        'shape_and_busy_refusal_preserve_all_roots', 'provider_refusal_is_partial_publication'):
        assert contract[name] is True, name
    assert contract['atomic_loader_transaction'] is False
    assert contract['full_linux_acceptance'] == 'HOLD'
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
        original_plan=identity(PLAN_SOURCE), original_fill=identity(FILL_SOURCE),
        retained_plan_body_sha256=sha(adapted), coordinator_sha256=sha(coordinator))


def build_development(output, disjoint_dir, views_dir, core_compiler, *, fill_source=None):
    """Two sealed objects admitted by unchanged gate24; no runtime claim."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    disjoint_dir, views_dir = Path(disjoint_dir).resolve(), Path(views_dir).resolve()
    core_compiler = Path(core_compiler).resolve()
    qualifications = dict(disjoint=disjoint.validate_compiler(disjoint_dir),
                          views=views.validate_compiler(views_dir))
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(core_compiler.read_bytes()) == core_lock['compiler_sha256']
    production_fill = baseline.adapted_source('fill', FILL_SOURCE.read_bytes())
    compiler = disjoint_dir / 'compiler-rebuilt-2'
    native = unified.strict.compile_twice(compiler, output, 'coordinator', SOURCE.read_bytes())
    fill = unified.strict.compile_twice(views_dir / 'compiler-rebuilt-2', output, 'fill',
        production_fill if fill_source is None else fill_source)
    paths = [native['path'], fill['path']]
    hashes = [native['object_sha256'], fill['object_sha256']]
    gate = output / 'admission'; gate.mkdir()
    admitted = unified.admit_and_link(core_compiler, gate, list(map(Path, paths)),
        exported=EXPORT, expected_object_sha256=hashes)
    assert (admitted['prelink']['objects'], admitted['prelink']['records'],
            admitted['prelink']['relocations'], admitted['prelink']['object_capacity']) == (2, 4, 5, 24)
    result = dict(binding=binding(), objects=dict(coordinator=native, fill=fill),
        object_paths=paths, object_sha256=hashes, qualifications=qualifications,
        compilers={name:identity(path) for name,path in dict(core=core_compiler,
            disjoint=compiler, views=views_dir / 'compiler-rebuilt-2').items()},
        graph=admitted, production_fill=fill_source is None, actual_runtime_graph=False)
    (output / 'report.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def build_runtime_replacement(output, args, original, previous):
    """Replace the plan slot; retain all previous frame/stack modifications."""
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    compiled = output / 'objects'; compiled.mkdir()
    compiler = Path(args.disjoint_compiler_dir).resolve() / 'compiler-rebuilt-2'
    row = unified.strict.compile_twice(compiler, compiled, 'elf-pages', SOURCE.read_bytes())
    row.update(source_identity=identity(compiled / 'elf-pages.hepta'),
        compile_outputs=[identity(compiled / f'elf-pages.compile-{i}.stdout') for i in range(2)])
    paths, hashes = list(previous['graph']['object_paths']), list(previous['graph']['object_sha256'])
    prior = original['ordinary_provider_adaptations']['plan']
    index = paths.index(prior['path'])
    assert index == 29 and len(paths) == 32
    paths[index], hashes[index] = row['path'], row['object_sha256']
    gate = output / 'admission'; gate.mkdir()
    admission = unified.admit_and_link(Path(args.core_compiler).resolve(), gate,
        list(map(Path, paths)), exported=EXPORT, expected_object_sha256=hashes)
    result = dict(binding=binding(), native=row, replaced_index=index,
        replaced_object_sha256=prior['object_sha256'],
        graph=dict(object_paths=paths, object_sha256=hashes, **admission),
        gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        shared_library=identity(admission['linked']['path']),
        original_plan_public_body_preserved=True, original_fill_object_unchanged=True)
    verify_runtime_replacement(result, original, previous)
    (output / 'report.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def verify_runtime_replacement(built, original, previous):
    assert built['binding'] == binding()
    row, prior, graph = built['native'], previous['graph'], built['graph']
    index = built['replaced_index']
    assert index == 29 and prior['object_paths'][index] == original['ordinary_provider_adaptations']['plan']['path']
    assert built['replaced_object_sha256'] == prior['object_sha256'][index]
    assert graph['object_paths'] == prior['object_paths'][:index] + [row['path']] + prior['object_paths'][index+1:]
    assert graph['object_sha256'] == prior['object_sha256'][:index] + [row['object_sha256']] + prior['object_sha256'][index+1:]
    assert row['compiler_sha256'] == original['compiler_identities']['disjoint']['sha256']
    assert identity(row['source_identity']['path']) == row['source_identity']
    assert Path(row['source_identity']['path']).read_bytes() == SOURCE.read_bytes()
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256'] and sha(SOURCE.read_bytes()) == row['source_sha256']
    for receipt in row['compile_outputs']:
        assert identity(receipt['path']) == receipt and Path(receipt['path']).read_bytes() == raw
    text = baseline.object_elf(raw)['sections']['.text']['data']
    assert (sha(text), len(text)) == (row['text_sha256'], row['text_bytes'])
    assert unified.strict.abi_records(Path(row['path'])) == row['abi']
    gate = graph['prelink']
    # The ordinary frame attachment adds one call to the existing packet owner;
    # this replacement retains that exact admitted graph and its extra edge.
    assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (32, 70, 47, 32, 0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    for name, field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        value = built['gate_files'][name]
        assert identity(value['path']) == value and value['sha256'] == gate[field]
    shared = built['shared_library']
    assert identity(shared['path']) == shared
    assert shared['path'] == graph['linked']['path'] and shared['sha256'] == graph['linked']['shared_sha256']
    records = [record for path in graph['object_paths'] for record in unified.strict.abi_records(Path(path))]
    exports = [r['name'] for r in records if r['kind'] == 2]
    imports = [r['name'] for r in records if r['kind'] == 1]
    assert len(exports) == len(set(exports)) and set(imports) <= set(exports)
