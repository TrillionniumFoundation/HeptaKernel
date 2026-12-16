#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the ordinary user-copy planner with its unchanged ownership provider.

The existing ordinary native gate admits the complete two-object graph.  This
build does not invoke the planner and does not qualify any physical transport.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('User-copy planner binding requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_disk_init_shared_usercopy_plan as author
import bootstrap_hia_link_disjoint as disjoint
import disk_init_combined_ownership_build_support as ownership

common = ownership.common
SOURCE, ABI = author.SOURCE, author.ABI
AUTHOR = Path(author.__file__).resolve()
EXPORT = author.EXPORT
EXPORTS = {'plan': EXPORT, 'ownership': author.IMPORT}
identity, sha, write_json = common.identity, common.sha, common.write_json


def source_paths():
    return sorted(set(ownership.source_paths()) | set(disjoint.input_paths()) |
                  {SOURCE, ABI, AUTHOR, Path(__file__).resolve(), *author.ORIGINALS.values(),
                   author.BRK_SOURCE,author.BRK_ABI,author.ORIGINAL_PLAN,author.ORIGINAL_PLAN_ABI,
                   author.ORIGINAL_PLAN_AUTHOR,ROOT/'tests/test_disk_init_shared_usercopy_plan.py'} |
                  author.resource_layout.source_paths())


def binding():
    source, contract = author.compose()
    assert SOURCE.read_bytes() == source
    assert ABI.read_bytes() == (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()
    assert contract['schema'] == 'heptakernel.disk-init-shared-usercopy-plan-abi.v2'
    assert contract['source_sha256'] == sha(source)
    assert contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert contract['export'] == EXPORT and contract['root_bytes'] == [64,65600,192]
    assert contract['arguments'] == ['request:readbuf','owners:readbuf','plan:mutbuf']
    assert contract['result'] == 'u64' and contract['effect_mask'] == 14
    assert contract['import_provider'] == dict(name=author.IMPORT,
        arguments=['readbuf','readbuf','readbuf'],result='u64',effects=['read','trap'],
        effect_mask=10,call_sites=1)
    assert contract['closed_graph'] == dict(objects=2,abi_records=3,rel32_calls=1,
        native_gate_capacity=24,imports_resolved_inside_graph=True,ordinary_contract=1)
    assert contract['plan']['rejection_preserves_complete_output']
    assert contract['plan']['expected_pte_ad_cleared'] and contract['plan']['ad_mask'] == 0x60
    assert contract['plan']['magic_ascii'] == 'HKUCP002' and contract['plan']['version'] == 2
    assert contract['plan']['owner_kinds'] == dict(initial_claim=0,anonymous_book=1,heap_book=2)
    assert contract['owners']['borrowed_ownership_roots'] == [[40960,12288],[53312,12288],[4096,5184]]
    assert contract['owners']['heap_book'] == [8736,544] and contract['owners']['brk_state'] == [752,64]
    assert contract['epoch']['readable_boundary_pairs'] == [[author.MASK,1],[1,author.MASK]]
    assert contract['epoch']['readonly_exhaustion_admitted']
    assert contract['publication_v2']['global_mapping_epoch_offset'] == 360
    assert contract['publication_v2']['total_physical_free_pages_offset'] == 312
    assert contract['heap']['book_generation_not_above_byte_state_epoch']
    assert contract['heap']['generation_one_requires_empty_heap']
    assert not contract['heap']['actual_pt0_observed']
    assert contract['zero_count_ignores_user_address']
    assert contract['statuses'] == dict(success=0,invalid_shape_or_request=-22,
        invalid_positive_address=-14,owner_config_claim_state_or_table_mismatch=-5)
    assert not contract['scope']['physical_memory_access']
    assert not contract['scope']['default_runtime_integrated']
    assert contract['full_linux_acceptance'] == 'HOLD' and not contract['runtime_qualified']
    imports = re.findall(rb'^import (.*)$', source, re.M)
    assert imports == [(author.IMPORT + '(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)').encode()]
    assert source.count(('"function":"' + author.IMPORT + '"').encode()) == 1
    assert all(token not in source for token in
               (b'x86.',b'effects(privilege',b'buffer.address',b'borrow.mut',b'buffer.copy',b'buffer.fill'))
    functions = author.functions(source)
    assert len(functions) == 22
    assert set(re.findall(rb'"function":"([^"]+)"', source)) <= \
        {name.encode() for name in functions} | {author.IMPORT.encode()}
    retained = {}
    for label, original_path in author.ORIGINALS.items():
        original = author.functions(original_path.read_bytes())
        for name in author.RETAINED[label]:
            assert functions[name] == original[name]
            retained[name] = dict(source=str(original_path.relative_to(ROOT)),
                                  bytes=len(original[name]),sha256=sha(original[name]))
    original = author.functions(author.BRK_SOURCE.read_bytes())
    for name in author.BRK_RETAINED:
        assert functions[name] == original[name]
        retained[name] = dict(source=str(author.BRK_SOURCE.relative_to(ROOT)),
                              bytes=len(original[name]),sha256=sha(original[name]))
    config,adaptation = author.adapted_config()
    assert functions['ac_config'] == config and contract['configuration_v2']['adaptation'] == adaptation
    # Only the publication path can reach the retained byte writer. Admission,
    # ownership, and page resolution contain no output mutation.
    for name in ('uc_owners','uc_initial_index','uc_page','uc_heap','uc_live_count','ac_state'):
        assert b'buffer.store' not in functions[name] and b'"function":"ac_write"' not in functions[name]
    assert b'"function":"ac_write"' not in functions[EXPORT]
    assert source.count(b'buffer.store(') == 1
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),
        contract=contract,retained_function_bindings=retained,
        combined_ownership_binding=ownership.binding(),complete_recomposition_byte_identical=True)


def closure(paths):
    records = [row for path in paths for row in common.view_support.abi_records(Path(path))]
    exports = [row for row in records if row['kind'] == 2]
    imports = [row for row in records if row['kind'] == 1]
    assert len(records) == 3 and len(exports) == 2 and len(imports) == 1
    assert {row['name'] for row in exports} == set(EXPORTS.values())
    assert imports[0]['name'] == author.IMPORT
    for row in records:
        assert row['contract'] == 1 and row['register_words'] == 6
        assert row['result'] == 1
        if row['name'] == EXPORT:
            assert row['kind'] == 2 and row['parameters'] == [6,6,7] and row['effects'] == 14
            assert row['calls'] == 0
        else:
            assert row['parameters'] == [6,6,6] and row['effects'] == 10
            assert row['calls'] == (1 if row['kind'] == 1 else 0)
    return dict(exports=sorted(row['name'] for row in exports),imports=[author.IMPORT],
                closed=True,contract=1,register_words=6)


def linked_bindings(payloads, linked):
    """Reread every relocated native text byte, without invoking an entry."""
    final = common.object_support.elf(Path(linked).read_bytes())
    text = final['sections']['.text']
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    result = []
    for raw in payloads:
        original = common.object_support.elf(raw)
        exported = {name:row for name,row in original['symbols'].items()
                    if row['info'] == 18 and row['section'] == 1}
        assert len(exported) == 1
        name, row = next(iter(exported.items()))
        base = final['symbols'][name]['value'] - row['value']
        expected = bytearray(original['sections']['.text']['data'])
        relocation = original['sections']['.rela.text']
        changes = []
        assert relocation['size'] % 24 == 0
        for at in range(0,relocation['size'],24):
            offset, info, addend = struct.unpack_from('<QQq',relocation['data'],at)
            assert info & 0xffffffff == 4 and addend == -4 and 1 <= offset <= len(expected)-4
            assert expected[offset-1] == 0xe8 and expected[offset:offset+4] == bytes(4)
            symbol = original['records'][info >> 32]['name']
            assert symbol == author.IMPORT
            displacement = final['symbols'][symbol]['value'] + addend - (base + offset)
            assert -(1 << 31) <= displacement < (1 << 31)
            struct.pack_into('<i',expected,offset,displacement)
            changes.append(dict(offset=offset,symbol=symbol,displacement=displacement))
        start = base - text['address']
        assert start >= 0 and text['data'][start:start+len(expected)] == expected
        result.append(dict(object_sha256=sha(raw),original_text_sha256=sha(original['sections']['.text']['data']),
            linked_text_sha256=sha(bytes(expected)),only_declared_rel32_changed=True,relocations=changes))
    return result


def build(output, args, base_ownership=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-shared-usercopy-plan-build.v2',status='COMPILING',
        output=str(output),exports=EXPORTS,runtime_qualified=False,actual_runtime_graph=False,
        physical_memory_access=False,planner_native_entries=0,full_linux_acceptance='HOLD',
        physical_capacity_increased=False,global_mapping_epoch_bound=True,
        actual_heap_pt0_observed=False,privileged_consumer_qualified=False)
    try:
        report['binding'] = binding()
        report['source_inputs'] = {str(path):identity(path) for path in source_paths()}
        original = ownership.build(output/'ownership',args) if base_ownership is None else base_ownership
        ownership.verify(original)
        report['base_ownership'] = original
        compiler = Path(args.disjoint_compiler_dir).resolve()/'compiler-rebuilt-2'
        core = Path(args.core_compiler).resolve()
        report['toolchains'] = dict(disjoint=disjoint.validate_compiler(compiler.parent))
        report['compiler_identities'] = dict(original['compiler_identities'],disjoint=identity(compiler))
        assert identity(core) == report['compiler_identities']['core']
        report['tools'] = {name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        assert report['tools'] == original['tools']
        objects = output/'objects'
        objects.mkdir()
        row = common.unified.strict.compile_twice(compiler,objects,'shared-usercopy-plan',SOURCE.read_bytes())
        row.update(original_source=identity(SOURCE),source=identity(objects/'shared-usercopy-plan.hepta'),
            complete_source_unchanged=True,
            compile_outputs=[identity(objects/f'shared-usercopy-plan.compile-{i}.stdout') for i in range(2)])
        report['objects'] = dict(ownership=original['objects']['ownership'],plan=row)
        paths = original['graph']['object_paths'] + [row['path']]
        hashes = original['graph']['object_sha256'] + [row['object_sha256']]
        admission = output/'admission'
        admission.mkdir()
        admitted = common.unified.admit_and_link(core,admission,list(map(Path,paths)),
                                                exported=EXPORT,expected_object_sha256=hashes)
        report['graph'] = dict(object_paths=paths,object_sha256=hashes,**admitted)
        report['closure'] = closure(paths)
        report['gate_files'] = {name:identity(admission/name) for name in
                               ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        report['shared_library'] = identity(admitted['linked']['path'])
        report['linked_object_bindings'] = linked_bindings([Path(path).read_bytes() for path in paths],
                                                         admitted['linked']['path'])
        for name,item in report['source_inputs'].items():
            target = output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            data = Path(name).read_bytes()
            assert sha(data) == item['sha256']
            target.write_bytes(data)
        verify(report)
        report.update(status='COMPILED',native_prelink_pass=True,
            complete_native_text_bound=True,every_source_and_tool_reread=True,
            unchanged_ownership_object_retained=True,ordinary_two_object_graph_closed=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        write_json(output/'report.json',report)
    return report


def verify(built):
    assert built['schema'] == 'heptakernel.disk-init-shared-usercopy-plan-build.v2'
    assert built['status'] in ('COMPILING','COMPILED') and built['exports'] == EXPORTS
    assert built['binding'] == binding()
    assert set(built['source_inputs']) == set(map(str,source_paths()))
    original = built['base_ownership']
    ownership.verify(original)
    assert built['objects']['ownership'] == original['objects']['ownership']
    for group in ('source_inputs','compiler_identities','tools'):
        for item in built[group].values():
            assert identity(item['path']) == item
    for key in ('core','views'):
        assert built['compiler_identities'][key] == original['compiler_identities'][key]
    compiler = Path(built['compiler_identities']['disjoint']['path'])
    assert disjoint.validate_compiler(compiler.parent) == built['toolchains']['disjoint']
    row = built['objects']['plan']
    assert row['compiler_sha256'] == built['compiler_identities']['disjoint']['sha256']
    assert row['original_source'] == identity(SOURCE)
    assert row['source_sha256'] == sha(SOURCE.read_bytes())
    assert identity(row['source']['path']) == row['source']
    assert Path(row['source']['path']).read_bytes() == SOURCE.read_bytes()
    raw = Path(row['path']).read_bytes()
    assert sha(raw) == row['object_sha256']
    text = common.object_support.elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text)) == (row['text_bytes'],row['text_sha256'])
    assert common.view_support.abi_records(Path(row['path'])) == row['abi']
    for item in row['compile_outputs']:
        assert identity(item['path']) == item and Path(item['path']).read_bytes() == raw
    graph = built['graph']
    assert graph['object_paths'] == original['graph']['object_paths'] + [row['path']]
    assert graph['object_sha256'] == original['graph']['object_sha256'] + [row['object_sha256']]
    gate = graph['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']) == (2,3,1,24,0)
    assert gate['admitted_object_sha256'] == graph['object_sha256']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    assert closure(graph['object_paths']) == built['closure']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        item = built['gate_files'][name]
        assert identity(item['path']) == item and item['sha256'] == gate[field]
    assert identity(built['shared_library']['path']) == built['shared_library']
    assert built['shared_library']['sha256'] == graph['linked']['shared_sha256']
    assert graph['linked']['complete_loaded_text_unchanged']
    assert graph['linked']['native_observations'] == []
    payloads = [Path(path).read_bytes() for path in graph['object_paths']]
    assert linked_bindings(payloads,built['shared_library']['path']) == built['linked_object_bindings']
    assert built['linked_object_bindings'] == graph['linked']['bindings']
    for name,item in built['source_inputs'].items():
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes()) == item['sha256']
    assert not built['runtime_qualified'] and not built['actual_runtime_graph']
    assert not built['physical_memory_access'] and built['planner_native_entries'] == 0
    assert not built['physical_capacity_increased'] and built['global_mapping_epoch_bound']
    assert not built['actual_heap_pt0_observed'] and not built['privileged_consumer_qualified']
    return built


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--disjoint-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--ownership-report',type=Path)
    args = parser.parse_args()
    original = json.loads(args.ownership_report.read_bytes()) if args.ownership_report else None
    built = build(args.output,args,original)
    print(json.dumps(dict(status=built['status'],report=str(Path(built['output'])/'report.json'),
        objects=built['graph']['prelink']['objects'],records=built['graph']['prelink']['records'],
        relocations=built['graph']['prelink']['relocations'],planner_native_entries=0)))


if __name__ == '__main__':
    main()
