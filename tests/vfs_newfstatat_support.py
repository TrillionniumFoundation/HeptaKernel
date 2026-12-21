#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind and compile ordinary resident file and fixed-root newfstatat."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Newfstatat binding requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import author_x86_vfs_newfstatat as author
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as native
import hia_link_scalar_support as object_support
import hia_link_views_support as view_support
import vfs_fstat_support as fstat
import vfs_path_stat_support as parent
import vfs_open_syscall_support as opened

SOURCE,ABI,EXPORT = author.SOURCE,author.ABI,author.EXPORT
AUTHOR = Path(author.__file__).resolve()
sha = lambda data: hashlib.sha256(data).hexdigest()


def identity(path):
    path=Path(path).resolve();data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=sha(data))


def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
    temporary.replace(path)


def source_paths():
    return sorted(set(parent.source_paths()) | {SOURCE,ABI,AUTHOR,author.LINUX_LOCK,
        Path(__file__).resolve()})


def retained_builder_binding():
    old=Path(parent.__file__).resolve();raw=old.read_bytes()
    assert sha(raw)=='2d44daad4a237452ccb885a14adb4ba80278dce891d12c6c5976baf409cb1ca4'
    current=Path(__file__).read_text()
    def bodies(text):
        lines=text.splitlines(keepends=True)
        return {node.name:''.join(lines[node.lineno-1:node.end_lineno])
            for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
    before,after=bodies(raw.decode()),bodies(current)
    rows={}
    for name in ('identity','write_json','closure','linked_binding','build','verify','main'):
        original=before[name]
        adapted=original.replace('path-stat','newfstatat').replace('path_stat','newfstatat').replace('Path-stat','Newfstatat')
        assert after[name]==adapted,name
        rows[name]=dict(original_sha256=sha(original.encode()),adapted_sha256=sha(adapted.encode()))
    return dict(source=identity(old),functions=rows,
        adaptations='component/report/artifact labels only; admission and readback unchanged')


def binding():
    source,contract=author.compose()
    assert SOURCE.read_bytes()==source
    assert ABI.read_bytes()==(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    assert contract['schema']=='heptakernel.native-vfs-newfstatat-abi.v2'
    assert contract['source_sha256']==sha(source)
    assert contract['export']==EXPORT and contract['profile']=='hepta.hia.program.link-views.v1'
    assert contract['arguments']==['q:readbuf','user:mutbuf','state:readbuf']
    assert contract['root_bytes']==[224,4096,9024] and contract['result']=='u64'
    assert contract['effect_mask']==14 and contract['scalar_register_words']==6
    assert contract['syscalls']==[262] and contract['syscall_number_low32']
    assert contract['register_offsets']==dict(number=0,dirfd=24,pathname=32,output=40,flags=64)
    assert contract['dirfd_signed_low32'] and contract['flags_low32']
    assert contract['pathname_and_output_full_width']
    assert contract['private_path_reader']==dict(original_actual_path_offset=24,actual_path_offset=32,
        old_selector_32_reads_actual_path=True,old_selector_24_returns_implicit_at_fdcwd=True,
        actual_dirfd_admitted_before_retained_resolver=True,
        predicates_control_flow_and_view_types_unchanged=True)
    assert contract['flags']['normal_allowed_mask']==0x7900
    assert contract['flags']['admitted_normal_combinations']==32
    assert contract['flags']['admitted_sync_values']==[0,0x2000,0x4000,0x6000]
    assert contract['flags']['normal_mask_precedes_retained_capture_error']
    assert contract['flags']['empty_nonnegative_fd_fast_path_skips_every_flag_mask_check']
    assert contract['state']['graph_guard_precedes_flags_and_retained_capture_errors']
    assert contract['state']['pin_and_writer_checked_only_after_live_fd_successful_lookup_or_fixed_cwd']
    assert contract['pathname']['empty_fast_path']['namespace_ignored']
    assert contract['pathname']['empty_negative_dirfd']==dict(namespace_checked=True,
        at_fdcwd_result=0,other_negative_result=-9,directory_metadata_supported=True,
        fixed_resident_root_only=True,pin_writer_and_output_checked=True)
    assert contract['pathname']['nonempty_dirfd']['relative_live_regular_fd_result']==-20
    assert contract['pathname']['maximum_scan_bytes']==64
    assert contract['pathname']['leading_slashes_collapsed']
    assert contract['pathname']['leading_slash_scan']==dict(bound='captured pathname length',
        maximum_additional_reads=62,remaining_checked_before_load=True,
        remaining_strictly_decreases=True,reads_nul=False,only_slashes_result=0)
    assert contract['pathname']['absolute_root_path']==dict(slash_count_range=[1,63], result=0,
        inode=3, dirfd_ignored=True, requires_at_empty_path=False, namespace_checked=True,
        metadata='cwd_metadata', selected_before_canonical_inode_addressing=True,
        pin_writer_and_output_checked=True)
    assert contract['pathname']['internal_or_trailing_slash_or_dot_or_dotdot_result']==-95
    assert 'root_only_internal_or_trailing_slash_or_dot_or_dotdot_result' not in contract['pathname']
    assert 'one_optional_leading_slash' not in contract['pathname']
    assert contract['closed_graph']==dict(objects=1,abi_records=1,rel32_calls=0,
        native_gate_capacity=24,imports=0,ordinary_contract=1)
    assert contract['output']['bytes']==144 and contract['output']['last_valid_address']==0x600f70
    assert contract['metadata']['nlink']==1 and contract['metadata']['blocks']==8
    root=contract['resident_root'];metadata=contract['cwd_metadata']
    assert (root['stat_device'],root['stat_inode'],root['canonical_inode_ids'])==(1,3,[1,2])
    assert root['namespace_child_inode_ids']==[1,2] and root['namespace_bytes']==96
    assert root['immutable'] and root['clockless'] and root['caller_supplies_namespace_snapshot_of_this_root']
    assert root['stat_identity_outside_canonical_inode_slots'] and root['selected_before_canonical_inode_addressing']
    assert root['no_fd_or_ofd_representation'] and root['no_additional_state_bytes']
    assert not root['nonempty_path_policy_unchanged'] and not root['mounted_ext2_identity_or_metadata']
    assert root['regular_component_policy_unchanged'] and root['all_slash_absolute_root_supported']
    assert not root['cwd_changes_supported']
    assert tuple(metadata[name] for name in
        ('device','inode','nlink','mode','uid','gid','rdev','size','blksize','blocks'))==(
            1,3,2,0o040755,0,0,0,96,4096,0)
    assert metadata['fields']==contract['metadata']['fields']
    assert metadata['timestamps_and_padding_and_reserved_zero']
    assert metadata['metadata_is_component_defined_not_observed_ext2']
    assert contract['scope']['fixed_resident_cwd_only'] and contract['scope']['at_empty_path_directory_metadata']
    assert contract['scope']['all_slash_absolute_root']
    assert not any(contract['scope'][name] for name in
        ('directory_fds','mutable_cwd','mounted_ext2_metadata','general_directory_traversal'))
    assert contract['refusal_preserves_all_roots'] and contract['success_preserves_request_and_complete_state']
    assert contract['state']['open_close_operations']==contract['state']['fd_ofd_reference_cursor_and_generation_changes']==0
    assert contract['full_linux_acceptance']=='HOLD' and not contract['runtime_qualified']
    functions=author.functions(source)
    assert len(functions)==27 and contract['shape']['functions']==27
    assert functions['nfat_cwd_emit']==author.CWD_EMIT
    assert contract['source_lineage']['new_cwd_emit_sha256']==sha(author.CWD_EMIT)
    assert author.CWD_EMIT.count(b'"function":"nfat_write_word"')==18
    assert contract['shape']['blocks']<1536 and contract['shape']['operation_and_terminator_lines']<8192
    assert len(source)<1048576
    assert set(re.findall(rb'"function":"([^"]+)"',source)) <= {name.encode() for name in functions}
    assert all(name==EXPORT or name.startswith('nfat_') for name in functions)
    assert not any(token in source for token in
                   (b'import ',b'x86.',b'privilege',b'atomic',b'borrow.',b'buffer.copy(',b'buffer.fill('))
    assert source.count(b'buffer.store(')==2
    assert all(b'buffer.store(' not in body for name,body in functions.items()
               if name not in ('nfat_emit','nfat_write_word'))
    # Capture and the modified resolver retain the three original selector calls.
    capture=functions['nfat_path_capture_name'];resolve=functions['nfat_path_resolve']
    assert capture.count(b'"function":"nfat_path_request_at"')==1
    assert resolve.count(b'"function":"nfat_path_request_at"')==2
    assert contract['source_lineage']['retained_helper_count']==22
    assert len(contract['source_lineage']['retained_helpers'])==22
    assert 'pst_path_resolve' not in contract['source_lineage']['retained_helpers']
    assert contract['source_lineage']['modified_helper_count']==1
    assert set(contract['source_lineage']['modified_helpers'])=={'pst_path_resolve'}
    assert contract['source_lineage']['modified_helpers']['pst_path_resolve']['functional_semantics_changed']
    root_increment=contract['source_lineage']['root_path_increment']
    before_root=author.undo_root_path_delta(source)
    assert sha(before_root)==author.ROOT_PATH_BASE_SOURCE_SHA256==root_increment['base_source_sha256']
    assert sha(author.functions(before_root)['nfat_path_resolve'])==author.ROOT_PATH_BASE_RESOLVER_SHA256
    assert author.apply_root_path_delta(before_root)==source
    assert root_increment['unchanged_function_count']==26 and root_increment['added_functions']==0
    assert root_increment['inverse_order']==['root-path','resident-cwd','leading-slashes']
    assert root_increment['complete_inverse_restores_base']
    assert contract['linux_reference']['commit']==author.LINUX_COMMIT
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(AUTHOR),contract=contract,
        complete_recomposition_byte_identical=True,
        retained_builder=retained_builder_binding(),parent_path_stat_binding=parent.binding(),
        original_fstat_binding=fstat.binding(),original_open_binding=opened.binding())


def closure(paths):
    assert len(paths)==1
    records=view_support.abi_records(Path(paths[0]));assert len(records)==1
    row=records[0]
    assert row['kind']==2 and row['name']==EXPORT and row['parameters']==[6,7,6]
    assert row['result']==1 and row['effects']==14 and row['register_words']==6
    assert row['calls']==0 and row['contract']==1
    raw=Path(paths[0]).read_bytes();obj=object_support.elf(raw)
    assert obj['sections']['.rela.text']['size']==0
    return dict(exports=[EXPORT],imports=[],closed=True,contract=1,register_words=6)


def linked_binding(raw,linked):
    original=object_support.elf(raw);final=object_support.elf(Path(linked).read_bytes())
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert original['sections']['.rela.text']['size']==0
    exports={name:row for name,row in original['symbols'].items() if row['info']==18 and row['section']==1}
    assert set(exports)=={EXPORT}
    base=final['symbols'][EXPORT]['value']-exports[EXPORT]['value']
    text=original['sections']['.text']['data'];target=final['sections']['.text']
    start=base-target['address'];assert start>=0
    assert target['data'][start:start+len(text)]==text
    return dict(object_sha256=sha(raw),original_text_sha256=sha(text),linked_text_sha256=sha(text),
        only_declared_rel32_changed=True,relocations=[])


def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    built=dict(schema='heptakernel.native-vfs-newfstatat-build.v1',status='COMPILING',output=str(output),
        runtime_qualified=False,actual_runtime_graph=False,newfstatat_native_entries=0,
        privileged_executions=0,physical_memory_access=False,full_linux_acceptance='HOLD')
    try:
        built['binding']=binding()
        built['source_inputs']={str(path):identity(path) for path in source_paths()}
        core=Path(args.core_compiler).resolve()
        compiler=Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2'
        built['toolchains']=dict(views=views.validate_compiler(compiler.parent))
        lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core.read_bytes())==lock['compiler_sha256']
        built['compiler_identities']=dict(core=identity(core),views=identity(compiler))
        built['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('ld','nm')}
        objects=output/'objects';objects.mkdir()
        row=native.strict.compile_twice(compiler,objects,'newfstatat',SOURCE.read_bytes())
        row.update(original_source=identity(SOURCE),source=identity(objects/'newfstatat.hepta'),
            complete_source_unchanged=True,
            compile_outputs=[identity(objects/f'newfstatat.compile-{i}.stdout') for i in range(2)])
        built['objects']=dict(newfstatat=row)
        paths=[row['path']];hashes=[row['object_sha256']]
        admission=output/'admission';admission.mkdir()
        admitted=native.admit_and_link(core,admission,list(map(Path,paths)),
                                       exported=EXPORT,expected_object_sha256=hashes)
        built['graph']=dict(object_paths=paths,object_sha256=hashes,**admitted)
        built['closure']=closure(paths)
        built['gate_files']={name:identity(admission/name) for name in
                             ('bundle.bin','gate-output.bin','gate-workspace.bin')}
        built['shared_library']=identity(admitted['linked']['path'])
        built['linked_object_binding']=linked_binding(Path(row['path']).read_bytes(),admitted['linked']['path'])
        for name,item in built['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            data=Path(name).read_bytes();assert sha(data)==item['sha256'];target.write_bytes(data)
        verify(built)
        built.update(status='COMPILED',native_prelink_pass=True,complete_native_text_bound=True,
                     every_source_and_tool_reread=True,closed_ordinary_component=True)
    except BaseException as error:
        built.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',built)
    return built


def verify(built):
    assert built['schema']=='heptakernel.native-vfs-newfstatat-build.v1'
    assert built['status'] in ('COMPILING','COMPILED')
    assert built['binding']==binding()
    assert set(built['source_inputs'])==set(map(str,source_paths()))
    for group in ('source_inputs','compiler_identities','tools'):
        for item in built[group].values():
            assert identity(item['path'])==item
    core_lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert built['compiler_identities']['core']['sha256']==core_lock['compiler_sha256']
    compiler=Path(built['compiler_identities']['views']['path'])
    assert views.validate_compiler(compiler.parent)==built['toolchains']['views']
    row=built['objects']['newfstatat'];assert set(built['objects'])=={'newfstatat'}
    assert row['compiler_sha256']==built['compiler_identities']['views']['sha256']
    assert row['original_source']==identity(SOURCE)
    assert row['source_sha256']==sha(SOURCE.read_bytes())
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    text=object_support.elf(raw)['sections']['.text']['data']
    assert (len(text),sha(text))==(row['text_bytes'],row['text_sha256'])
    assert view_support.abi_records(Path(row['path']))==row['abi']
    for item in row['compile_outputs']:
        assert identity(item['path'])==item and Path(item['path']).read_bytes()==raw
    graph=built['graph'];gate=graph['prelink']
    assert graph['object_paths']==[row['path']] and graph['object_sha256']==[row['object_sha256']]
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    assert closure(graph['object_paths'])==built['closure']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        item=built['gate_files'][name]
        assert identity(item['path'])==item and item['sha256']==gate[field]
    assert identity(built['shared_library']['path'])==built['shared_library']
    assert built['shared_library']['path']==graph['linked']['path']
    assert built['shared_library']['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['complete_loaded_text_unchanged']
    assert graph['linked']['native_observations']==[]
    assert linked_binding(raw,built['shared_library']['path'])==built['linked_object_binding']
    assert graph['linked']['bindings']==[built['linked_object_binding']]
    for name,item in built['source_inputs'].items():
        assert sha((Path(built['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==item['sha256']
    assert not built['runtime_qualified'] and not built['actual_runtime_graph']
    assert not built['physical_memory_access']
    assert built['newfstatat_native_entries']==built['privileged_executions']==0
    return built


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=build(args.output,args)
    print(json.dumps(dict(status=built['status'],report=str(Path(built['output'])/'report.json'),
        objects=1,records=1,relocations=0,newfstatat_native_entries=0)))


if __name__=='__main__':
    main()
