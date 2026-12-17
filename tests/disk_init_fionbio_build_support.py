#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the isolated FIONBIO contract-four component.

This produces a relocatable HIA object. No privileged operation, physical
user-memory access, runtime image or guest is executed by this builder.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('FIONBIO component binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_fionbio as author

SOURCE,ABI=author.SOURCE,author.ABI
EXPORTS={
    'native_disk_init_fionbio_frame':([7,7,7],3,30,0),
    'native_disk_init_fionbio_preflight':([6,7],1,10,0),
    'native_disk_init_fionbio_commit':([6,7,1,3],1,14,0),
}
IMPORTS={
    'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
    'native_disk_init_usercopy':([6,6,7],1,30,1),
}
REFERENCE=ROOT/'tests/linux_reference/fionbio_locked'
BASE='4b95e1d0c83c5f56b354b31bd09b1ad672deb6be'
LINUX='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    path=Path(path);temporary=path.with_suffix(path.suffix+'.new')
    temporary.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
    temporary.replace(path)


def _modules():
    import bootstrap_hia_user_views as compiler_support
    import userviews_contract as contract
    return compiler_support,contract


def source_paths():
    compiler_support,contract=_modules()
    paths={SOURCE,ABI,Path(__file__).resolve(),Path(author.__file__).resolve(),
        ROOT/'docs/native-disk-init-fionbio.md',
        ROOT/'src/disk_init_nonblock.hepta',
        ROOT/'compatibility/disk-init-nonblock-abi.json',
        ROOT/'src/disk_init_usercopy_plan.hepta',
        ROOT/'compatibility/disk-init-usercopy-plan-abi.json',
        ROOT/'src/disk_init_usercopy_transfer.hepta',
        ROOT/'compatibility/disk-init-usercopy-transfer-abi.json',
        Path(compiler_support.__file__).resolve(),Path(contract.__file__).resolve(),
        compiler_support.LOCK,REFERENCE/'identity.json'}
    paths.update(ROOT/author.RETAINED[key]['path'] for key in ('adapter','graph'))
    locked=json.loads((REFERENCE/'identity.json').read_bytes())
    paths.update(REFERENCE/row['path'] for row in locked['files'])
    paths.update(compiler_support.input_paths())
    return sorted(paths)


def source_binding():
    raw=SOURCE.read_bytes();abi=json.loads(ABI.read_bytes())
    assert raw==author.compose()
    assert author.git_blob(raw)==abi['source_git_blob']
    assert abi['schema']=='heptakernel.disk-init-fionbio-abi.v1'
    assert abi['base_commit']==BASE and abi['linux_commit']==LINUX
    assert abi['source']==str(SOURCE.relative_to(ROOT))
    assert abi['profile']=='hepta.hia.program.userviews.v1'
    assert abi['metadata']==dict(section='.hia.uabi',magic='HIAUVW01',contract=4)
    assert set(abi['exports'])==set(EXPORTS) and set(abi['imports'])==set(IMPORTS)
    for name,(parameters,result,effects,calls) in EXPORTS.items():
        row=abi['exports'][name]
        assert (row['parameter_types'],row['result_type'],row['effect_mask'])==(parameters,result,effects)
        assert row['machine_argument_words']==sum(2 if p in (6,7) else 1 for p in parameters)
        assert calls==0
    for name,(parameters,result,effects,calls) in IMPORTS.items():
        row=abi['imports'][name]
        assert (row['parameters'],row['result'],row['effects'],row['call_sites'])==(parameters,result,effects,calls)
        assert raw.count(('"function":"'+name+'"').encode())==calls
    assert abi['imports']['native_disk_init_usercopy_plan']['provider_contract']==1
    assert abi['imports']['native_disk_init_usercopy']['existing_exact_privileged_allowlist_member']
    assert (abi['object_count'],abi['abi_records'],abi['external_rel32_calls'])==(1,5,2)
    assert not abi['ordinary_contract1_promotion']
    assert (abi['syscall'],abi['ioctl_command'],abi['argument_bytes'])==(16,0x5421,4)
    assert abi['fd_and_command_low32'] and abi['user_pointer_full64']
    frame=abi['frame']
    assert frame['exact_root_bytes']==[160,8192,122880]
    assert frame['return_domain']==[0,1,2,3,4,5,6,17,0xffffffa1]
    assert frame['private_decline']==0xffffffa1 and frame['private_decline_signed']==-95
    assert frame['terminal_status16_and18_never_returned']
    assert frame['legacy_range']==[0x600000,0x602000] and frame['legacy_last_full_int_address']==0x601ffc
    assert (frame['owned_plan_direction'],frame['owned_exact_transfer_bytes_before_commit'])==(0,4)
    assert frame['stage']==[66016,4096] and frame['stage_data_used']==[66016,4]
    assert frame['plan_request']==[79448,64] and frame['plan']==[79512,192]
    assert frame['saved_context']==[79136,128] and frame['adapter_request']==[79264,16]
    assert (frame['result_raw_offset'],frame['result_context_offset'])==(112,79272)
    assert (frame['shape_refusal'],frame['stopped_process_refusal'])==(1,17)
    assert frame['original_adapter_statuses']==[0,1,2,3,4,5,6]
    assert frame['propagated_planner_refusals']==[-22,-5,-14]
    assert frame['propagated_transfer_refusals']==[-22,-5,-16]
    assert (frame['short_plan_or_copy_errno'],frame['unexpected_positive_transfer_errno'])==(-14,-5)
    for field in ('nonselected_raw_user_context_bytes_unchanged','nonselected_calls_no_provider',
        'selector_before_process_or_adapter_writes','linux_result_published_by_original_adapter',
        'all_other_raw_register_bytes_unchanged','owned_complete_plan_required_before_transfer',
        'only_one_imported_planner_and_one_imported_transfer_call_site',
        'no_new_hardware_operation','no_pointer_to_view_conversion'):
        assert frame[field]
    preflight=abi['preflight']
    assert preflight['exact_root_bytes']==[160,122880] and preflight['no_writes'] and preflight['no_user_memory_read']
    assert preflight['errors']==dict(shape=-22,private_unselected=-95,bad_fd=-9,invalid_state=-5)
    commit=abi['commit']
    assert (commit['persistent_sidecar_offset'],commit['persistent_rows'],commit['persistent_stride'])==(119040,8,8)
    assert commit['nonblock_bit']==2048 and commit['canonical_state_readonly']==[70112,9024]
    assert commit['preserves_nonblock_transaction']==[119104,96]
    assert commit['expected_object_mismatch_errno']==-5 and commit['success']==0
    for field in ('revalidates_preflight','requires_same_expected_object','zero_to_zero','nonzero_to_2048',
        'preserves_canonical_epoch','preserves_fd_cloexec','preserves_access_append_cursor_and_file_bytes',
        'preserves_all_other_sidecar_rows','all_refusals_before_state_write'):
        assert commit[field]
    assert abi['retained_functions']==author.RETAINED
    assert abi['qualification']==dict(native_compiled=False,host_component_qualified=False,
        privileged_host_execution=False,guest_executions=0,runtime_qualified=False,
        default_runtime_replaced=False,full_linux_acceptance='HOLD')
    functions=author.functions(raw.decode());assert len(functions)==21
    assert not any(word in raw for word in (b'x86.',b'buffer.address',b'borrow.address'))
    locked=json.loads((REFERENCE/'identity.json').read_bytes())
    assert locked['commit']==LINUX
    for row in locked['files']:
        path=REFERENCE/row['path'];data=path.read_bytes()
        assert author.git_blob(data)==row['git_blob_sha1'] and len(data)==row['bytes']
        if 'sha256' in row:assert sha(data)==row['sha256']
    return dict(source=identity(SOURCE),source_git_blob=author.git_blob(raw),abi=identity(ABI),
        contract=abi,exact_recomposition=True,retained_helpers_byte_identical=True,
        attribute_counts=author.validate_attributes(raw.decode()),
        source_function_count=21,linux_reference=identity(REFERENCE/'identity.json'),
        linux_sources={row['path']:identity(REFERENCE/row['path']) for row in locked['files']})


def compile_source(output,compiler):
    _,contract=_modules()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    compiler=Path(compiler).resolve();source=SOURCE.read_bytes()
    copied=output/'fionbio.hepta';copied.write_bytes(source)
    runs=[];commands=[];outputs={}
    for index in range(2):
        record=dict(argv=[str(compiler)],environment={'PATH':''},stdin=identity(copied))
        started=time.monotonic()
        try:
            process=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=90)
            streams=dict(stdout=process.stdout,stderr=process.stderr)
            record['returncode']=process.returncode
        except subprocess.TimeoutExpired as error:
            streams=dict(stdout=error.stdout or b'',stderr=error.stderr or b'')
            record.update(returncode=None,error=repr(error))
        record['duration_seconds']=time.monotonic()-started
        for name,raw in streams.items():
            path=output/f'compile-{index}.{name}';path.write_bytes(raw)
            outputs[path.name]=identity(path);record[name]=identity(path)
        commands.append(record);write_json(output/'commands.json',commands)
        assert record['returncode']==0 and streams['stdout'].startswith(b'\x7fELF'), record
        runs.append(streams['stdout'])
    assert runs[0]==runs[1]
    path=output/'fionbio.o';path.write_bytes(runs[0])
    observed=contract.inspect_object(runs[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==5 and len(observed['relocations'])==2
    return dict(path=str(path),object_sha256=sha(runs[0]),source=identity(copied),
        original_source=identity(SOURCE),source_sha256=sha(source),compiler=identity(compiler),
        identical_native_compiles=2,empty_PATH_compiles=2,commands=commands,
        commands_file=identity(output/'commands.json'),compile_outputs=outputs,contract=observed,
        text_bytes=observed['text_bytes'],text_sha256=observed['text_sha256'],
        actual_privileged_executions=0)


def build(output,args):
    compiler_support,_=_modules()
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directory=Path(args.user_views_compiler_dir).resolve();compiler=directory/'compiler-rebuilt-2'
    report=dict(schema='heptakernel.disk-init-fionbio-native-build.v1',status='FAIL',output=str(output),
        runtime_qualified=False,native_prelink_gate=False,physical_ownership_proved=False,
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        report['binding']=source_binding()
        report['compiler_qualification']=compiler_support.validate_compiler(directory)
        report['compiler']=identity(compiler)
        report['source_inputs']={str(path):identity(path) for path in source_paths()}
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT)
            target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['native']=compile_source(output/'objects',compiler)
        report.update(status='COMPILED',exports=list(EXPORTS),imports=list(IMPORTS),identical_native_compiles=2)
        verify(report);report['every_source_tool_and_object_reread']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',report)
    return report


def verify(report):
    compiler_support,contract=_modules()
    assert report['schema']=='heptakernel.disk-init-fionbio-native-build.v1' and report['status']=='COMPILED'
    assert report['binding']==source_binding()
    assert report['compiler_qualification']==compiler_support.validate_compiler(Path(report['compiler']['path']).parent)
    assert identity(report['compiler']['path'])==report['compiler']
    assert set(report['source_inputs'])=={str(path) for path in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(name)==row
        snapshot=Path(report['output'])/'inputs'/Path(name).relative_to(ROOT)
        assert sha(snapshot.read_bytes())==row['sha256']
    row=report['native'];raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256'] and row['original_source']==identity(SOURCE)
    assert identity(row['source']['path'])==row['source']
    assert Path(row['source']['path']).read_bytes()==SOURCE.read_bytes()
    assert row['source_sha256']==sha(SOURCE.read_bytes()) and row['compiler']==report['compiler']
    assert row['identical_native_compiles']==row['empty_PATH_compiles']==report['identical_native_compiles']==2
    assert row['actual_privileged_executions']==0
    assert len(row['commands'])==2 and identity(row['commands_file']['path'])==row['commands_file']
    assert json.loads(Path(row['commands_file']['path']).read_bytes())==row['commands']
    assert set(row['compile_outputs'])=={f'compile-{i}.{s}' for i in range(2) for s in ('stdout','stderr')}
    for index,command in enumerate(row['commands']):
        assert command['argv']==[report['compiler']['path']] and command['environment']=={'PATH':''}
        assert command['stdin']==row['source'] and command['returncode']==0
        for stream in ('stdout','stderr'):
            receipt=row['compile_outputs'][f'compile-{index}.{stream}']
            assert command[stream]==receipt and identity(receipt['path'])==receipt
        assert Path(command['stdout']['path']).read_bytes()==raw
    observed=contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert observed==row['contract'] and len(observed['records'])==5 and len(observed['relocations'])==2
    assert (row['text_bytes'],row['text_sha256'])==(observed['text_bytes'],observed['text_sha256'])
    assert report['exports']==list(EXPORTS) and report['imports']==list(IMPORTS)
    assert not report['runtime_qualified'] and not report['native_prelink_gate']
    assert not report['physical_ownership_proved']
    assert report['actual_privileged_calls']==report['guest_executions']==0
    assert report['full_linux_acceptance']=='HOLD'
    return report


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=build(args.output,args)
    print(json.dumps(dict(status=report['status'],report=str(args.output/'report.json'),
        object=report['native']['path'],runtime_qualified=False)))
