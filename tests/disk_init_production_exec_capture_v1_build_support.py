#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile owned exec-vector capture and bind its unchanged real providers."""
from __future__ import annotations
import argparse,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Capture binding requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_production_exec_capture_v1 as author
import author_disk_init_vm_frame as text_author
import author_disk_init_usercopy_frame as block_author
import bootstrap_hia_user_views as bootstrap
import userviews_contract as contract
import disk_init_usercopy_plan_build_support as planner
import disk_init_usercopy_transfer_build_support as transfer
import disk_init_usercopy_runtime_build_support as retained
from hia_link_views_support import abi_records
SCHEMA='heptakernel.disk-init-production-exec-capture-build.v1'
EXPORT=author.EXPORT
IMPORTS={'native_disk_init_usercopy_plan':([6,6,7],1,14,1),
         'native_disk_init_usercopy':([6,6,7],1,30,1)}
EXPORTS={EXPORT:([6,6,7],1,30,0)}
PROVIDER_HASHES={
 'native_disk_init_anon_ownership':'481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b',
 'native_disk_init_usercopy_plan':'f71b7bbd487faae59d0c1b24b76a710ee7b0a4108daab377f6dd6de972b55a9e',
 'native_disk_init_usercopy':'27a516ee19e789752b2c3b2ed38c2befe218c3eeebb1a9e5c9ecc9a1ea3d9d92'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity,write_json=retained.identity,retained.write_json

def source_paths():
    return sorted(set(planner.source_paths())|set(transfer.source_paths())|
        {author.SOURCE,author.ABI,Path(author.__file__).resolve(),Path(__file__).resolve(),
         Path(text_author.__file__).resolve(),Path(block_author.__file__).resolve(),
         Path(bootstrap.__file__).resolve(),Path(contract.__file__).resolve(),Path(retained.__file__).resolve()})

def source_binding():
    checked=author.check();source,abi=author.compose()
    assert abi['syscall']['normalization_mask']==0xffffffff
    assert abi['user_pointers']['full_width_bits']==64 and abi['capture']['source_window_not_relabelled']
    assert abi['capture']['empty_vectors_still_require_owner_and_transfer_admission']
    assert abi['consumer']['request_bytes']==13184
    assert not abi['scope']['live_commit'] and not abi['scope']['runtime_qualified']
    return dict(source=identity(author.SOURCE),abi=identity(author.ABI),
                author=identity(author.__file__),authored=checked,contract=abi)

def report_with_schema(value,schema):
    matches={}
    def walk(item):
        if isinstance(item,dict):
            if item.get('schema')==schema:
                old=matches.setdefault(item['output'],item);assert old==item;return
            for child in item.values():walk(child)
        elif isinstance(item,list):
            for child in item:walk(child)
    walk(value);assert len(matches)==1,(schema,list(matches))
    return next(iter(matches.values()))

def providers(runtime_report):
    path=Path(runtime_report).resolve();runtime=json.loads(path.read_bytes())
    assert runtime['status']=='BUILT' and len(runtime['native']['object_paths'])==101
    native=runtime['native'];ordinary=report_with_schema(native,'heptakernel.disk-init-usercopy-plan-build.v1')
    privileged=native['usercopy_transfer'];planner.verify(ordinary);transfer.verify(privileged);found={}
    for name,digest in zip(native['object_paths'],native['object_sha256'],strict=True):
        raw=Path(name).read_bytes();assert sha(raw)==digest
        exports=retained._object_exports(raw);selected=exports & PROVIDER_HASHES.keys()
        if selected:
            assert len(selected)==len(exports)==1
            symbol=selected.pop();assert symbol not in found and digest==PROVIDER_HASHES[symbol]
            found[symbol]=dict(path=name,sha256=digest,bytes=len(raw),export=symbol)
    assert set(found)==set(PROVIDER_HASHES)
    assert {r['sha256'] for r in found.values()}==set(ordinary['graph']['object_sha256'])|set(privileged['object_sha256'])
    return dict(runtime_report=identity(path),ordinary_report=ordinary,privileged_report=privileged,
                objects=found,baseline_object_count=101,baseline_guest_execution_repeated=False,
                original_provider_gate_rerun=False,original_saved_provider_checks_repeated=True)

def compile_caller(output,compiler):
    output.mkdir(parents=True,exist_ok=False);source=author.SOURCE.read_bytes()
    copied=output/'capture.hepta';copied.write_bytes(source);runs=[];observations=[]
    for index in range(2):
        p=subprocess.run([str(compiler)],input=source,capture_output=True,env={'PATH':''},timeout=90)
        row=dict(argv=[str(compiler)],environment={'PATH':''},exit_code=p.returncode)
        for stream in ('stdout','stderr'):
            path=output/f'compile-{index}.{stream}';path.write_bytes(getattr(p,stream));row[stream]=identity(path)
        observations.append(row)
        assert p.returncode==0 and p.stdout.startswith(b'\x7fELF'),row
        runs.append(p.stdout)
    assert runs[0]==runs[1]
    observed=contract.inspect_object(runs[0],imports=IMPORTS,exports=EXPORTS)
    assert len(observed['records'])==3 and len(observed['relocations'])==2
    obj=output/'capture.o';obj.write_bytes(runs[0])
    return dict(object=identity(obj),source=identity(copied),original_source=identity(author.SOURCE),
                compiler=identity(compiler),compile_observations=observations,identical_compiles=2,
                contract=observed,actual_entry_calls=0)

def linked_bindings(paths,linked):
    payloads=[Path(path).read_bytes() for path in paths]
    final=retained.object_elf(Path(linked).read_bytes())
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    all_exports={};parsed=[]
    for raw in payloads:
        obj=retained.object_elf(raw);parsed.append(obj)
        exports={n:r for n,r in obj['symbols'].items() if r['info']==18 and r['section']==obj['sections']['.text']['index']}
        assert exports and not all_exports.keys() & exports.keys()
        all_exports.update({n:sha(raw) for n in exports})
    rows=[]
    for raw,obj in zip(payloads,parsed,strict=True):
        exports={n:r for n,r in obj['symbols'].items() if r['info']==18 and r['section']==obj['sections']['.text']['index']}
        bases={final['symbols'][n]['value']-r['value'] for n,r in exports.items()}
        assert len(bases)==1
        base=bases.pop();expected=bytearray(obj['sections']['.text']['data']);calls=[]
        rel=obj['sections'].get('.rela.text',{}).get('data',b'');assert len(rel)%24==0
        for offset,info,addend in struct.iter_unpack('<QQq',rel):
            assert info & 0xffffffff==4 and addend==-4 and 1<=offset<=len(expected)-4
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            symbol=obj['records'][info>>32]['name'];assert symbol in all_exports
            target=final['symbols'][symbol]['value'];displacement=target+addend-(base+offset)
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=symbol,target_address=target,
                              provider_sha256=all_exports[symbol],displacement=displacement))
        text=final['sections']['.text'];start=base-text['address']
        assert start>=0 and text['data'][start:start+len(expected)]==expected
        rows.append(dict(object_sha256=sha(raw),base=base,bytes=len(expected),exports=sorted(exports),
                         input_text_sha256=sha(obj['sections']['.text']['data']),
                         linked_text_sha256=sha(bytes(expected)),rel32=calls))
    metadata={}
    for section in ('.hia.uabi','.hia.abi'):
        expected=b''.join(obj['sections'].get(section,{}).get('data',b'') for obj in parsed)
        assert final['sections'][section]['data']==expected
        metadata[section]=dict(bytes=len(expected),sha256=sha(expected))
    return dict(objects=rows,metadata=metadata,closed_exports=sorted(all_exports),
                all_text_bytes_compared=True,all_native_rel32_targets_bound=True)

def link_real(output,caller,old):
    output.mkdir()
    paths=[caller['object']['path']]+[old['objects'][name]['path'] for name in PROVIDER_HASHES]
    hashes=[sha(Path(path).read_bytes()) for path in paths]
    ld=Path(shutil.which('ld')).resolve();linked=output/'capture-real.so'
    with retained.sealed_objects(paths,hashes) as sealed:
        assert sealed['sha256']==hashes
        argv=[str(ld),'-shared','-Bsymbolic','--no-undefined','-z','noexecstack','-o',str(linked),*map(str,sealed['paths'])]
        p=subprocess.run(argv,capture_output=True,pass_fds=sealed['descriptors'],timeout=90);streams={}
        for stream in ('stdout','stderr'):
            path=output/('link.'+stream);path.write_bytes(getattr(p,stream));streams[stream]=identity(path)
        assert p.returncode==0,(p.returncode,p.stderr)
        retained.verify_originals(paths,sealed['payloads'])
        sealed_claim=dict(object_sha256=hashes,seals=sealed['seals'],
                          immutable_memfd_link_inputs=True,complete_input_readback=True)
    records=[row for name in ('native_disk_init_anon_ownership','native_disk_init_usercopy_plan')
             for row in abi_records(Path(old['objects'][name]['path']))]
    ordinary=contract.bind_ordinary_providers(caller['contract'],records)
    assert len(ordinary)==1 and ordinary[0]['name']=='native_disk_init_usercopy_plan'
    return dict(object_paths=paths,object_sha256=hashes,linker=identity(ld),argv=argv,
                exit_code=p.returncode,streams=streams,sealed_inputs=sealed_claim,
                shared_library=identity(linked),binding=linked_bindings(paths,linked),
                ordinary_import_binding=ordinary,
                privileged_transfer_binding=old['privileged_report']['binding']['contract'],
                mixed_profile_native_prelink_gate=False,actual_entry_calls=0)

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
                default_runtime_adopted=False,guest_executions=0,privileged_success_calls=0,
                full_linux_acceptance='HOLD')
    try:
        report['source_binding']=source_binding()
        directory=Path(args.user_views_compiler_dir).resolve()
        report['compiler_qualification']=bootstrap.validate_compiler(directory)
        report['compiler']=identity(directory/'compiler-rebuilt-2')
        report['retained_providers']=providers(args.runtime_report)
        report['source_inputs']={str(path):identity(path) for path in source_paths()}
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/Path(name).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            raw=Path(name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['caller']=compile_caller(output/'caller',Path(report['compiler']['path']))
        report['production_graph']=link_real(output/'production',report['caller'],report['retained_providers'])
        report['status']='LINKED';verify(report);report['complete_saved_binding_verified']=True
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        write_json(output/'report.json',report)
    return report

def verify(report):
    assert report['schema']==SCHEMA and report['status']=='LINKED'
    assert report['source_binding']==source_binding()
    assert report['compiler']==identity(report['compiler']['path'])
    assert report['compiler_qualification']==bootstrap.validate_compiler(Path(report['compiler']['path']).parent)
    assert report['retained_providers']==providers(report['retained_providers']['runtime_report']['path'])
    assert set(report['source_inputs'])==set(map(str,source_paths()))
    for name,row in report['source_inputs'].items():
        assert identity(name)==row
        assert sha((Path(report['output'])/'inputs'/Path(name).relative_to(ROOT)).read_bytes())==row['sha256']
    caller=report['caller'];raw=Path(caller['object']['path']).read_bytes()
    for receipt in (caller['object'],caller['source'],caller['original_source'],caller['compiler']):
        assert identity(receipt['path'])==receipt
    assert caller['original_source']==identity(author.SOURCE)
    assert Path(caller['source']['path']).read_bytes()==author.SOURCE.read_bytes()
    assert caller['identical_compiles']==len(caller['compile_observations'])==2
    assert caller['contract']==contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    for call in caller['compile_observations']:
        assert call['exit_code']==0 and call['argv']==[report['compiler']['path']] and call['environment']=={'PATH':''}
        for stream in ('stdout','stderr'):
            assert identity(call[stream]['path'])==call[stream]
        assert Path(call['stdout']['path']).read_bytes()==raw
    graph=report['production_graph']
    paths=[caller['object']['path']]+[report['retained_providers']['objects'][name]['path'] for name in PROVIDER_HASHES]
    assert graph['object_paths']==paths
    assert graph['object_sha256']==[sha(Path(path).read_bytes()) for path in paths]
    assert graph['sealed_inputs']['object_sha256']==graph['object_sha256']
    assert graph['sealed_inputs']['immutable_memfd_link_inputs'] and graph['sealed_inputs']['complete_input_readback']
    for receipt in (graph['shared_library'],graph['linker'],*graph['streams'].values()):
        assert identity(receipt['path'])==receipt
    assert graph['exit_code']==0 and graph['binding']==linked_bindings(paths,graph['shared_library']['path'])
    assert len(graph['binding']['objects'])==4 and sum(len(row['rel32']) for row in graph['binding']['objects'])==3
    assert not graph['mixed_profile_native_prelink_gate']
    assert caller['actual_entry_calls']==graph['actual_entry_calls']==0
    assert report['guest_executions']==report['privileged_success_calls']==0
    assert not report['runtime_qualified'] and not report['default_runtime_adopted']
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-views-compiler-dir',type=Path)
    parser.add_argument('--runtime-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args()
    if args.verify_report:
        verify(json.loads(args.verify_report.read_bytes()))
        print(json.dumps(dict(status='PASS',mode='saved-static-binding',new_entry_calls=0)))
    else:
        assert args.user_views_compiler_dir and args.runtime_report and args.output
        report=build(args.output,args)
        print(json.dumps(dict(status=report['status'],objects=4,caller_records=3,rel32=3,
                              report=str(Path(args.output)/'report.json'),guest_executions=0,runtime_qualified=False),
                         sort_keys=True))
if __name__=='__main__':
    main()
