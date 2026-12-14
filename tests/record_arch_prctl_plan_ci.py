#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write the ordinary FS/GS-plan CI receipt after complete replay."""
import hashlib,json,os,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('CI receipt requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_arch_prctl_plan_build_support as component
import test_disk_init_arch_prctl_plan as host_test

def main():
    native_path=ROOT/'build/arch-prctl-plan-native/report.json'
    host_path=ROOT/'build/arch-prctl-plan-host/report.json'
    native=component.verify(json.loads(native_path.read_bytes()))
    host=json.loads(host_path.read_bytes())
    assert host['schema']=='heptakernel.disk-init-arch-prctl-plan-host.v1' and host['status']=='PASS'
    gate=native['graph']['prelink']
    assert tuple(gate[k] for k in ('objects','records','relocations','object_capacity','code'))==(1,2,0,24,0)
    assert host['attempted_calls']==host['ordinary_native_calls']==2780
    assert host['planner_calls']==558 and host['validator_calls']==2222
    assert host['freshness_data_controls']==1664
    assert host['categories']==dict(boundary=720,random=128,unhandled=120,shape=36,selector=48,freshness=1664,sequence=64)
    assert host['logical_root_bytes']==[16,32,160]
    assert host['native_report']==component.identity(native_path)
    assert host['standalone_stack']==native['stack']
    assert host['host_python']==component.identity(Path(sys.executable).resolve())
    host_output=Path(host['output']).resolve()
    assert host_output==(ROOT/'build/arch-prctl-plan-host').resolve()
    source_paths=host_test.source_paths()
    assert set(host['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths}
    git_sources={}
    for entry in subprocess.check_output(['git','ls-tree','-r','-z','HEAD'],cwd=ROOT).split(b'\0'):
        if not entry:continue
        header,name=entry.split(b'\t',1)
        mode,kind,oid=header.split()
        if kind==b'blob':git_sources[name.decode('utf-8')]=(mode,oid.decode('ascii'))
    for path in source_paths:
        name=str(path.relative_to(ROOT));row=host['source_inputs'][name]
        raw=path.read_bytes()
        assert component.identity(path)==row
        assert (host_output/'inputs'/name).read_bytes()==raw
        assert name in git_sources and git_sources[name][0] in (b'100644',b'100755')
        object_hash=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert object_hash==git_sources[name][1],name
    artifact_path=Path(host['artifact_manifest']['path'])
    assert artifact_path==host_output/'artifacts.json'
    assert component.identity(artifact_path)==host['artifact_manifest']
    artifact_rows=json.loads(artifact_path.read_bytes())
    expected_files={str(p.relative_to(host_output)) for p in host_output.rglob('*')
        if p.is_file() and p not in (host_output/'report.json',artifact_path)}
    assert set(artifact_rows)==expected_files
    for name,row in artifact_rows.items():
        path=(host_output/name).resolve()
        assert path.is_relative_to(host_output) and component.identity(path)==row
    replay=host_test.verify_saved(Path(host['output']))
    assert replay==host['independent_trace_readback'] and replay['native_calls_added']==0
    for key in ('complete_allocated_roots_compared','all_declared_extents_allocated',
        'all_roots_pairwise_disjoint','all_sources_tools_objects_loaded_text_and_saved_roots_reread'):
        assert host[key] is True,key
    for key in ('actual_arch_prctl_calls','hardware_register_accesses','user_pointer_dereferences',
        'privileged_host_executions','guest_executions','deliberate_memory_faults','invalid_memory_probes',
        'protected_memory_probes','machine_code_mutations','compiled_control_calls'):
        assert host[key]==0,key
    for key in ('runtime_qualified','hardware_apply_qualified','get_copyout_qualified'):
        assert host[key] is False,key
    assert host['full_linux_acceptance']=='HOLD'
    assert native['stack']['required_stack_bytes']<=native['stack']['fixed_stack_bytes']==65536
    contract=native['binding']['contract']
    assert contract['task_size_max']==0x7ffffffff000 and contract['inactive_user_gs_msr']==0xc0000102
    assert contract['get_planned_zero_requires_successful_copyout'] is True
    assert contract['authoritative_hardware_or_task_snapshot_required'] is True
    assert len(contract['primary_sources'])==7
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    assert head==os.environ['GITHUB_SHA']
    out=ROOT/'build/arch-prctl-plan-ci';out.mkdir()
    raw_status=subprocess.check_output(['git','status','--porcelain=v1','-z','--untracked-files=all'],cwd=ROOT)
    checkout_status=dict(source_commit=head,status_records=[
        entry.decode('utf-8') for entry in raw_status.split(b'\0') if entry],upstreams={})
    for role,pin in (('core','f33d8da316de8fdf27b504371f1a5310997ff548'),
                     ('kernel','565ee9bb13c06e6aaf748611747617379b76c4c2')):
        path=ROOT/'.toolchain'/('hepta-'+role)
        actual=subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip()
        checkout_status['upstreams'][role]=dict(path=str(path),expected_commit=pin,actual_commit=actual)
    component.write_json(out/'checkout-status.json',checkout_status)
    print('HEPTAKERNEL_ARCH_PRCTL_PLAN_CHECKOUT_STATUS '+json.dumps(checkout_status,sort_keys=True))
    assert not raw_status,checkout_status['status_records']
    assert all(row['actual_commit']==row['expected_commit'] for row in checkout_status['upstreams'].values())
    receipt=dict(schema='heptakernel.disk-init-arch-prctl-plan-host-ci.v1',status='PASS',
        source_commit=head,source=native['binding']['source'],contract=native['binding']['abi'],
        checkout_status=component.identity(out/'checkout-status.json'),
        tracked_host_source_blobs_reread=len(source_paths),host_artifact_files_reread=len(artifact_rows),
        host_native_report_and_standalone_stack_bound=True,strict_root_git_status_empty=True,
        workflow=component.identity(ROOT/'.github/workflows/native-hia-arch-prctl-plan.yml'),
        native_report=component.identity(native_path),host_report=component.identity(host_path),
        standalone_stack=native['stack'],native_graph={k:gate[k] for k in ('objects','records','relocations','object_capacity')},
        ordinary_native_calls=2780,planner_calls=558,validator_calls=2222,freshness_data_controls=1664,
        independent_trace_readback=replay,complete_source_tool_object_and_loaded_text_readback=True,
        actual_arch_prctl_calls=0,hardware_register_accesses=0,user_pointer_dereferences=0,
        guest_executions=0,privileged_host_executions=0,runtime_qualified=False,
        hardware_apply_qualified=False,get_copyout_qualified=False,full_linux_acceptance='HOLD')
    component.write_json(out/'report.json',receipt)
    print('HEPTAKERNEL_ARCH_PRCTL_PLAN_RECEIPT_BEGIN')
    print(json.dumps(receipt,sort_keys=True))
    print('HEPTAKERNEL_ARCH_PRCTL_PLAN_RECEIPT_END')
if __name__=='__main__':main()
