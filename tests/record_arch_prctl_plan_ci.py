#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write the ordinary FS/GS-plan CI receipt after complete replay."""
import json,os,subprocess,sys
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
    assert not subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)
    receipt=dict(schema='heptakernel.disk-init-arch-prctl-plan-host-ci.v1',status='PASS',
        source_commit=head,source=native['binding']['source'],contract=native['binding']['abi'],
        workflow=component.identity(ROOT/'.github/workflows/native-hia-arch-prctl-plan.yml'),
        native_report=component.identity(native_path),host_report=component.identity(host_path),
        standalone_stack=native['stack'],native_graph={k:gate[k] for k in ('objects','records','relocations','object_capacity')},
        ordinary_native_calls=2780,planner_calls=558,validator_calls=2222,freshness_data_controls=1664,
        independent_trace_readback=replay,complete_source_tool_object_and_loaded_text_readback=True,
        actual_arch_prctl_calls=0,hardware_register_accesses=0,user_pointer_dereferences=0,
        guest_executions=0,privileged_host_executions=0,runtime_qualified=False,
        hardware_apply_qualified=False,get_copyout_qualified=False,full_linux_acceptance='HOLD')
    out=ROOT/'build/arch-prctl-plan-ci';out.mkdir()
    component.write_json(out/'report.json',receipt)
    print('HEPTAKERNEL_ARCH_PRCTL_PLAN_RECEIPT_BEGIN')
    print(json.dumps(receipt,sort_keys=True))
    print('HEPTAKERNEL_ARCH_PRCTL_PLAN_RECEIPT_END')
if __name__=='__main__':main()
