#!/usr/bin/env python3
"""Run actual activation instruction/physical primitives on root's sealed relink."""
from pathlib import Path
from collections import Counter
import json,sys,hashlib
ROOT=Path('/tmp/heptakernel-284970/activation-integration')
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_activation_start_runtime_binding as test
BASE=Path('/tmp/heptakernel-284970-activation-boot-unit-02')
OUT=Path('/tmp/heptakernel-284970-activation-audit/actual-boot-controls-01')
OUT.mkdir(parents=True,exist_ok=False)
report=dict(schema='heptakernel.activation95-actual-boot-control-functions.v1',status='FAIL',
    full_runtime_gate_executed=False,full_source_native_build_executed=False,
    native_executions=0,guest_executions=0,privileged_host_executions=0)
try:
    root=json.loads((BASE/'report.json').read_bytes())
    assert root['status']=='PASS' and not root['full_source_native_build_executed']
    physical=root['physical_binding'];symbols=physical['symbols']
    loads=physical['allocated_load_segments'];roots=physical['resident_roots']
    paths=[BASE/'guest.elf',BASE/'guest32.elf']
    images=[test.runtime.elf(p.read_bytes()) for p in paths]
    binding=test.boundary_binding(*paths,symbols)
    assert binding==root['native_activation_start_binding']
    views=test.runtime.activation_start_physical_views(symbols,loads,roots)
    assert views==physical['native_activation_start_containment']
    inputs=Path('/workspace/scratch/284970d60e09/activation95-tests/metadata-positive-01')
    layer=json.loads((inputs/'structural-built.json').read_bytes())
    texts=[test.owner.activation_start_text_binding(layer,image) for image in images]
    assert texts[0]==texts[1]
    graph=test.native_activation_graph(root['boot_stack_proof'],symbols,texts[0])
    calls=test.runtime.call_binding(*paths,symbols)
    assert len(calls)==30
    counts=Counter(row['target_symbol'] for row in calls.values())
    assert counts==Counter(test.runtime.CALLS.values()) and counts[test.owner.EXPORT]==1
    assert not {test.owner.IDT,test.owner.TSS}&set(counts)
    controls=[]
    test.instruction_controls(paths,images,symbols,OUT,controls)
    test.symbol_controls(paths,symbols,controls)
    test.physical_controls(symbols,loads,roots,OUT,controls)
    assert len(controls)==len({row['name'] for row in controls})==84
    report.update(status='PASS',rejected_controls=84,controls=controls,
        actual_native_call_sites=30,native_activation_graph=graph,
        binding=binding,physical=views,complete_original_texts=texts[0],
        production_test_sha256=hashlib.sha256(Path(test.__file__).read_bytes()).hexdigest(),
        root_relink_report=test.owner.identity(BASE/'report.json'),
        images=[test.owner.identity(p) for p in paths],
        source_files=root['source_files'],
        stack_summary={name:{key:root[name][key] for key in (
            'native_regions','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
            for name in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof')})
except BaseException as error:
    report['error']=repr(error);raise
finally:(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({key:report[key] for key in ('status','rejected_controls','native_executions','guest_executions')}))
