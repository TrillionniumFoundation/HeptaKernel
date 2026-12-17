#!/usr/bin/env python3
"""Actual boot control functions on the sealed original 96-object relink."""
from pathlib import Path
from collections import Counter
import copy,json,hashlib,sys
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work96')
BASE=ROOT.parent/'runtime-audit96'
BOOT=ROOT.parent/'paging96-boot-unit-01'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_disk_init_paging_activate_runtime_binding as paging
import test_disk_init_activation_start_runtime_binding as activation
OUT=BASE/'actual-boot-controls-01'
OUT.mkdir(parents=True,exist_ok=False)
report=dict(schema='heptakernel.paging96-actual-boot-control-functions.v1',status='FAIL',
 full_runtime_gate_executed=False,full_source_native_build_executed=False,
 custody_fixtures_structural_only=True,native_executions=0,guest_executions=0,privileged_host_executions=0)
try:
 root=json.loads((BOOT/'report.json').read_bytes())
 assert root['status']=='PASS' and not root['full_runtime_qualified'] and not root['full_source_native_build_executed']
 physical=root['physical_binding'];symbols=physical['symbols']
 loads=physical['allocated_load_segments'];roots=physical['resident_roots']
 paths=[BOOT/'guest.elf',BOOT/'guest32.elf'];images=[paging.runtime.elf(p.read_bytes()) for p in paths]
 built=json.loads((BASE/'inputs/structural-built96.json').read_bytes())
 previous=json.loads((BASE/'inputs/structural-previous95.json').read_bytes())
 before94=json.loads((BASE/'inputs/structural-previous94.json').read_bytes())
 inventory=paging.owner.metadata_inventory(built)
 paging_binding=paging.boundary_binding(*paths,symbols)
 assert paging_binding==root['native_paging_activate_binding']
 paging_views=paging.runtime.paging_activate_physical_views(symbols,loads,roots)
 assert paging_views==physical['native_paging_activate_containment']
 paging_texts=[paging.owner.paging_activate_text_binding(built,p) for p in images]
 assert paging_texts[0]==paging_texts[1]
 paging_graph=paging.native_paging_graph(root['boot_stack_proof'],symbols,paging_texts[0])
 activation_binding=activation.boundary_binding(*paths,symbols)
 assert activation_binding==root['native_activation_start_binding']
 activation_views=activation.runtime.activation_start_physical_views(symbols,loads,roots)
 assert activation_views==physical['native_activation_start_containment']
 activation_texts=[activation.owner.activation_start_text_binding(previous,p,bootcall_inventory=inventory) for p in images]
 assert activation_texts[0]==activation_texts[1]
 activation_graph=activation.native_activation_graph(root['boot_stack_proof'],symbols,activation_texts[0])
 calls=paging.runtime.call_binding(*paths,symbols);assert calls==root['native_call_binding'] and len(calls)==29
 assert Counter(row['target_symbol'] for row in calls.values())==Counter(paging.runtime.CALLS.values())
 before94=copy.deepcopy(before94);before94.update(schema=activation.owner.base.SCHEMA,status='COMPILED')
 previous=copy.deepcopy(previous);previous.update(schema=activation.owner.SCHEMA,status='COMPILED',
   output=str(OUT/'fixture95'),activation_start_predecessor_storage='sha256-bound-json-report')
 p94=OUT/'fixture95/stop-start-runtime/report.json';p94.parent.mkdir(parents=True,exist_ok=False)
 p94.write_text(json.dumps(before94,indent=2,sort_keys=True)+'\n')
 previous['preserved_stop_start_runtime_report']=activation.owner.identity(p94)
 assert activation.owner.read_preserved_runtime(previous)==before94
 built=copy.deepcopy(built);built.update(output=str(OUT/'fixture96'),paging_activate_predecessor_storage='sha256-bound-json-report')
 p95=OUT/'fixture96/activation-start-runtime/report.json';p95.parent.mkdir(parents=True,exist_ok=False)
 p95.write_text(json.dumps(previous,indent=2,sort_keys=True)+'\n')
 built['preserved_activation_start_runtime_report']=paging.owner.identity(p95)
 assert paging.owner.read_preserved_runtime(built)==previous
 p_out=OUT/'paging-controls';p_out.mkdir();p_controls=[]
 paging.predecessor_controls(built,previous,p_out,p_controls)
 paging.instruction_controls(paths,images,symbols,p_out,p_controls)
 paging.symbol_controls(paths,symbols,p_controls)
 paging.physical_controls(symbols,loads,roots,p_out,p_controls)
 assert len(p_controls)==len({r['name'] for r in p_controls})==109
 a_out=OUT/'activation-compat-controls';a_out.mkdir();a_controls=[]
 activation.predecessor_controls(previous,before94,a_out,a_controls)
 activation.instruction_controls(paths,images,symbols,a_out,a_controls)
 activation.symbol_controls(paths,symbols,a_controls)
 activation.physical_controls(symbols,loads,roots,a_out,a_controls)
 assert len(a_controls)==len({r['name'] for r in a_controls})==87
 p_metadata=json.loads((BASE/'metadata-unit-01/paging-controls/report.json').read_bytes())['controls']
 a_metadata=json.loads((BASE/'metadata-unit-01/activation-compat-controls/report.json').read_bytes())['controls']
 assert len(p_metadata+p_controls)==len({r['name'] for r in p_metadata+p_controls})==161
 assert len(a_metadata+a_controls)==len({r['name'] for r in a_metadata+a_controls})==151
 (p_out/'report.json').write_text(json.dumps(dict(status='PASS',rejected_controls=109,controls=p_controls,
    complete_gate_control_functions=161,full_runtime_gate_executed=False),indent=2,sort_keys=True)+'\n')
 (a_out/'report.json').write_text(json.dumps(dict(status='PASS',rejected_controls=87,controls=a_controls,
    complete_gate_control_functions=151,preserved_control_count=True,full_runtime_gate_executed=False),indent=2,sort_keys=True)+'\n')
 report.update(status='PASS',paging_runtime_rejected_controls=109,paging_total_control_functions=161,
  preserved_activation_runtime_rejected_controls=87,preserved_activation_total_control_functions=151,
  actual_native_call_sites=29,paging_binding=paging_binding,paging_physical=paging_views,native_paging_graph=paging_graph,
  activation_binding=activation_binding,activation_physical=activation_views,native_activation_graph=activation_graph,
  root_relink_report=paging.owner.identity(BOOT/'report.json'),images=[paging.owner.identity(p) for p in paths],
  root_source_files=root['source_files'],
  production_test_sources={str(Path(module.__file__)):paging.owner.identity(module.__file__) for module in (paging,activation)},
  stack_summary={name:{key:root[name][key] for key in ('native_regions','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
   for name in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof')})
except BaseException as error:
 report['error']=repr(error);raise
finally:(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','paging_runtime_rejected_controls','paging_total_control_functions',
 'preserved_activation_runtime_rejected_controls','preserved_activation_total_control_functions','native_executions','guest_executions')}))
