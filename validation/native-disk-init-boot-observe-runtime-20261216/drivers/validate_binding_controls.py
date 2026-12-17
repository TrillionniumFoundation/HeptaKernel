#!/usr/bin/env python3
"""Static control-function replay on the original97-object actual boot relink."""
from pathlib import Path
from collections import Counter
import copy,hashlib,json,sys
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work97')
BASE=ROOT.parent/'runtime-audit97'
BOOT=ROOT.parent/'observe97-boot-unit-01'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_disk_init_boot_observe_runtime_binding as observe
import test_disk_init_paging_activate_runtime_binding as paging
import test_disk_init_activation_start_runtime_binding as activation
import disk_init_stop_start_runtime_build_support as stop
OUT=BASE/'binding-unit-01';OUT.mkdir(parents=True,exist_ok=False)
report=dict(schema='heptakernel.boot-observe97-actual-control-functions.v1',status='FAIL',
 full_runtime_gate_executed=False,full_source_native_build_executed=False,
 custody_fixtures_structural_only=True,native_executions=0,guest_executions=0,privileged_host_executions=0,
 gates={},legacy_layouts=[])
identity=observe.owner.identity
def save():
 (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
def gate_record(name,controls,directory,status):
 result=dict(status=status,rejected_controls=len(controls),controls=controls,
  controls_by_stage=dict(Counter(row['stage'] for row in controls)),
  full_runtime_gate_executed=False,native_executions=0,guest_executions=0)
 (directory/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 report['gates'][name]=dict(status=status,rejected_controls=len(controls),report=identity(directory/'report.json'))
 save()
 print(json.dumps(dict(gate=name,status=status,rejected_controls=len(controls))),flush=True)
try:
 tracked=[Path(module.__file__).resolve() for module in (
  observe,paging,activation,stop,observe.owner,observe.owner.base,observe.owner.base.base,
  observe.inventory_support,observe.runtime,observe.owner.component)]
 tracked+=list((observe.runtime.BOOT,observe.runtime.LINKER))
 source_before={str(path):identity(path) for path in sorted(set(tracked))}
 report['executed_source_inputs']=source_before
 root=json.loads((BOOT/'report.json').read_bytes())
 assert root['status']=='PASS' and not root['full_runtime_qualified'] and not root['full_source_native_build_executed']
 physical=root['physical_binding'];symbols=physical['symbols']
 loads=physical['allocated_load_segments'];roots=physical['resident_roots']
 paths=[BOOT/'guest.elf',BOOT/'guest32.elf'];images=[observe.runtime.elf(p.read_bytes()) for p in paths]
 built=json.loads((BASE/'inputs/structural-built97.json').read_bytes())
 previous=observe.owner.read_preserved_runtime(built)
 before95=json.loads((BASE/'inputs/structural-previous95.json').read_bytes())
 before94=json.loads((BASE/'inputs/structural-previous94.json').read_bytes())
 inventory=observe.owner.metadata_inventory(built)
 assert [observe.owner.sha(Path(p).read_bytes()) for p in built['object_paths']]==built['object_sha256']
 binding=observe.boundary_binding(*paths,symbols)
 assert binding==root['native_boot_observe_binding']
 assert observe.runtime.boot_observe_physical_views(symbols,loads,roots)==physical['native_boot_observe_containment']
 texts=[observe.owner.boot_observe_graph_text_binding(built,image) for image in images]
 assert texts[0]==texts[1]
 graph=observe.native_observe_graph(root['boot_stack_proof'],symbols,texts[0],
  [root['fault_stack_proof'],root['syscall_exit_stack_proof']])
 assert graph['reachable_native_functions']==built['boot_observe']['stack']['reachable_functions']==4
 metadata=observe.inventory_support.bind_inventory(images[0],inventory)
 assert metadata==observe.inventory_support.bind_inventory(images[1],inventory)==root['bootcall_metadata_inventory']
 for key,value in metadata['ordinary_tail_binding'].items():assert texts[0][observe.owner.EXPORT][key]==value
 calls=observe.runtime.call_binding(*paths,symbols)
 assert calls==root['native_call_binding'] and len(calls)==36
 assert Counter(row['target_symbol'] for row in calls.values())==Counter(observe.runtime.CALLS.values())
 o_out=OUT/'boot-observe-controls';o_out.mkdir();o_controls=[]
 for fn,args in (
  (observe.predecessor_controls,(built,previous,o_out,o_controls)),
  (observe.metadata_controls,(built,previous,paths,images,o_out,o_controls)),
  (observe.instruction_controls,(paths,images,symbols,o_out,o_controls)),
  (observe.symbol_controls,(paths,symbols,o_controls)),
  (observe.physical_controls,(symbols,loads,roots,o_out,o_controls))):
  fn(*args);gate_record('boot-observe',o_controls,o_out,'RUNNING')
 assert len(o_controls)==len({r['name'] for r in o_controls})==observe.EXPECTED_CONTROLS==375
 gate_record('boot-observe',o_controls,o_out,'PASS')
 # These annotations only exercise exact retained-report readers; they do not
 # stand in for base.verify_build or source/compiler qualification of a runtime.
 before94=copy.deepcopy(before94);before94.update(schema=activation.owner.base.SCHEMA,status='COMPILED')
 before95=copy.deepcopy(before95);before95.update(schema=activation.owner.SCHEMA,status='COMPILED',
  output=str(OUT/'fixture95'),activation_start_predecessor_storage='sha256-bound-json-report',fixture_only=True)
 p94=OUT/'fixture95/stop-start-runtime/report.json';p94.parent.mkdir(parents=True,exist_ok=False)
 p94.write_text(json.dumps(before94,indent=2,sort_keys=True)+'\n')
 before95['preserved_stop_start_runtime_report']=identity(p94)
 assert activation.owner.read_preserved_runtime(before95)==before94
 previous=copy.deepcopy(previous);previous.update(output=str(OUT/'fixture96'),
  paging_activate_predecessor_storage='sha256-bound-json-report',fixture_only=True)
 p95=OUT/'fixture96/activation-start-runtime/report.json';p95.parent.mkdir(parents=True,exist_ok=False)
 p95.write_text(json.dumps(before95,indent=2,sort_keys=True)+'\n')
 previous['preserved_activation_start_runtime_report']=identity(p95)
 assert paging.owner.read_preserved_runtime(previous)==before95
 a_binding=activation.boundary_binding(*paths,symbols)
 assert a_binding==root['native_activation_start_binding']
 assert len(bytes.fromhex(a_binding['descriptor_guard_bytes_hex']))==33
 a_text=[activation.owner.activation_start_text_binding(before95,image,bootcall_inventory=inventory) for image in images]
 assert a_text[0]==a_text[1]
 a_graph=activation.native_activation_graph(root['boot_stack_proof'],symbols,a_text[0])
 a_out=OUT/'activation-compat-controls';a_out.mkdir();a_controls=[]
 activation.predecessor_controls(before95,before94,a_out,a_controls)
 activation.metadata_controls(before95,before94,paths,images,a_out,a_controls,bootcall_inventory=inventory)
 activation.instruction_controls(paths,images,symbols,a_out,a_controls)
 activation.symbol_controls(paths,symbols,a_controls)
 activation.physical_controls(symbols,loads,roots,a_out,a_controls)
 assert len(a_controls)==len({r['name'] for r in a_controls})==151
 gate_record('activation151',a_controls,a_out,'PASS')
 p_binding=paging.boundary_binding(*paths,symbols)
 assert p_binding==root['native_paging_activate_binding']
 p_text=[paging.owner.paging_activate_text_binding(previous,image,bootcall_inventory=inventory) for image in images]
 assert p_text[0]==p_text[1]
 p_graph=paging.native_paging_graph(root['boot_stack_proof'],symbols,p_text[0])
 p_out=OUT/'paging-compat-controls';p_out.mkdir();p_controls=[]
 paging.predecessor_controls(previous,before95,p_out,p_controls)
 paging.metadata_controls(previous,before95,paths,images,p_out,p_controls,bootcall_inventory=inventory)
 paging.instruction_controls(paths,images,symbols,p_out,p_controls)
 paging.symbol_controls(paths,symbols,p_controls)
 paging.physical_controls(symbols,loads,roots,p_out,p_controls)
 assert len(p_controls)==len({r['name'] for r in p_controls})==161
 gate_record('paging161',p_controls,p_out,'PASS')
 for count,layer in ((94,before94),(95,before95),(96,previous)):
  bindings=[]
  for bits in (64,32):
   path=ROOT.parent/f'runtime-audit96/metadata-unit-01/objects{count}-{bits}.elf'
   final=observe.runtime.elf(path.read_bytes())
   if count==94:bindings.append(stop.stop_start_text_binding(layer,final))
   elif count==95:bindings.append(activation.owner.activation_start_text_binding(layer,final))
   else:bindings.append(paging.owner.paging_activate_text_binding(layer,final))
  assert bindings[0]==bindings[1]
  report['legacy_layouts'].append(dict(objects=count,status='PASS',metadata_bytes={94:672,95:1664,96:2656}[count],
   images=2,strict_default=True))
 assert source_before=={str(path):identity(path) for path in sorted(set(tracked))}
 report.update(status='PASS',new_boot_observe_control_functions=375,preserved_activation_control_functions=151,
  preserved_paging_control_functions=161,original97_objects_reread=True,
  actual_native_call_sites=36,actual_boot_observe_call_sites=7,native_boot_observe_graph=graph,
  native_activation_graph=a_graph,native_paging_graph=p_graph,
  transport=binding,physical=physical['native_boot_observe_containment'],
  original_bootcall_metadata_inventory=metadata,
  root_relink_report=identity(BOOT/'report.json'),structural_inventory=identity(BASE/'inputs/structural-built97.json'),
  images=[identity(p) for p in paths],
  stack_summary={name:{key:root[name][key] for key in (
   'native_regions','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
   for name in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof')})
except BaseException as error:
 report['error']=repr(error);raise
finally:save()
print(json.dumps({k:report[k] for k in ('status','new_boot_observe_control_functions',
 'preserved_activation_control_functions','preserved_paging_control_functions','native_executions','guest_executions')}),flush=True)
