#!/usr/bin/env python3
"""Exercise production binding primitives on a real two-object stop fixture.

This is not a 94-object runtime admission or a guest execution. The production
test's instruction/metadata control bodies run against the independently linked
original caller and reporter. Its 31-call global inventory remains a separate
full-runtime gate.
"""
import ast,copy,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path('/tmp/heptakernel-284970/stop-integration')
OUT=Path('/workspace/scratch/284970d60e09/stop94-tests/original-component-envelope-02')
OUT.mkdir(parents=True,exist_ok=False)
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_stop_start_runtime_binding as test
import disk_init_stop_start_runtime_build_support as owner
import check_disk_init_boot_stack as stack
part_path=Path('/tmp/heptakernel-284970-stop-audit/fresh-component/report.json')
part=json.loads(part_path.read_bytes())
owner.component.verify(part)
provider=part['terminals'][owner.REPORT]
thin=dict(stop_start=part,standalone=dict(stop_report=provider),
 object_paths=[part['caller']['path'],provider['path']],
 object_sha256=[part['caller']['object_sha256'],provider['object_sha256']])
source=Path('/workspace/scratch/284970d60e09/stop94-tests/envelope-unit/fixture.S').read_text()
dummy='native_disk_init_stop_start:\n nop\n ret\nnative_disk_init_stop_report:\n nop\n ret\n'
assert source.count(dummy)==1
source=source.replace(dummy,'')
source=source.replace('fatal_status:\n','.global boot_flow_end\nboot_flow_end:\nfatal_status:\n',1)
(OUT/'fixture.S').write_text(source)
commands=[
 ['as','--64','-o',str(OUT/'fixture.o'),str(OUT/'fixture.S')],
 ['ld','-nostdlib','-z','noexecstack','-Ttext=0x100000','--entry=fatal_status','-o',str(OUT/'fixture64.elf'),
  str(OUT/'fixture.o'),part['caller']['path'],provider['path']],
 ['objcopy','-O','elf32-i386',str(OUT/'fixture64.elf'),str(OUT/'fixture32.elf')],
]
for argv in commands:
 result=subprocess.run(argv,capture_output=True,timeout=30)
 assert result.returncode==0 and not result.stdout and not result.stderr,(argv,result.returncode,result.stdout,result.stderr)
paths=[OUT/'fixture64.elf',OUT/'fixture32.elf']
images=[owner.image_elf(p.read_bytes()) for p in paths]
symbols={n:r['value'] for n,r in images[0]['symbols'].items()}
binding=test.runtime.stop_start_binding(*paths,symbols)
envelope=binding['envelope'];assert envelope['bytes']==51
native_text=owner.stop_start_text_binding(thin,images[0])
assert owner.stop_start_text_binding(thin,images[1])==native_text
caller,reporter=native_text[owner.EXPORT],native_text[owner.REPORT]
spans=sorted((r['text_base'],r['text_base']+r['text_bytes']) for r in native_text.values())
section=images[0]['sections']['.text']
decoder=Path(shutil.which('objdump')).resolve()
instructions=stack.decode(section['data'],section['address'],decoder)
analyzer=stack.Analyzer(instructions,spans,symbols,-1,16384-176)
fatal=analyzer.function(symbols['fatal_status'],'boot')
functions=[row for _,row in sorted(analyzer.functions.items())]
graph=test.native_stop_graph(dict(functions=functions),symbols,native_text)
assert fatal['bytes']==3808 and 176+fatal['bytes']==3984
assert 3*(176+fatal['bytes'])+4096==16048
test_path=Path(test.__file__).resolve()
tree=ast.parse(test_path.read_text())
run=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='run')
body=next(node for node in run.body if isinstance(node,ast.Try)).body
def assign_name(node):
 return node.targets[0].id if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name) else None
begin=next(i for i,node in enumerate(body) if assign_name(node)=='parts')
end=next(i for i,node in enumerate(body) if isinstance(node,ast.Assert) and
 isinstance(node.test,ast.Compare) and isinstance(node.test.left,ast.Call) and
 ast.unparse(node.test.left)=="len(envelope['symbols'])")
selected=body[begin:end]
ledger_begin=next(i for i,node in enumerate(body) if assign_name(node)=='retained')
ledger_end=next(i for i,node in enumerate(body[ledger_begin:],ledger_begin)
 if isinstance(node,ast.Assert))
selected+=body[ledger_begin:ledger_end]
controls=[]
namespace=dict(vars(test),output=OUT,layer=thin,part=part,paths=paths,images=images,
 symbols=symbols,envelope=envelope,caller=caller,reporter=reporter,controls=controls,
 # The fixture has the real stop envelope, caller and reporter only. This
 # intentionally checks that explicit primitive, never the 31-call runtime map.
 boundary_binding=test.runtime.stop_start_binding)
exec(compile(ast.Module(body=selected,type_ignores=[]),str(test_path),'exec'),namespace)
assert len(controls)==len({r['name'] for r in controls})==59
assert owner.component.artifacts(Path(part['output']))==part['artifacts']
result=dict(schema='heptakernel.stop-start-original-component-envelope-unit.v1',status='PASS',
 scope='actual original two-object component and 51-byte assembly envelope; complete 94-object runtime not admitted',
 production_binding_test=owner.identity(test_path),component_report=owner.identity(part_path),
 source=owner.identity(OUT/'fixture.S'),commands=commands,decoder=owner.identity(decoder),
 checker=owner.identity(Path(stack.__file__)),images=[owner.identity(p) for p in paths],
 complete_envelope=binding,whole_original_native_text=native_text,native_graph=graph,
 maximum_fault_stop_branch_bytes=3984,required_fault_stop_branch_bytes=16048,
 reserved_fault_bytes=16384,rejected_controls=59,controls=controls,
 selected_production_test_statement_lines=[[node.lineno,node.end_lineno] for node in selected],
 original_objects_unchanged=True,native_function_executions=0,privileged_host_executions=0,
 guest_executions=0,changed_images_executed=0,production_31_call_inventory_checked=False,
 production_runtime_qualified=False,full_runtime_96_controls_executed=False)
(OUT/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:result[k] for k in ('status','rejected_controls','maximum_fault_stop_branch_bytes',
 'required_fault_stop_branch_bytes','native_function_executions','guest_executions','production_runtime_qualified')},sort_keys=True))
