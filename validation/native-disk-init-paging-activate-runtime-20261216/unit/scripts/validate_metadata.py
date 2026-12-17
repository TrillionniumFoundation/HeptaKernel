#!/usr/bin/env python3
"""Static original-object tests for three explicit runtime bootcall layouts."""
from pathlib import Path
import copy,json,hashlib,subprocess,sys
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work96')
BASE=ROOT.parent/'runtime-audit96'
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_paging_activate_runtime_build_support as paging
import disk_init_activation_start_runtime_build_support as activation
import disk_init_stop_start_runtime_build_support as stop
import disk_init_bootcall_runtime_binding_support as support
import test_disk_init_paging_activate_runtime_binding as paging_test
import test_disk_init_activation_start_runtime_binding as activation_test
from hia_object_snapshot import sealed_objects,verify_originals
sha=lambda b:hashlib.sha256(b).hexdigest()
OUT=BASE/'metadata-unit-01'
OUT.mkdir(parents=True,exist_ok=False)
report=dict(schema='heptakernel.paging96-real-object-metadata-unit.v1',status='FAIL',
 full_runtime_gate_executed=False,full_source_native_build_executed=False,
 native_executions=0,guest_executions=0,privileged_host_executions=0)
try:
 built=json.loads((BASE/'inputs/structural-built96.json').read_bytes())
 previous=json.loads((BASE/'inputs/structural-previous95.json').read_bytes())
 before94=json.loads((BASE/'inputs/structural-previous94.json').read_bytes())
 paths,digests=built['object_paths'],built['object_sha256']
 assert len(paths)==96 and [sha(Path(p).read_bytes()) for p in paths]==digests
 inventory=paging.metadata_inventory(built)
 script=OUT/'fixture.ld'
 script.write_text('OUTPUT_FORMAT(elf64-x86-64)\nSECTIONS { . = 0x100000; .text : { *(.text) } .hia.babi 0 : { *(.hia.babi) } /DISCARD/ : { *(.note.GNU-stack) } }\n')
 attempts=[];results={};legacy_refusals=[]
 def refused(name,action):
  try:action()
  except (AssertionError,KeyError,ValueError) as error:legacy_refusals.append(dict(name=name,status='REJECT',error=repr(error)))
  else:raise AssertionError(('strict layout unexpectedly accepted',name))
 for count in (94,95,96):
  elf64=OUT/f'objects{count}-64.elf';elf32=OUT/f'objects{count}-32.elf'
  with sealed_objects(paths[:count],digests[:count]) as sealed:
   command=['ld','-m','elf_x86_64','--build-id=none','-z','noexecstack','-T',str(script),'-o',str(elf64),*[str(p) for p in sealed['paths']]]
   result=subprocess.run(command,pass_fds=sealed['descriptors'],capture_output=True,timeout=30)
   (OUT/f'link{count}.stdout').write_bytes(result.stdout);(OUT/f'link{count}.stderr').write_bytes(result.stderr)
   attempts.append(dict(command=command,returncode=result.returncode,sealed_objects=count,seals=sealed['seals']))
   assert result.returncode==0,result.stderr.decode(errors='replace')
   verify_originals(paths[:count],sealed['payloads'])
  command=['objcopy','-O','elf32-i386',str(elf64),str(elf32)]
  result=subprocess.run(command,capture_output=True,timeout=30)
  attempts.append(dict(command=command,returncode=result.returncode));assert result.returncode==0,result.stderr.decode(errors='replace')
  parsed=[support.image_elf(p.read_bytes()) for p in (elf64,elf32)]
  if count==94:
   text=[stop.stop_start_text_binding(before94,p) for p in parsed];assert text[0]==text[1]
   observer=stop.component.contract.linked_binding(Path(before94['stop_start']['caller']['path']).read_bytes(),
    elf64,imports=stop.component.IMPORTS,exports=stop.component.EXPORTS)
   assert observer['original_privilege_metadata_preserved']
   results['strict94']=dict(metadata_bytes=672,both_images_equal=True,original_whole_section_observer_passed=True,text=text[0])
  elif count==95:
   old_inventory=activation.metadata_inventory(previous)
   bindings=[support.bind_inventory(p,old_inventory) for p in parsed]
   assert bindings[0]==bindings[1] and bindings[0]['metadata_bytes']==1664
   assert 'all_96_raw_objects_reread' not in bindings[0]
   text=[activation.activation_start_text_binding(previous,p) for p in parsed];assert text[0]==text[1]
   stop_text=[stop.stop_start_text_binding(before94,p,bootcall_inventory=old_inventory) for p in parsed];assert stop_text[0]==stop_text[1]
   for p in parsed:refused('95-default-stop-'+str(p['bits']),lambda:stop.stop_start_text_binding(before94,p))
   refused('95-original-whole-section-observer',lambda:stop.component.contract.linked_binding(
    Path(before94['stop_start']['caller']['path']).read_bytes(),elf64,imports=stop.component.IMPORTS,exports=stop.component.EXPORTS))
   results['strict95']=dict(metadata_bytes=1664,both_images_equal=True,default95_wrapper_passed=True,binding=bindings[0])
  else:
   bindings=[support.bind_inventory(p,inventory) for p in parsed]
   assert bindings[0]==bindings[1] and bindings[0]['metadata_bytes']==2656
   text=[paging.paging_activate_text_binding(built,p) for p in parsed];assert text[0]==text[1]
   old_text=[activation.activation_start_text_binding(previous,p,bootcall_inventory=inventory) for p in parsed];assert old_text[0]==old_text[1]
   stop_text=[stop.stop_start_text_binding(before94,p,bootcall_inventory=inventory) for p in parsed];assert stop_text[0]==stop_text[1]
   for p in parsed:
    refused('96-default-helper95-'+str(p['bits']),lambda:support.bind_inventory(p,activation.metadata_inventory(previous)))
    refused('96-default-activation95-'+str(p['bits']),lambda:activation.activation_start_text_binding(previous,p))
    refused('96-default-stop94-'+str(p['bits']),lambda:stop.stop_start_text_binding(before94,p))
   refused('96-original-whole-section-observer',lambda:stop.component.contract.linked_binding(
    Path(before94['stop_start']['caller']['path']).read_bytes(),elf64,imports=stop.component.IMPORTS,exports=stop.component.EXPORTS))
   for name,row in text[0].items():
    assert row==(bindings[0]['callers'] if name==paging.EXPORT else bindings[0]['providers'])[name]
   results['explicit96']=dict(metadata_bytes=2656,both_images_equal=True,paging_and_activation_and_stop_wrappers_passed=True,binding=bindings[0])
   p_out=OUT/'paging-controls';p_out.mkdir();p_controls=[]
   assert paging_test.metadata_controls(built,previous,[elf64,elf32],parsed,p_out,p_controls)==bindings[0]
   assert len(p_controls)==52
   a_out=OUT/'activation-compat-controls';a_out.mkdir();a_controls=[]
   assert activation_test.metadata_controls(previous,before94,[elf64,elf32],parsed,a_out,a_controls,bootcall_inventory=inventory)==bindings[0]
   assert len(a_controls)==64
   (p_out/'report.json').write_text(json.dumps(dict(status='PASS',rejected_controls=52,controls=p_controls,full_runtime_gate_executed=False),indent=2,sort_keys=True)+'\n')
   (a_out/'report.json').write_text(json.dumps(dict(status='PASS',rejected_controls=64,controls=a_controls,preserved_control_count=True,full_runtime_gate_executed=False),indent=2,sort_keys=True)+'\n')
 assert len(legacy_refusals)==10
 for p,d in zip(paths,digests,strict=True):assert sha(Path(p).read_bytes())==d
 files=['tests/disk_init_bootcall_runtime_binding_support.py','tests/disk_init_stop_start_runtime_build_support.py',
  'tests/disk_init_activation_start_runtime_build_support.py','tests/disk_init_paging_activate_runtime_build_support.py',
  'tests/test_disk_init_stop_start_runtime_binding.py','tests/test_disk_init_activation_start_runtime_binding.py',
  'tests/test_disk_init_paging_activate_runtime_binding.py']
 report.update(status='PASS',results=results,attempts=attempts,legacy_strict_refusals=legacy_refusals,
  new_paging_metadata_rejected_controls=52,preserved_activation_metadata_rejected_controls=64,
  original_object_count=96,original_object_paths=paths,original_object_sha256=digests,
  source_files={p:dict(bytes=(ROOT/p).stat().st_size,sha256=sha((ROOT/p).read_bytes())) for p in files})
except BaseException as error:
 report['error']=repr(error);raise
finally:(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','original_object_count','new_paging_metadata_rejected_controls','preserved_activation_metadata_rejected_controls','native_executions','guest_executions')}))
