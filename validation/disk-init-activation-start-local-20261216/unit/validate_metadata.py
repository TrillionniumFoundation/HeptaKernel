#!/usr/bin/env python3
"""Static-only unit link of the 95 original native objects; no guest claim."""
from pathlib import Path
import argparse,copy,json,hashlib,subprocess,sys
ROOT=Path('/tmp/heptakernel-284970/activation-integration')
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_activation_start_runtime_build_support as activation
import disk_init_stop_start_runtime_build_support as stop
import disk_init_bootcall_runtime_binding_support as support
from hia_object_snapshot import sealed_objects,verify_originals
sha=lambda b:hashlib.sha256(b).hexdigest()
BASE=Path('/tmp/heptakernel-284970-activation-audit')
INPUTS=BASE/'metadata-unit-inputs'

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 report=dict(schema='heptakernel.activation95-real-object-metadata-unit.v1',status='FAIL',
   whole_runtime_build_executed=False,complete_runtime_qualification_executed=False,
   original_objects_compiled_in_this_unit=0,native_executions=0,guest_executions=0,privileged_host_executions=0)
 try:
  recovered=json.loads((INPUTS/'input-map.json').read_bytes())
  old=json.loads((INPUTS/'original-runtime92-report.json').read_bytes())
  rows=recovered['runtime92_objects']
  assert len(rows)==92
  assert [r['original_path'] for r in rows]==old['object_paths']
  assert [r['sha256'] for r in rows]==old['object_sha256']
  stop_part=json.loads((INPUTS/'stop-original/report.json').read_bytes())
  activation_part=json.loads((BASE/'fresh-component/report.json').read_bytes())
  # Recovered report is immutable evidence; only path references in this
  # explicitly structural fixture are remapped to equal original raw bytes.
  stop_part=copy.deepcopy(stop_part)
  stop_part['caller']['path']=str(INPUTS/'stop-original/caller/stop-start.o')
  for name,row in stop_part['terminals'].items():
   row['path']=str(INPUTS/'stop-original'/name/'named.o')
  paths=[r['path'] for r in rows]+[recovered['progress93']['path'],stop_part['caller']['path'],activation_part['caller']['path']]
  digests=[r['sha256'] for r in rows]+[recovered['progress93']['sha256'],stop_part['caller']['object_sha256'],activation_part['caller']['object_sha256']]
  assert len(paths)==95 and [sha(Path(p).read_bytes()) for p in paths]==digests
  standalone={}
  for key,name in (('stop_report',support.REPORT),('idt_activate',support.IDT),('tss_activate',support.TSS)):
   source=stop_part if key=='stop_report' else activation_part
   digest=source['terminals'][name]['object_sha256']
   matches=[p for p,d in zip(paths,digests,strict=True) if d==digest];assert len(matches)==1
   standalone[key]=dict(path=matches[0],object_sha256=digest)
  previous=dict(linked_object_count=94,object_paths=paths[:94],object_sha256=digests[:94],stop_start=stop_part,standalone=standalone)
  built=dict(previous,linked_object_count=95,object_paths=paths,object_sha256=digests,activation_start=activation_part)
  inventory=activation.metadata_inventory(built)
  script=out/'fixture.ld'
  script.write_text('OUTPUT_FORMAT(elf64-x86-64)\nSECTIONS { . = 0x100000; .text : { *(.text) } .hia.babi 0 : { *(.hia.babi) } /DISCARD/ : { *(.note.GNU-stack) } }\n')
  attempts=[];results={}
  for count in (94,95):
   elf64=out/f'objects{count}-64.elf';elf32=out/f'objects{count}-32.elf'
   with sealed_objects(paths[:count],digests[:count]) as objects:
    command=['ld','-m','elf_x86_64','--build-id=none','-z','noexecstack','-T',str(script),'-o',str(elf64),*[str(p) for p in objects['paths']]]
    r=subprocess.run(command,pass_fds=objects['descriptors'],capture_output=True,timeout=30)
    (out/f'link{count}.stdout').write_bytes(r.stdout);(out/f'link{count}.stderr').write_bytes(r.stderr)
    attempts.append(dict(command=command,returncode=r.returncode,sealed_objects=count,seals=objects['seals']))
    assert r.returncode==0,r.stderr.decode(errors='replace')
    verify_originals(paths[:count],objects['payloads'])
   command=['objcopy','-O','elf32-i386',str(elf64),str(elf32)]
   r=subprocess.run(command,capture_output=True,timeout=30);attempts.append(dict(command=command,returncode=r.returncode));assert r.returncode==0,r.stderr.decode(errors='replace')
   parsed=[support.image_elf(p.read_bytes()) for p in (elf64,elf32)]
   if count==94:
    bindings=[stop.stop_start_text_binding(previous,p) for p in parsed];assert bindings[0]==bindings[1]
    observer=stop.component.contract.linked_binding(Path(stop_part['caller']['path']).read_bytes(),elf64,imports=stop.component.IMPORTS,exports=stop.component.EXPORTS)
    assert observer['original_privilege_metadata_preserved']
    results['strict94']=dict(metadata_bytes=672,two_images_equal=True,original_whole_section_observer_passed=True,binding=bindings[0])
   else:
    bindings=[support.bind_inventory(p,inventory) for p in parsed];assert bindings[0]==bindings[1]
    a_bind=[activation.activation_start_text_binding(built,p) for p in parsed];assert a_bind[0]==a_bind[1]
    s_bind=[stop.stop_start_text_binding(previous,p,bootcall_inventory=inventory) for p in parsed];assert s_bind[0]==s_bind[1]
    for name in (support.ACTIVATION,support.IDT,support.TSS):
     assert a_bind[0][name]==(bindings[0]['callers'] if name==support.ACTIVATION else bindings[0]['providers'])[name]
    for name in (support.STOP,support.REPORT):
     assert s_bind[0][name]==(bindings[0]['callers'] if name==support.STOP else bindings[0]['providers'])[name]
    rejected=0
    for p in parsed:
     try:stop.stop_start_text_binding(previous,p)
     except AssertionError:rejected+=1
     else:raise AssertionError('default strict94 accepted two callers')
    try:stop.component.contract.linked_binding(Path(stop_part['caller']['path']).read_bytes(),elf64,imports=stop.component.IMPORTS,exports=stop.component.EXPORTS)
    except AssertionError:rejected+=1
    else:raise AssertionError('original whole-section observer accepted aggregate')
    assert rejected==3
    results['explicit95']=dict(metadata_bytes=1664,two_images_equal=True,explicit_stop_and_activation_wrappers_passed=True,old_strict_refusals=rejected,binding=bindings[0])
  for path,digest in zip(paths,digests,strict=True):assert sha(Path(path).read_bytes())==digest
  (out/'structural-built.json').write_text(json.dumps(built,indent=2,sort_keys=True)+'\n')
  (out/'structural-previous.json').write_text(json.dumps(previous,indent=2,sort_keys=True)+'\n')
  report.update(status='PASS',original_object_count=95,original_object_paths=paths,original_object_sha256=digests,
    results=results,attempts=attempts,remapped_paths_are_structural_fixture_only=True,
    original_runtime92_receipt_sha256=sha((INPUTS/'original-runtime92-report.json').read_bytes()),
    original_stop_component_receipt_sha256=sha((INPUTS/'stop-original/report.json').read_bytes()),
    fresh_activation_component_receipt_sha256=sha((BASE/'fresh-component/report.json').read_bytes()))
 except BaseException as error:
  report['error']=repr(error);raise
 finally:(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
 print(json.dumps({k:report[k] for k in ('status','original_object_count','native_executions','guest_executions')}))
if __name__=='__main__':main()
