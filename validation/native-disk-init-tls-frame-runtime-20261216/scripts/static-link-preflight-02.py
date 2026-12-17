from pathlib import Path
import hashlib,json,os,subprocess,sys,traceback,time
base=Path('/home/qian-qi/heptakernel-284970-build')
root=base/'work98-runtime'
out=base/'tls98-static-link-preflight-02'
out.mkdir()
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
import build_disk_init_runtime as runtime
import disk_init_boot_observe_runtime_build_support as prior
import disk_init_tls_frame_build_support as component
import disk_init_tls_runtime_binding_support as binding
ident=runtime.identity
oldpath=base/'verify97/runtime/revisions/20261217T070217Z-118a3f814b6f/build/native/report.json'
newpath=base/'tls98-frame-root-context-01/frame/report.json'
report=dict(schema='heptakernel.tls98-complete-static-link-preflight.v1',status='FAIL',full_runtime_build_qualified=False,guest_executions=0,raw_objects_only=True)
def save():
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
def run(name,args):
 args=[str(x) for x in args]
 with (out/(name+'.stdout')).open('wb') as so,(out/(name+'.stderr')).open('wb') as se:
  p=subprocess.run(args,cwd=root,stdout=so,stderr=se,timeout=120)
 report.setdefault('commands',{})[name]=dict(argv=args,exit=p.returncode,stdout=ident(out/(name+'.stdout')),stderr=ident(out/(name+'.stderr')))
 save();assert p.returncode==0,(name,p.returncode)
try:
 old=json.loads(oldpath.read_bytes());new=json.loads(newpath.read_bytes())
 assert old['schema']==prior.SCHEMA and old['status']=='COMPILED' and old['linked_object_count']==97
 component.verify(new)
 assert new['status']=='COMPILED' and new['native_object_count']==6
 roles=['coordinator','owner','planner','snapshot','set','active_gs']
 paths=old['object_paths']+[new['objects'][r]['path'] for r in roles]
 hashes=old['object_sha256']+[new['objects'][r]['sha256'] for r in roles]
 assert len(set(paths))==103
 for p,h in zip(paths,hashes,strict=True):assert hashlib.sha256(Path(p).read_bytes()).hexdigest()==h
 inventory=dict(kind=binding.TLS_FRAME_KIND,object_paths=paths,object_sha256=hashes,callers=prior.metadata_inventory(old)['callers'],tls_frame=new)
 report.update(original97_native_report=ident(oldpath),new6_native_report=ident(newpath),source=ident(runtime.BOOT),linker=ident(runtime.LINKER),object_paths=paths,object_sha256=hashes)
 save()
 observer=out/'runtime.o';linked=out/'guest.elf';image=out/'guest32.elf'
 run('assemble',['cc','-m64','-c','-nostdlib','-fno-pie',runtime.BOOT,'-o',observer])
 run('link',['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',runtime.LINKER,'-o',linked,observer,*paths])
 run('convert',['objcopy','-O','elf32-i386',linked,image])
 proofs=[]
 for p in (linked,image):proofs.append(binding.bind_inventory(runtime.elf(p.read_bytes()),inventory))
 assert proofs[0]==proofs[1]
 physical=runtime.physical_binding(linked)
 calls=runtime.call_binding(linked,image,physical['symbols'])
 transport=runtime.tls_frame_binding(linked,image,physical['symbols'])
 assert len(calls)==39
 for p,h in zip(paths,hashes,strict=True):assert hashlib.sha256(Path(p).read_bytes()).hexdigest()==h
 assert ident(runtime.BOOT)==report['source'] and ident(runtime.LINKER)==report['linker']
 report.update(status='PASS_STATIC_PREFLIGHT',objects=103,calls=len(calls),tls_graph=proofs[0],
  linked=ident(linked),image=ident(image),physical_binding=physical,native_call_binding=calls,tls_transport=transport,
  full_native_build_not_substituted=True,all_source_and_raw_objects_reread=True)
except BaseException as error:
 report['error']=repr(error);traceback.print_exc();raise
finally:
 save()
 print(json.dumps(dict(status=report['status'],report=str(out/'report.json'),error=report.get('error'))),flush=True)
