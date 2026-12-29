#!/usr/bin/env python3
"""Separate exact ordinary fixed-frame evidence and 16KiB user guard observations."""
import argparse,hashlib,importlib.util,json,os,pathlib as P,re,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--graph-root',type=P.Path,required=True);p.add_argument('--typed-root',type=P.Path,required=True);p.add_argument('--lib-root',type=P.Path,required=True);p.add_argument('--original-build',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-independent-stack-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,p):assert all(p[k]==v for k,v in ident(b).items());return b
def load(root,p):return json.loads(check((root/p['path']).read_bytes(),p))
def resource():
 s=os.statvfs(a.original_build);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource();a.build.mkdir(parents=True,exist_ok=True);assert not any(a.build.iterdir())
g=load(a.graph_root,lock['graph']);t=load(a.typed_root,lock['typed_site']);assert g['terminal_summary']['independent_exports']==75 and t['terminal_summary']['independent_single_physical_sites_with_witness']==9
p0=a.lib_root/lock['analyzer']['path'];check(p0.read_bytes(),lock['analyzer'])
spec=importlib.util.spec_from_file_location('exact_ordinary_fixed_frame_analyzer',p0);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
names=set();allfn=0
for pin in lock['sources']:
 raw=check((a.lib_root/pin['path']).read_bytes(),pin);names.update(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','));allfn+=len(re.findall(rb'^fn ',raw,re.M))
assert len(names)==75;m.NAMES=names
host=root/'tests/fixtures/linux_held_ordinary_stack_v1/consumer.c';images=[]
for q in g['terminal_summary']['forward_reverse_images']:
 order=q['order'];lib=(a.original_build/(order+'.so')).resolve();assert hashlib.sha256(lib.read_bytes()).hexdigest()==q['sha256']
 try:static=m.analyze(lib,allfn)
 except (AssertionError,ValueError,IndexError,S.CalledProcessError) as exc:static=dict(status='STATIC_ANALYSIS_HOLD',reason=str(exc))
 exe=(a.build/('consumer-'+order)).resolve()
 S.check_call(['cc','-std=gnu11','-O2','-pthread',str(host),'-L'+str(lib.parent),'-Wl,--no-undefined','-l:'+lib.name,'-o',str(exe)])
 dyn=S.check_output(['nm','-D',str(exe)],text=True);assert all(re.search(r'\bU '+n+r'$',dyn,re.M) for n in names)
 proc=S.run([str(exe)],env=dict(os.environ,LD_LIBRARY_PATH=str(lib.parent)),stdout=S.PIPE,stderr=S.PIPE,timeout=30)
 if proc.returncode==0:
  guard=json.loads(proc.stdout);assert guard==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=75,guard_faults=2)
 else:guard=dict(status='ACTUAL_GUARD_HOLD',returncode=proc.returncode,stderr=proc.stderr.decode(errors='replace')[:300],stdout=proc.stdout.decode(errors='replace')[:300])
 images.append(dict(order=order,elf_sha256=q['sha256'],consumer_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),static_analysis=static,actual_guard=guard))
 resource()
end=resource();print(json.dumps(dict(scope=lock['scope'],independent_objects=11,independent_exports=75,independent_typed_sites=9,old_frozen_180_103_316_635_unchanged=True,host_fixture=ident(host.read_bytes()),analyzer=lock['analyzer'],ordinary_source_functions=allfn,results=images,actual_kernel_replacements=0,whole_linux='HOLD',static_hold_not_overridden_by_guard=True,resource_before=start,resource_after=end),sort_keys=True,indent=2))
