#!/usr/bin/env python3
"""Ordinary host ABBA cost comparison; exact full result bytes checked, no kernel claim."""
import argparse,hashlib,json,os,pathlib as P,statistics as T,subprocess as S
p=argparse.ArgumentParser()
for k in ('old-build','new-build','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-compact-lookup-perf-v2-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.old_build);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());host=root/lock['host']['path'];check(host.read_bytes(),lock['host']);exe=b/'consumer'
S.check_call(['cc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-Wno-misleading-indentation',str(host),'-ldl','-o',str(exe)])
allrows=[];pairs=[];inputs=[];profiles=set();verification=[]
for mode,order in enumerate(('forward','reverse')):
 old=(a.old_build/(order+'.so')).resolve();new=(a.new_build/(order+'.so')).resolve()
 assert ident(old.read_bytes())['sha256']==next(x['sha256'] for x in lock['old_images'] if x['order']==order)
 assert ident(new.read_bytes())['sha256']==next(x['sha256'] for x in lock['new_images'] if x['order']==order)
 # No CPU affinity or system resource changes. Two independent processes in opposite order.
 q=S.run([str(exe),str(old),str(new),str(mode)],capture_output=True,timeout=180);assert q.returncode==0,(order,q.returncode,q.stderr[:500]);assert not q.stderr
 (b/(order+'.csv')).write_bytes(q.stdout);data=[x.split(',') for x in q.stdout.decode().splitlines()];r=data[0];assert r[:3]==['input','4096','6'];inputs.append(r[3]);verified={}
 for line in data[1:]:
  if line[0]=='verify':
   _,tag,n,d=line;assert int(n)==4096 and tag not in verified;verified[tag]=d;verification.append(dict(order=order,profile=tag,untimed_exact_rows=int(n),complete_result_checksum=d));profiles.add(tag);continue
  assert line[0]=='sample';_,tag,g,slot,side,ns,calls,d=line;g,slot,side,ns,calls=map(int,(g,slot,side,ns,calls));assert side==((slot in (1,2))^mode) and 0<=g<6 and 0<=slot<4 and d==verified[tag] and ns>0 and calls==(4096 if tag=='errname' else 24576)
  allrows.append(dict(order=order,profile=tag,group=g,slot=slot,implementation='compact' if side else 'old',elapsed_ns=ns,native_calls=calls,complete_result_checksum=d))
 assert len(verified)==10;resource()
assert len(set(inputs))==1 and len(profiles)==10 and len(allrows)==480 and len(verification)==20
for tag in sorted(profiles):
 per=[]
 for order in ('forward','reverse'):
  vr=[x for x in verification if x['profile']==tag];assert len(vr)==2 and vr[0]['complete_result_checksum']==vr[1]['complete_result_checksum']
  group=[]
  for g in range(6):
   rr=[x for x in allrows if x['order']==order and x['profile']==tag and x['group']==g];assert len(rr)==4
   old=[x['elapsed_ns'] for x in rr if x['implementation']=='old'];new=[x['elapsed_ns'] for x in rr if x['implementation']=='compact'];assert len(old)==len(new)==2
   group.append((sum(old)/sum(new),sum(old),sum(new)))
  per.append(dict(order=order,median_paired_old_over_compact=T.median(x[0] for x in group),min_paired_ratio=min(x[0] for x in group),max_paired_ratio=max(x[0] for x in group),old_total_ns=sum(x[1] for x in group),compact_total_ns=sum(x[2] for x in group),six_group_ratios=[x[0] for x in group]))
 pairs.append(dict(profile=tag,processes=per))
print(json.dumps(dict(scope=lock['scope'],status='MEASURED_ORDINARY_HOST_COST_ONLY',host=lock['host'],host_executable=ident(exe.read_bytes()),compiler=S.check_output(['cc','--version'],text=True).splitlines()[0],clock='CLOCK_MONOTONIC_RAW host timing only',input_digest=inputs[0],profile_order_forward='listed',profile_order_reverse='reversed',balanced_forward='old compact compact old',balanced_reverse='compact old old compact',exact_untimed_comparisons_total=sum(x['untimed_exact_rows'] for x in verification),actual_timed_native_calls=sum(x['native_calls'] for x in allrows),verification=verification,rows=allrows,paired_by_profile=pairs,complete_checksum_cost_included=True,old_16KiB_actual_failure_preserved=True,compact_75_strict_unchanged=True,old_and_compact_standard_user_stack_only=True,new_actual_kernel_adoption=0,whole_linux='HOLD',resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
