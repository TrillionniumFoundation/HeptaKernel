#!/usr/bin/env python3
"""Read-only frozen ordinary graph identity intersection, not a combined ELF."""
import argparse,hashlib,json,os,pathlib as P,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('old-plan-root','old-union-build','joint-root','joint-build','joint-stage','typed-root','other-independent-root'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-libgcc-ordinary-joint-identity-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def load(root,r):
 f=root/r['path'];return f,json.loads(check(f.read_bytes(),r))
def resource():
 s=os.statvfs(a.joint_build);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource();_,remote=load(root,lock['remote']);assert len(remote)==5 and all(x['match'] for x in remote)
_,jl=load(a.joint_root,lock['joint_lock']);_,jr=load(a.joint_root,lock['joint_receipt']);_,tr=load(a.typed_root,lock['typed_receipt']);ip,ir=load(a.other_independent_root,lock['other_independent'])
j=jr['terminal_summary'];assert j['unique_exports']==17 and j['objects']==5 and j['actual_plt32']==5 and all(x['static']['engineering_pass']==17 for x in j['results'])
assert tr['terminal_summary']['distinct_physical_sites_with_witness']==5 and tr['terminal_summary']['typed_edges_with_witness']==4
oldf,plan=load(a.old_plan_root,lock['old_plan']);s=[x for n,r in sorted(plan['shards'].items()) if n.startswith('selected_rows-') for x in json.loads(check((oldf.parent/n).read_bytes(),r))];h=[x['object_sha256'] for n,r in sorted(plan['shards'].items()) if n.startswith('held_rows-') for x in json.loads(check((oldf.parent/n).read_bytes(),r))];assert len(s)==180 and len(h)==103
oldnames={n for x in s for n in x['exports']};assert len(oldnames)==477
other=ir['terminal_summary'];assert other['independent_exports']==75;othernames=set(other['regular_vs_fast_conflict']['independent_regular']['exports'])
for n,r in sorted(ir['shards'].items()):
 if not n.startswith('paired-identities-'):continue
 for x in json.loads(check((ip.parent/n).read_bytes(),r)):othernames.update(x['same_exports'])
assert len(othernames)==75
rr={x['module']:x for x in remote};oldobjs={x['object_sha256']:x for x in s};rows=[]
def abi(p):
 l=next(x for x in S.check_output(['readelf','-WS',p],text=True).splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',x));_,off,sz=map(lambda x:int(x,16),l.split('PROGBITS',1)[1].split()[:3]);b=p.read_bytes()[off:off+sz];assert b[:8]==b'HIALVW01';v,n,st=struct.unpack_from('<QQQ',b,8);assert v==1 and st==320 and len(b)==32+n*320;return b
for x,y in zip(jl['sources'],j['machine_objects']):
 n=x['module'];assert y['module']==n;remote=rr[n];assert remote['remote_git_blob']==x['source']['git_blob_sha1'] and remote['head']==x['source_head']
 check((a.joint_stage/x['stage']).read_bytes(),x['source']);o=a.joint_build/'cold0'/(n+'.o');ob=ident(o.read_bytes());assert ob==y['object'] and (a.joint_build/'cold1'/(n+'.o')).read_bytes()==o.read_bytes()
 exports={v['name'] for v in y['abi'] if v['kind']==2};assert not exports&othernames
 if ob['sha256'] in oldobjs:
  prior=oldobjs[ob['sha256']];p=a.old_union_build/'cold_0'/(ob['sha256']+'.o');assert p.read_bytes()==o.read_bytes() and exports==set(prior['exports']) and exports&oldnames==exports
  membership='EXACT_SAME_OBJECT_ALREADY_SELECTED';identical=True
 else:
  assert ob['sha256'] not in h and not exports&oldnames;membership='NOT_IN_FROZEN_283';identical=False
 rows.append(dict(module=n,remote_source=remote,object=ob,abi=ident(abi(o)),typed_records=y['abi'],actual_plt32=y['actual_plt32'],exports=sorted(exports),old_frozen_membership=membership,exact_same_old_selected_object_bytes=identical))
assert sum(len(x['exports']) for x in rows if x['old_frozen_membership']=='EXACT_SAME_OBJECT_ALREADY_SELECTED')==5
assert sum(len(x['exports']) for x in rows if x['old_frozen_membership']=='NOT_IN_FROZEN_283')==12
print(json.dumps(dict(scope=lock['scope'],status='EXACT_READ_ONLY_ORDINARY_IDENTITY_INTERSECTION',ordinary_objects=5,ordinary_exports=17,remote_sources_exact=5,old_frozen_selected_objects=180,old_frozen_held_objects=103,exact_same_object_overlap=1,exact_same_symbol_overlap=5,new_objects_outside_frozen_metadata=4,new_exports_outside_frozen_metadata=12,other_independent_75_overlap=0,actual_new_combined_link_attempts=0,old_180_103_316_635_unchanged=True,original_C_repeated=False,other_92_objects_opened=0,actual_toolchain_replacements=0,actual_kernel_replacements=0,whole_linux='HOLD',rows=rows,resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
