#!/usr/bin/env python3
"""Read-only exact symbol and mutual exclusion inventory; do not combine the graphs."""
import argparse,hashlib,json,os,pathlib as P,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('old-plan-root','old-build','old-union-build','new-site-root','new-graph-root','new-build','lib-root','errname-root','errname-build','cp874-root','cp874-build','iso-root','iso-build','cp1255-root','cp1255-build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-compact-identity-v2-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def load(root,r):
 f=root/r['path'];return f,json.loads(check(f.read_bytes(),r))
def resource():
 s=os.statvfs(a.old_build);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
_,remote=load(root,lock['original_source_pinned_remote_reads']);assert len(remote)==22 and all(r['remote_match'] and r['remote_git_blob']==r['git_blob_sha1'] for r in remote)
pins={(r['role'],r['module']):r for r in remote};assert len(pins)==22
pf,plan=load(a.old_plan_root,lock['old_plan'])
def rows(k):return [x for n,v in sorted(plan['shards'].items()) if n.startswith(k+'-') for x in json.loads(check((pf.parent/n).read_bytes(),v))]
selected=rows('selected_rows');held=rows('held_rows');assert len(selected)==180 and len(held)==103
oldexports={n for x in selected for n in x['exports']};assert len(oldexports)==477
held_hashes={x['object_sha256'] for x in held};oldobj={x['object_sha256'] for x in selected};assert not held_hashes&oldobj
sf,site=load(a.new_site_root,lock['new_site']);gf,g=load(a.new_graph_root,lock['new_graph']);s=site['terminal_summary'];g=g['terminal_summary']
assert s['selected_75_strict_unchanged'] and s['independent_single_physical_sites_with_witness']==9 and g['strict_pass_per_order']==75 and g['strict_hold_per_order']==0
assert s['old_frozen_180_103_316_635_unchanged'];current=s['selected_identities'];assert len(current)==11
newexports={n for x in current for n in x['exports']};assert len(newexports)==75
def abi(path):
 line=next(l for l in S.check_output(['readelf','-WS',path],text=True).splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',l));_,off,sz=map(lambda x:int(x,16),line.split('PROGBITS',1)[1].split()[:3]);raw=path.read_bytes()[off:off+sz];assert raw[:8]==b'HIALVW01';v,n,stride=struct.unpack_from('<QQQ',raw,8);assert v==1 and stride==320 and len(raw)==32+n*320
 return raw
newpaths={
 'linux_errname_v1':(a.errname_root,a.errname_build),
 'linux_nls_cp874_values_v1':(a.cp874_root,a.cp874_build),
 'linux_nls_iso8859_6_values_v1':(a.iso_root,a.iso_build),
 'linux_nls_cp1255_values_v1':(a.cp1255_root,a.cp1255_build),
 **{f'linux_nls_{n}_values_v1':(a.new_graph_root,a.new_build/n) for n in ('cp737','cp775','cp852','cp855','cp857','cp860')}
}
pairs=[];selected_regular=None
for x in current:
 n=x['module'];p=pins['historical_original',n];src=ident(check((a.lib_root/p['path']).read_bytes(),p));old=a.old_build/'cold0'/(n+'.o');oid=ident(old.read_bytes());assert oid['sha256']==x['old_object_sha256'] and oid['sha256'] in held_hashes and oid['sha256'] not in oldobj
 if n=='linux_unaligned_fixed_v1':assert x['object_sha256']==oid['sha256'];selected_regular=dict(module=n,source=src,object=oid,exports=x['exports']);continue
 nr,nb=newpaths[n];rp=pins['selected_alternative',n];newsrc=ident(check((nr/rp['path']).read_bytes(),rp));assert newsrc==x['source'];new=nb/'new0.o';ni=ident(new.read_bytes());assert ni['sha256']==x['object_sha256'] and ni['sha256']!=oid['sha256']
 ab=abi(old);assert ab==abi(new)
 pairs.append(dict(module=n,historical_source=p,historical_object=oid,selected_source=rp,selected_object=ni,identical_abi=ident(ab),same_exports=x['exports'],same_abi_alternative_not_additive=True,old_frozen_membership='HOLD_103',new_separate_membership='QUALIFIED_INDEPENDENT_75'))
assert len(pairs)==10 and sum(len(x['same_exports']) for x in pairs)==55
assert selected_regular is not None
inter=oldexports&newexports;assert inter==set(selected_regular['exports']) and len(inter)==20
fast=next(x for x in selected if set(x['exports'])==inter);assert fast['source']['path']=='src/linux_unaligned_fixed_le64_unrolled_v2.hepta' and fast['object_sha256']==plan['explicit_fast_provider']
fr=pins['frozen_180_fast_variant','linux_unaligned_fixed_le64_unrolled_v2'];check((a.lib_root/fr['path']).read_bytes(),fr)
f=a.old_union_build/'cold_0'/(fast['object_sha256']+'.o');o=ident(f.read_bytes());assert o['sha256']==fast['object_sha256']
ro=a.old_build/'cold0/linux_unaligned_fixed_v1.o';assert abi(ro)==abi(f) and o!=selected_regular['object']
assert len({r['old_object_sha256'] for r in current})==11 and len(held_hashes-{r['old_object_sha256'] for r in current})==92
print(json.dumps(dict(scope=lock['scope'],old_frozen_selected_objects=180,old_frozen_selected_exports=477,old_frozen_held_objects=103,old_frozen_316_635_unchanged=True,independent_objects=11,independent_exports=75,strict_75_independent_pass=True,real_9_independent_typed_sites_preserved=True,old_10_alternative_pairs=pairs,regular_vs_fast_conflict=dict(independent_regular=selected_regular,old_180_fast_object=o,old_180_fast_source=fr,exact_same_abi=ident(abi(ro)),export_intersection=sorted(inter),both_cannot_be_selected_same_graph=True,static_overlap_only_not_new_link=True),other_92_held_metadata_only=True,other_92_objects_opened=0,static_set_cardinality_if_alternative_selection_compatible=len(oldexports|newexports),static_only_not_actual_joined_graph=True,new_link_attempts=0,new_original_c_runs=0,actual_kernel_replacements=0,whole_linux='HOLD',remote_fixed_source_blob_matches=len(remote),resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
