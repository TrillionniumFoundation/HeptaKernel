#!/usr/bin/env python3
"""Portable read-only verification of fixed ordinary selection and hard disk budget."""
import argparse,collections,hashlib,json,pathlib as P,re
p=argparse.ArgumentParser();p.add_argument('--scan',type=P.Path,required=True);p.add_argument('--delta',type=P.Path,required=True);p.add_argument('--source-root',action='append',required=True,help='PR=/path/to/source/tree (repeat)');args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];recdir=root/'validation/native-linux-six-pr-ordinary-selected-budget-v1-20261224'
lock=json.loads((root/'compatibility/native-linux-six-pr-ordinary-selected-budget-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,expected):
 assert all(expected[k]==v for k,v in ident(b).items()),'exact input identity mismatch'
 return json.loads(b)
base=check((args.scan/'receipt.json').read_bytes(),lock['base_scan_receipt']);delta=check(args.delta.read_bytes(),lock['delta_receipt'])
for name,x in base['shards'].items():
 b=(args.scan/name).read_bytes();assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256']
plan=check((recdir/'receipt.json').read_bytes(),lock['plan_receipt'])
assert plan['shards']==lock['shards'] and not plan['actual_link_started'] and plan['full_linux']=='HOLD'
parts={n:check((recdir/n).read_bytes(),x) for n,x in lock['shards'].items()}
def rows(prefix):return sum([parts[n] for n in sorted(parts) if n.startswith(prefix+'-')],[])
selected=rows('selected_rows');held=rows('held_rows');types=rows('source_typed_edges')
assert len(selected)==180 and len(held)==103 and len(types)==316
frozen=sum([json.loads(x.read_text()) for x in sorted(args.scan.glob('manifest_rows-*.json'))],[])
allids={r['object_sha256'] for r in frozen};sids={r['object_sha256'] for r in selected};hids={r['object_sha256'] for r in held}
assert len(allids)==283 and sids|hids==allids and not sids&hids
assert plan['explicit_fast_provider'] in sids and plan['held_regular_provider'] in hids
roots=collections.defaultdict(list)
for arg in args.source_root:
 pr,path=arg.split('=',1);roots[int(pr)].append(P.Path(path))
decl_exports={};decl_imports={};source_bytes=0
def sig(params,res,eff):return (tuple(params),tuple(res.split(',') if res else []),tuple(sorted(eff.split(',') if eff else [])))
for r in selected:
 h=r['object_sha256'];s=r['source'];assert s is not None
 candidates=[x/s['path'] for x in roots[s['pr']] if (x/s['path']).is_file()]
 b=next((x.read_bytes() for x in candidates if ident(x.read_bytes())==s['source_identity']),None);assert b is not None,(s['pr'],s['path'])
 assert ident(b)['sha256']==r['source_sha256'];source_bytes+=len(b)
 t=b.decode();ex=set(re.search(r'^exports\((.*?)\)',t,re.M).group(1).split(','));assert ex==set(r['exports'])
 fs={n:sig([x.split(':')[1] for x in a.split(',') if x],res,eff) for n,a,res,eff in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 for n in ex:assert n not in decl_exports;decl_exports[n]=(h,fs[n])
 decl_imports[h]={n:sig(a.split(',') if a else [],res,eff) for n,a,res,eff in re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
actual=[]
for h,imports in decl_imports.items():
 for n,sig_ in imports.items():
  ph,exp=decl_exports[n];assert sig_==exp
  actual.append(dict(caller_object=h,provider_object=ph,symbol=n,parameters=list(sig_[0]),results=list(sig_[1]),effects=list(sig_[2])))
assert len(decl_exports)==477 and sorted(actual,key=lambda x:(x['caller_object'],x['symbol']))==types
assert source_bytes==plan['actual_selected_source_bytes']
known=sum(r['object_actual_bytes'] or 0 for r in selected);unknown=sum(r['object_actual_bytes'] is None for r in selected)
assert known==plan['actual_known_object_bytes'] and unknown==len(plan['unknown_measured_object_sizes'])==11
cap=plan['unknown_object_future_hard_cap_bytes_each'];obj=known+unknown*cap
budget=source_bytes+2*obj+2*plan['linked_future_cap_bytes_each']+plan['misc_future_cap_bytes']
assert obj==plan['object_budget_upper_bytes'] and budget==plan['total_future_disk_budget_bytes']<=50*1024*1024
print(json.dumps(dict(verified=True,selected_objects=len(selected),declared_exports=len(decl_exports),typed_edges=len(actual),source_bytes=source_bytes,known_measured_object_bytes=known,unknown_object_sizes=unknown,future_disk_budget_upper_bytes=budget,actual_link_started=False,full_linux='HOLD'),indent=2,sort_keys=True))
