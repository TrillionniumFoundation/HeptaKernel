#!/usr/bin/env python3
"""Independent readback of already executed ordinary machine/link receipt and source stage."""
import argparse,json,hashlib,pathlib as P
p=argparse.ArgumentParser()
for k in ('plan','stage','build'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];d=root/'validation/native-linux-six-pr-ordinary-selected-actual-link-v1-20261224'
r=json.loads((d/'receipt.json').read_text());term=r['terminal_summary'];post=r['post_run_identity_check']
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
parts={}
for n,x in post['shards'].items():
 b=(d/n).read_bytes();assert ident(b)==x;parts[n]=json.loads(b)
def rows(key):return sum([v for n,v in sorted(parts.items()) if n.startswith(key+'-')],[])
machine=rows('machine_object_sizes');rel=dict(rows('actual_plt32_by_object'));sources=rows('remote_source_inputs')
raw=(json.dumps({**term,'machine_object_sizes':machine,'actual_plt32_by_object':rel},sort_keys=True,indent=2)+'\n').encode();assert ident(raw)==post['raw_terminal_receipt']
planroot=a.plan.resolve();p0=planroot/'validation/native-linux-six-pr-ordinary-selected-budget-v1-20261224';pmeta=json.loads((p0/'receipt.json').read_text())
prows={}
for n,x in pmeta['shards'].items():
 b=(p0/n).read_bytes();assert ident(b)==x;prows[n]=json.loads(b)
selected={r['object_sha256']:r for n,v in prows.items() if n.startswith('selected_rows-') for r in v}
held={r['object_sha256'] for n,v in prows.items() if n.startswith('held_rows-') for r in v}
assert len(selected)==180 and len(held)==103 and not set(selected)&held
assert {r['object'] for r in sources}=={r['object_sha256'] for r in machine}==set(rel)==set(selected)
for s in sources:
 p=s['source_identity'];r0=selected[s['object']]['source'];raw=(a.stage/str(s['pr'])/s['path']).read_bytes()
 assert ident(raw)==p==r0['source_identity'] and s['remote_blob']==p['git_blob_sha1'] and s['head']==post['fixed_six_source_heads'][str(s['pr'])]
for m in machine:
 h=m['object_sha256'];u=(a.build/'cold_0'/(h+'.o')).read_bytes();v=(a.build/'cold_1'/(h+'.o')).read_bytes()
 assert u==v and hashlib.sha256(u).hexdigest()==h and len(u)==m['bytes'];assert sum(rel[h].values())==m['actual_plt32_count']
 size=selected[h]['object_actual_bytes'];assert (len(u)==size) if size is not None else (len(u)<=256*1024)
assert {p.stem for p in (a.build/'cold_0').glob('*.o')}=={p.stem for p in (a.build/'cold_1').glob('*.o')}==set(selected)
for i,n in enumerate(('forward','reverse')):
 b=(a.build/(n+'.so')).read_bytes();assert hashlib.sha256(b).hexdigest()==term['ordered_link_images'][i]['sha256'] and len(b)==term['ordered_link_images'][i]['bytes']
assert hashlib.sha256((a.build/'wrong_decimal.o').read_bytes()).hexdigest()==term['actual_controls']['wrong_same_symbol_decimal']['object_sha256']
assert hashlib.sha256((a.build/'wrong_decimal.so').read_bytes()).hexdigest()==term['actual_controls']['wrong_same_symbol_decimal']['linked_sha256']
assert sum(m['actual_abi_record_count'] for m in machine)==793 and sum(m['actual_plt32_count'] for m in machine)==635
assert sum(m['actual_import_count'] for m in machine)==316 and sum(m['actual_export_count'] for m in machine)==477
assert sum(v for k,v in term['positive_smoke_and_refusal_counts'].items() if k!='refusal_no_writes')==292 and term['positive_smoke_and_refusal_counts']['refusal_no_writes']==6
assert min(x['available_bytes'] for x in term['resource_snapshots'])==post['minimum_avail_bytes'] and min(x['available_inodes'] for x in term['resource_snapshots'])==post['minimum_avail_inodes']
assert term['status']=='PASS_ORDINARY_SELECTED_LINK_ONLY' and term['actual_linux_replacements']==0 and term['full_kernel_gate']=='HOLD'
print(json.dumps(dict(verified=True,remote_sources=len(sources),actual_cold_objects=len(machine)*2,held_absent=len(held),actual_machine_abi_records=793,actual_plt32=635,positive_native_calls=292,no_write_refusals=6,exact_raw_terminal_receipt=post['raw_terminal_receipt'],full_linux='HOLD'),sort_keys=True,indent=2))
