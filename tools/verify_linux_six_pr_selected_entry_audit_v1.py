#!/usr/bin/env python3
"""Portable static exact receipt aggregation and actual prebuilt ELF/object identity verification."""
import argparse,collections,hashlib,json,os,pathlib as P,re,subprocess
p=argparse.ArgumentParser()
p.add_argument('--receipt-root',type=P.Path,action='append',required=True)
for k in ('source-stage','build-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-entry-audit-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def locate(pin):
 for root in a.receipt_root:
  f=root/pin['path']
  if f.is_file():
   check(f.read_bytes(),pin);return f
 raise ValueError(pin['path'])
def jsonfile(pin):f=locate(pin);return f,json.loads(f.read_bytes())
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
pf,plan=jsonfile(lock['plan']);parts={n:json.loads(check((pf.parent/n).read_bytes(),v)) for n,v in plan['shards'].items() if n.startswith(('selected_rows-','held_rows-'))}
selected=sum([v for n,v in sorted(parts.items()) if n.startswith('selected_rows-')],[]);held=sum([v for n,v in sorted(parts.items()) if n.startswith('held_rows-')],[])
assert len(selected)==180 and len(held)==103
af,act=jsonfile(lock['actual']);act=act['terminal_summary'];assert act['selected_objects']==180 and act['selected_exports']==477 and act['held_objects']==103
owners={};object_set=set();bylane=collections.Counter();symrows={}
for row in selected:
 h=row['object_sha256'];assert h not in object_set;object_set.add(h)
 f=row['source'];raw=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity'])
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',raw.decode(),re.M)}
 obj=[(a.build_stage/f'cold_{i}'/(h+'.o')).read_bytes() for i in (0,1)];assert obj[0]==obj[1] and hashlib.sha256(obj[0]).hexdigest()==h
 for n in row['exports']:
  assert n not in owners;owners[n]=h;assert n in fs
  symrows[n]=dict(source_path=f['path'],source_pr=f['pr'],object_sha256=h,parameters=fs[n][0],result=fs[n][1],approved_lane_occurrences=row['approved_lane_occurrences'],batches={},raw_values=[])
  for lane in row['approved_lane_occurrences']:bylane[lane]+=1
assert len(owners)==477 and len(object_set)==180 and not object_set&{x['object_sha256'] for x in held}
imgs=[]
for i,path in enumerate((a.forward,a.reverse)):
 raw=path.read_bytes();d=dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw));assert all(act['ordered_link_images'][i][k]==v for k,v in d.items())
 names={l.split()[-1] for l in subprocess.check_output(['nm','-D','--defined-only',str(path)],text=True).splitlines() if l.strip()};assert names==set(owners)
 imgs.append({**d,'actual_defined_dynamic_exports':len(names),'exact_names_match':True})
baseline={'native_linux_sched_proc_stat_sum_lp64_v1':(8,2),'native_linux_times_nsec_to_clock_t_v1':(80,0),'native_linux_sched_meminfo_numeric_fields_lp64_v1':(8,2),'native_linux_sched_stat_tick_line_v1':(24,2),'native_linux_sched_meminfo_decimal_lines_v1':(24,0),'native_linux_blk_diskstat_single_ms_value_v1':(32,0),'native_linux_blk_diskstat_total_ms_value_v1':(8,0),'native_linux_fls64_v1':(16,0),'native_linux_hweight64_value_v1':(16,0),'native_linux_order_base_2_v1':(16,0),'native_linux_bcd2bin_v1':(16,0),'native_linux_get_unaligned_le64_v1':(16,0),'native_linux_blk_stat_mean_scalar_v1':(10,0),'native_linux_sched_calc_load_n_scalar_lp64_v1':(10,0),'native_linux_div_u64_scalar_v1':(8,0)}
runner=locate(lock['baseline_runner']).read_text();assert all(repr(n) in runner for n in baseline)
c=act['positive_smoke_and_refusal_counts'];assert sum(v for k,v in c.items() if k!='refusal_no_writes')==sum(x[0] for x in baseline.values())==292 and c['refusal_no_writes']==sum(x[1] for x in baseline.values())==6
for n,(pos,bad) in baseline.items():assert n in symrows;symrows[n]['batches']['134']=dict(calls=pos+bad,positive=pos,known_refusal=bad)
seen=set(baseline);batches=[dict(batch=134,direct=len(seen),new=len(seen),cumulative=len(seen),calls=298,explicit_positive=292,explicit_refusal=6)]
for ep,batch in zip(lock['extensions'],range(136,145)):
 f,r=jsonfile(ep);t=r['terminal_summary'];rows=[]
 for n,v in sorted(r['shards'].items()):rows+=json.loads(check((f.parent/n).read_bytes(),v))
 entries=dict(rows);assert len(entries)==len(rows)
 raw=(json.dumps({**t,'entries':entries},sort_keys=True,indent=2)+'\n').encode();check(raw,r['exact_raw_receipt'])
 assert t['same_exact_linked_images']==[d['sha256'] for d in imgs] and t['actual_rebuilds']==t['original_C_new_calls']==t['actual_linux_replacements']==0 and t['held_objects']==103
 if batch==136:assert set(t['baseline_direct_exports'])==seen
 calls=0
 for n,e in entries.items():
  x=symrows[n];assert x['object_sha256']==e['object_sha256'] and x['parameters']==e['parameters'] and x['result']==e['result']
  if batch==136:
   pos=e['actual_positive_calls'];bad=e['actual_no_write_or_output_refusals'];count=pos+bad
   assert count==2*len(e['rows'])
   evidence=dict(calls=count,positive=pos,known_refusal=bad)
  else:
   count=e['actual_calls'];assert count==len(e['rows']) and count%2==0
   # Runner emits the same logical rows in forward then reversed object-order image.
   half=count//2;assert e['rows'][:half]==e['rows'][half:]
   evidence=dict(calls=count)
  x['batches'][str(batch)]=evidence;calls+=count
  x['raw_values']+=list({v['expected_raw_u64'] for v in e['rows'] if 'expected_raw_u64' in v})
 if batch==136:assert calls==t['actual_positive_calls']+t['actual_no_write_refusal_calls']
 else:assert calls==t['actual_native_calls']
 new=set(entries)-seen;seen.update(entries)
 assert len(new)==t['new_direct_unique'] and len(seen)==t['cumulative_direct_unique']
 batches.append(dict(batch=batch,direct=len(entries),new=len(new),cumulative=len(seen),calls=calls,raw_receipt_sha256=r['exact_raw_receipt']['sha256']))
assert seen==set(owners)
# The raw-value ambiguity screen is conservative, not a claim of semantic positive-domain proof.
sentinel={2**63,2**64-1,2**64-22,2**64-84,2**64-7}
only=[]
for n,e in symrows.items():
 e['raw_values']=sorted(set(e['raw_values']))
 e['total_direct_calls']=sum(x['calls'] for x in e['batches'].values());assert e['total_direct_calls']>=2
 if e['raw_values'] and set(e['raw_values'])<=sentinel and n not in baseline:only.append(n)
assert not only
end=resource()
print(json.dumps(dict(scope=lock['scope'],exact_selected_objects=180,exact_held_objects_absent=103,actual_exact_dynamic_export_count=477,source_abi_identity_rows=477,actual_cold_object_hash_checks=360,actual_image_symbols_verified=imgs,all_selected_exports_directly_sampled=True,total_direct_calls=sum(x['calls'] for x in batches),total_unique_direct_exports=len(seen),source_lane_occurrence_counts=dict(bylane),batches=batches,raw_sentinel_only_screen=only,raw_sentinel_screen_does_not_prove_all_semantic_domains=True,per_symbol=symrows,resource_before=start,resource_after=end,actual_rebuilds=0,actual_new_native_calls=0,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
