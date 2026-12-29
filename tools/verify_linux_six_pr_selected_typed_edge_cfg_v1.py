#!/usr/bin/env python3
"""Conservative machine CFG proof of must-execute import edges on a normal return."""
import argparse,collections,hashlib,json,os,pathlib as P,re,subprocess
p=argparse.ArgumentParser()
for k in ('receipt-root','prior-edge-root','source-stage','build-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-edge-cfg-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def load(pin,root=a.receipt_root):
 f=root/pin['path'];return f,json.loads(check(f.read_bytes(),pin))
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
pf,plan=load(lock['plan']);parts={n:json.loads(check((pf.parent/n).read_bytes(),v)) for n,v in plan['shards'].items() if n.startswith(('selected_rows-','held_rows-','source_typed_edges-'))}
rows=lambda prefix:sum([v for n,v in sorted(parts.items()) if n.startswith(prefix)],[])
selected=rows('selected_rows-');held=rows('held_rows-');edges=rows('source_typed_edges-');assert len(selected)==180 and len(held)==103 and len(edges)==316
af,actual=load(lock['actual']);rec=actual['terminal_summary'];ef,ea=load(lock['entry_audit']);entry={}
for n,v in ea['shards'].items():entry.update(dict(json.loads(check((ef.parent/n).read_bytes(),v))))
assert len(entry)==477 and ea['terminal_summary']['total_direct_calls']==2784
prf,prior=load(lock['prior_edge_receipt'],a.prior_edge_root);old=[]
for n,v in sorted(prior['shards'].items()):
 if n.startswith('edge_ledger-'):old+=json.loads(check((prf.parent/n).read_bytes(),v))
key=lambda e:(e['caller_object'],e['symbol'],e['provider_object'])
old={key(x):x for x in old};assert len(old)==316
def cmd(*args):return subprocess.check_output([str(z) for z in args],text=True)
def text_section(path):
 line=next(l for l in cmd('readelf','-WS',path).splitlines() if re.search(r'\] +\.text +PROGBITS',l))
 fields=line.split('PROGBITS',1)[1].split();return tuple(int(x,16) for x in fields[:3])
def syms(path,dynamic):
 args=['nm']+(['-D'] if dynamic else [])+['--defined-only',path]
 return {l.split()[-1]:int(l.split()[0],16) for l in cmd(*args).splitlines() if len(l.split())==3 and l.split()[1] in ('T','t')}
imgs=[]
for i,path in enumerate((a.forward,a.reverse)):
 b=path.read_bytes();assert hashlib.sha256(b).hexdigest()==rec['ordered_link_images'][i]['sha256']
 va,off,size=text_section(path);imgs.append((b,va,off,size,syms(path,True)))
owners={n:row['object_sha256'] for row in selected for n in row['exports']};byobj={r['object_sha256']:r for r in selected}
assert len(owners)==477 and all(set(v[4])==set(owners) for v in imgs)
edges={key(e):e for e in edges};assert set(edges)==set(old)
def instructions(path):
 out={}
 for l in cmd('objdump','-dw',path).splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\s*([0-9a-f]{2}(?: [0-9a-f]{2})*)\s+([^\s]+)(?:\s+(.*))?$',l)
  if m:out[int(m[1],16)]=(bytes.fromhex(m[2]),m[3],m[4] or '')
 return out
def target(pc,b):
 assert len(b)==5 and b[0]==0xe8;return pc+5+int.from_bytes(b[1:],byteorder='little',signed=True)
def finalbytes(img,pc,n):
 b,va,off,size,_=img;assert va<=pc and pc+n<=va+size;return b[off+pc-va:off+pc-va+n]
def build_cfg(code,begin,end,rel,starts):
 # Actual machine overapproximation: every conditional branch has both
 # successors; impossible paths are deliberately included. Unknown/indirect/
 # out-of-function targets reject the entire function proof.
 paths={};rets=set();imports={};local={};todo=[begin]
 while todo:
  pc=todo.pop()
  if pc in paths:continue
  if not begin<=pc<end or pc not in code:return None
  b,op,oper=code[pc];nxt=pc+len(b);succ=[]
  if op in ('ret','retq'):rets.add(pc)
  elif op=='ud2':pass
  elif op.startswith('call'):
   if len(b)!=5 or b[0]!=0xe8:return None
   if pc in rel:imports[pc]=rel[pc]
   else:
    dst=target(pc,b)
    if dst not in starts:return None
    local[pc]=dst
   succ=[nxt]
  elif op.startswith('j'):
   m=re.match(r'^([0-9a-f]+)\s+<',oper)
   if not m:return None
   dst=int(m[1],16);succ=[dst] if op in ('jmp','jmpq') else [dst,nxt]
  elif op.startswith(('loop','retf','sys','int','hlt')):return None
  else:succ=[nxt]
  paths[pc]=succ;todo.extend(x for x in succ if x not in paths)
 if not rets:return None
 return dict(paths=paths,rets=rets,imports=imports,local=local)
def returns_without(cfg,root,blocked):
 todo=[root];seen=set()
 while todo:
  pc=todo.pop()
  if pc in blocked or pc in seen:continue
  if pc in cfg['rets']:return True
  seen.add(pc);todo.extend(cfg['paths'][pc])
 return False
proof=collections.defaultdict(list);localproof={};checks=collections.Counter();objects=[]
for h,row in byobj.items():
 f=row['source'];check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity'])
 o=a.build_stage/'cold_0'/(h+'.o');o1=a.build_stage/'cold_1'/(h+'.o');b=o.read_bytes();assert hashlib.sha256(b).hexdigest()==h and o1.read_bytes()==b
 va,off,size=text_section(o);assert va==0;raw=b[off:off+size];osym=syms(o,False);rel={}
 for l in cmd('readelf','-Wr',o).splitlines():
  m=re.match(r'^([0-9a-f]+)\s+\w+\s+R_X86_64_PLT32\s+\w+\s+(\w+)\s+-\s+4$',l)
  if m:
   loc=int(m[1],16)-1;assert raw[loc:loc+5]==b'\xe8\0\0\0\0';rel[loc]=m[2]
 expect={v['object_call_offset']:e[1] for e,x in old.items() if e[0]==h for v in x['actual_relocated_call_sites']};assert expect==rel
 # No other machine .text byte is changed by either final linker order.
 for img in imgs:
  offsets={img[4][n]-osym[n] for n in row['exports']};assert len(offsets)==1;base=offsets.pop();linked=bytearray(finalbytes(img,base,len(raw)))
  for loc,n in rel.items():
   assert target(base+loc,linked[loc:loc+5])==img[4][n];linked[loc+1:loc+5]=b'\0'*4
  assert bytes(linked)==raw;checks['whole_text_nonreloc_bytes']+=len(raw)-len(rel)*4;checks['actual_call_targets']+=len(rel)
 if not rel:continue
 code=instructions(o);starts=set(osym[n] for n in row['exports'])
 # Candidate local entry points are positively identified only by a direct
 # non-relocated E8 call. Calls to unparsed addresses will remain unknown.
 for pc,(ib,op,oper) in code.items():
  if op.startswith('call') and len(ib)==5 and ib[0]==0xe8 and pc not in rel:
   dst=target(pc,ib)
   if dst in code:starts.add(dst)
 starts=sorted(starts);cfgs={}
 for i,s in enumerate(starts):
  end=starts[i+1] if i+1<len(starts) else len(raw);g=build_cfg(code,s,end,rel,set(starts))
  if g is not None:cfgs[s]=g
 checks['candidate_function_starts']+=len(starts);checks['parsed_returning_functions']+=len(cfgs);checks['unknown_or_no_return_function_starts']+=len(starts)-len(cfgs)
 symbols=set(rel.values());summaries={s:set() for s in cfgs};certs={};iteration=0
 # Least fixed point: local call summary is admissible only if already
 # established at the previous iteration; no vacuous or circular proof.
 while True:
  iteration+=1;new={}
  for s,g in cfgs.items():
   for n in symbols-summaries[s]:
    direct={pc for pc,v in g['imports'].items() if v==n};via={pc:dst for pc,dst in g['local'].items() if n in summaries.get(dst,set())};blocked=direct|set(via)
    if blocked and not returns_without(g,s,blocked):
     new[s,n]=dict(iteration=iteration,entry=s,function_reachable_instructions=len(g['paths']),normal_ret_sites=sorted(g['rets']),direct_import_call_sites=sorted(direct),necessary_call_to_proven_local_function=[dict(call_offset=pc,callee_entry=dst) for pc,dst in sorted(via.items())],block_set_has_no_normal_return=True)
  if not new:break
  for (s,n),c in new.items():summaries[s].add(n);certs[s,n]=c
  assert iteration<=len(starts)*len(symbols)+1
 for n in row['exports']:
  s=osym[n];actual=entry[n]['total_direct_calls'];assert actual>=2
  for sym in sorted(summaries.get(s,set())):
   e=(h,sym,owners[sym]);assert e in old
   # Store the exact supporting finite local proof DAG, not all possible
   # instructions or every physical call site as if dynamically executed.
   pending=[s];certset={}
   while pending:
    at=pending.pop()
    if at in certset:continue
    c=certs[at,sym];certset[at]=c
    for via in c['necessary_call_to_proven_local_function']:
     child=certs[via['callee_entry'],sym];assert child['iteration']<c['iteration'];pending.append(via['callee_entry'])
   proof[e].append(dict(export=n,prior_actual_normal_return_calls=actual,prior_output_raw_values=entry[n]['raw_values'],proof_chain=sorted(certset.values(),key=lambda c:(c['iteration'],c['entry']))))
 objects.append(dict(object_sha256=h,source=f['path'],candidate_function_starts=len(starts),parsed_returning_functions=len(cfgs),fixed_point_iterations=iteration,proven_function_import_summaries=len(certs)))
# Preserve earlier exact branchless evidence and existing unique mutant causal
# evidence. The new CFG proof only contributes edges newly proved mandatory on
# normal return, no claims of all physical sites executing or runtime tracing.
prev_mand={e for e,x in old.items() if x['mandatory_branchless_normal_return_proofs']};prev_cause={e for e,x in old.items() if x['previous_and_replayed_unique_mutant_causal_consumers']};prev=prev_mand|prev_cause
assert len(prev)==prior['terminal_summary']['distinct_edges_with_mandatory_or_causal_evidence']
allproof=set(proof)|prev
ledger=[]
for e in sorted(edges):
 r=edges[e];ps=proof.get(e,[])
 ledger.append(dict(**r,machine_cfg_mandatory_normal_return_proofs=ps,prior_branchless_mandatory=e in prev_mand,prior_unique_mutant_causal=e in prev_cause,status='MUST_EXECUTE_ON_NORMAL_RETURN' if ps else 'PREVIOUS_MANDATORY_OR_CAUSAL' if e in prev else 'UNPROVEN_DYNAMIC_EDGE_HOLD'))
assert len(allproof)<=316 and len(ledger)==316 and checks['actual_call_targets']==1270
end=resource()
print(json.dumps(dict(scope=lock['scope'],actual_selected_objects=180,held_objects=103,typed_object_symbol_provider_edges=316,actual_machine_call_sites=635,actual_final_targets_verified=checks['actual_call_targets'],actual_non_relocation_text_bytes_exact_across_two_images=checks['whole_text_nonreloc_bytes'],candidate_function_starts=checks['candidate_function_starts'],parsed_returning_functions=checks['parsed_returning_functions'],unknown_or_no_return_function_starts=checks['unknown_or_no_return_function_starts'],new_cfg_proof_distinct_edges=len(proof),old_branchless_edges=len(prev_mand),old_causal_edges=len(prev_cause),additional_distinct_edges=len(set(proof)-prev),cumulative_actual_mandatory_or_causal_edges=len(allproof),remaining_unproven_dynamic_edges=316-len(allproof),actual_entry_returns_already_observed_for_each_proof=True,actual_new_native_calls=0,actual_new_builds=0,runtime_instruction_trace_claimed=False,actual_linux_replacements=0,whole_linux='HOLD',objects=objects,edge_ledger=ledger,resource_before=start,resource_after=end),sort_keys=True,indent=2))
