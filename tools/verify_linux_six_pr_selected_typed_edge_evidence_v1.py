#!/usr/bin/env python3
"""No tracing: exact linked call destinations and strictly branchless path evidence."""
import argparse,collections,ctypes as C,hashlib,json,os,pathlib as P,re,struct,subprocess
p=argparse.ArgumentParser()
for k in ('receipt-root','historical-actual-root','source-stage','build-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-edge-evidence-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def load(pin):
 f=a.receipt_root/pin['path'];return f,json.loads(check(f.read_bytes(),pin))
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
pf,plan=load(lock['plan'])
parts={n:json.loads(check((pf.parent/n).read_bytes(),v)) for n,v in plan['shards'].items() if n.startswith(('selected_rows-','held_rows-','source_typed_edges-'))}
rows=lambda prefix:sum([v for n,v in sorted(parts.items()) if n.startswith(prefix)],[])
selected=rows('selected_rows-');held=rows('held_rows-');edges=rows('source_typed_edges-');assert len(selected)==180 and len(held)==103 and len(edges)==316
af,actual=load(lock['actual']);rec=actual['terminal_summary'];rels={}
for n,v in actual['post_run_identity_check']['shards'].items():
 if n.startswith('actual_plt32_by_object-'):rels.update(dict(json.loads(check((a.historical_actual_root/af.parent.name/n).read_bytes(),v))))
assert len(rels)==180 and sum(sum(v.values()) for v in rels.values())==635
ep,ea=load(lock['entry_audit']);er={}
for n,v in ea['shards'].items():er.update(dict(json.loads(check((ep.parent/n).read_bytes(),v))))
assert len(er)==477 and ea['terminal_summary']['total_direct_calls']==2784
runner=check((a.receipt_root/lock['baseline_runner']['path']).read_bytes(),lock['baseline_runner'])
M=(1<<64)-1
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
key=lambda e:(e['caller_object'],e['symbol'],e['provider_object'])
edges={key(e):e for e in edges}
assert len(edges)==316 and all(owners[s]==pr for h,s,pr in edges)
srcsites={};proofs=collections.defaultdict(list);allrel={};sigs={}
def instructions(path):
 out={}
 for l in cmd('objdump','-dw',path).splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\s*([0-9a-f]{2}(?: [0-9a-f]{2})*)\s+([^\s]+)(?:\s+(.*))?$',l)
  if m:out[int(m[1],16)]=(bytes.fromhex(m[2]),m[3],m[4] or '')
 return out
def straight(code,addr):
 result=[];pos=addr
 for _ in range(10000):
  if pos not in code:return None
  b,op,oper=code[pos]
  if op.startswith(('j','loop','retf','sys','int','ud','hlt')):return None
  result.append((pos,b,op,oper))
  if op=='ret':return result
  if op.startswith('ret'):return None
  if op.startswith('call') and (len(b)!=5 or b[0]!=0xe8):return None
  pos+=len(b)
 return None
def target(pc,b):assert len(b)==5 and b[0]==0xe8;return pc+5+int.from_bytes(b[1:],byteorder='little',signed=True)
def finalbytes(img,pc,n):
 b,va,off,size,_=img;assert va<=pc and pc+n<=va+size;return b[off+pc-va:off+pc-va+n]
for h,row in byobj.items():
 f=row['source'];raw=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);text=raw.decode();calls=collections.defaultdict(list);fn=block=''
 for i,line in enumerate(text.splitlines(),1):
  z=re.match(r'fn (\w+)\(',line)
  if z:fn=z[1]
  z=re.match(r'block (\w+)\(',line)
  if z:block=z[1]
  z=re.search(r'call\(.*?\) \{"function":"(\w+)"\}',line)
  if z and z[1] in rels[h]:calls[z[1]].append(dict(function=fn,block=block,line=i))
 assert {n:len(v) for n,v in calls.items()}==rels[h]
 srcsites[h]=calls
 o=a.build_stage/'cold_0'/(h+'.o');o1=a.build_stage/'cold_1'/(h+'.o');b=o.read_bytes();assert hashlib.sha256(b).hexdigest()==h and o1.read_bytes()==b
 va,off,size=text_section(o);assert va==0;rawtext=b[off:off+size];osym=syms(o,False)
 delta=[]
 for img in imgs:
  offsets={img[4][n]-osym[n] for n in row['exports']};assert len(offsets)==1;delta.append(offsets.pop())
 rr=collections.defaultdict(list)
 for l in cmd('readelf','-Wr',o).splitlines():
  m=re.match(r'^([0-9a-f]+)\s+\w+\s+R_X86_64_PLT32\s+\w+\s+(\w+)\s+-\s+4$',l)
  if m:
   loc=int(m[1],16)-1;n=m[2];assert rawtext[loc:loc+5]==b'\xe8\0\0\0\0';dest=[]
   for img,base in zip(imgs,delta):
    pc=base+loc;ins=finalbytes(img,pc,5);assert target(pc,ins)==img[4][n];dest.append(dict(address=pc,opcode=ins.hex(),destination=img[4][n]))
   rr[n].append(dict(object_call_offset=loc,final=dest))
 assert {n:len(v) for n,v in rr.items()}==rels[h]
 allrel[h]=rr
 # Direct HIA exported single-block result SSA dependence; only subsequently
 # admit the machine corresponding wrapper+body if both are straight-line.
 candidates=[]
 for m in re.finditer(r'^fn (\w+)\(([^\n]*?)\) -> \(([^\n]*?)\) effects\([^\n]*\) entry\((\w+)\)\n(.*?)\nend$',text,re.M|re.S):
  n,params,rs,entry,body=m.groups();sigs[n]=([x.split(':')[1] for x in params.split(',') if x],rs)
  if n not in row['exports'] or len(re.findall(r'^block ',body,re.M))!=1:continue
  ret=re.search(r'^  ret\(([^)]*)\)$',body,re.M)
  if not ret:continue
  dep={};cal=[]
  for line in body.splitlines():
   mm=re.match(r'  (\w+):[^ ]+ = (\w+(?:\.\w+)*)\((.*?)\)',line)
   if mm:
    var,op,args=mm.groups();dep[var]=set(x.strip() for x in args.split(','))
    if op=='call':
     c=re.search(r'\{"function":"(\w+)"\}',line)
     if c and c[1] in rr:cal.append((var,c[1]))
  q=set(ret[1].split(','));processed=set()
  while q-processed:
   u=(q-processed).pop();processed.add(u);q.update(dep.get(u,()))
  nc=collections.Counter(c for var,c in cal if var in q);allc=collections.Counter(c for var,c in cal)
  if nc and all(nc[c]==allc[c] for c in nc):candidates.append((n,nc))
 if not candidates:continue
 dis=instructions(o)
 for n,nc in candidates:
  w=straight(dis,osym[n])
  if w is None:continue
  wc=[(pc,b) for pc,b,op,_ in w if op.startswith('call')]
  if len(wc)!=1:continue
  wp,wb=wc[0];bt=target(wp,wb)
  if bt>=osym[n] or any(v['object_call_offset']==wp for x in rr.values() for v in x):continue
  body=straight(dis,bt)
  if body is None:continue
  bodypcs={pc for pc,b,op,oper in body if op.startswith('call')}
  matched={k:[v for v in rr[k] if v['object_call_offset'] in bodypcs] for k in nc}
  if any(len(matched[k])!=nc[k] for k in nc):continue
  # Check every wrapper/internal non-relocated instruction byte remains exact
  # in both linked images, including wrapper call to internal body.
  for img,base in zip(imgs,delta):
   assert target(base+wp,finalbytes(img,base+wp,5))==base+bt
   for pc,ib,op,oper in w+body:
    if any(v['object_call_offset']==pc for vv in rr.values() for v in vv):continue
    assert finalbytes(img,base+pc,len(ib))==ib
  assert er[n]['object_sha256']==h and er[n]['total_direct_calls']>=2
  for k in nc:
   ek=(h,k,owners[k]);proofs[ek].append(dict(export=n,source_return_ssa_depends_on_import=True,object_export_offset=osym[n],wrapper_internal_call_offset=wp,internal_body_start=bt,body_ret_offset=body[-1][0],wrapper_instruction_count=len(w),body_instruction_count=len(body),source_import_calls=nc[k],link_sites=matched[k],prior_actual_direct_calls=er[n]['total_direct_calls'],prior_represented_raw_values=er[n]['raw_values']))
# Unique causal dependency graph paths for the earlier single same-symbol
# mutant; actual model output divergence repeated without rebuilding.
def routes(start,goal):
 results=[]
 def visit(h,x,seen):
  if h==goal:results.append(x);return
  for e in edges:
   if e[0]==h and e[2] not in seen:visit(e[2],x+[e],seen|{e[2]})
 visit(start,[],{start});return results
mut_h=owners['native_linux_num_to_str_at_v1'];mut=rec['actual_controls']['wrong_same_symbol_decimal'];wrong_obj=a.build_stage/'wrong_decimal.o';wrong_so=a.build_stage/'wrong_decimal.so'
assert hashlib.sha256(wrong_obj.read_bytes()).hexdigest()==mut['object_sha256'] and hashlib.sha256(wrong_so.read_bytes()).hexdigest()==mut['linked_sha256'] and mut['actual_two_downstream_disagreements']==2
assert b"raw.replace(needle,b'b_ascii:u64 = const() {\"value\":49}')" in runner
libs=[C.CDLL(str(x.resolve())) for x in (a.forward,a.reverse,wrong_so)]
causal={};mutrows=[]
def fmtcall(lib,n,data):
 f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 inp=C.create_string_buffer(data);before=bytes(inp);o=C.create_string_buffer(b'\x71'*16+b'\x91'*216+b'\x61'*16);prior=bytes(o);got=f(C.addressof(inp),len(data),C.addressof(o)+16,216)
 assert bytes(inp)==before and bytes(o)[:16]==prior[:16] and bytes(o)[232:]==prior[232:] and got<=216
 return got,bytes(o)[16:232]
for name,values,label,want in [('native_linux_sched_stat_tick_line_v1',(42,)*10,b'cpu  \0 \0',b'cpu  '+b' '.join([b'42']*10)+b'\n'),('native_linux_sched_meminfo_decimal_lines_v1',(42,)*5,b''.join(x+b'\0' for x in (b'Active:         ',b'Inactive:       ',b'LowTotal:       ',b'LowFree:        ',b'Slab:           '))+b' kB\n',b''.join(x+b'      42 kB\n' for x in (b'Active:         ',b'Inactive:       ',b'LowTotal:       ',b'LowFree:        ',b'Slab:           ')))]:
 raw=struct.pack('<'+'Q'*len(values),*values)+label;expected=(len(want),want+b'\x91'*(216-len(want)))
 got=[fmtcall(l,name,raw) for l in libs]
 assert got[:2]==[expected,expected] and got[2]!=expected
 paths=routes(owners[name],mut_h);assert len(paths)==1 and len(paths[0])==2
 path=paths[0]
 for e in path:causal.setdefault(e,[]).append(name)
 mutrows.append(dict(export=name,input_hex=raw.hex(),expected=[len(want),expected[1].hex()],actual=[[n,b.hex()] for n,b in got],unique_object_symbol_route=[list(e) for e in path]))
# Close paired ordinary output witnesses for the simple return-flow edges:
# caller and exact direct provider each observed, independent mathematical outputs,
# input perturbation not a machine-code mutation or runtime trace.
K={'u64':C.c_uint64,'i64':C.c_int64,'u32':C.c_uint32,'i32':C.c_int32,'bool':C.c_bool,'u8':C.c_uint8}
paired=[]
def scalar(lib,n,args):
 p,r=sigs[n];f=getattr(lib,n);f.argtypes=[K[x] for x in p];f.restype=K[r];return int(f(*args))&M
def pair(caller,prov,rs):
 edge=(owners[caller],prov,owners[prov]);assert edge in proofs
 records=[]
 for ca,pa,wantp,wantc in rs:
  got=[(scalar(l,caller,ca),scalar(l,prov,pa)) for l in libs[:2]];assert got==[(wantc&M,wantp&M)]*2
  records.append(dict(caller_args=ca,provider_args=pa,expected_caller=wantc&M,expected_provider=wantp&M,observed_both=got))
 assert len(set((r['expected_caller'],r['expected_provider']) for r in records))>1
 paired.append(dict(edge=list(edge),caller=caller,records=records))
def q(c,p,rs):pair('native_linux_'+c+'_v1','native_linux_'+p+'_v1',rs)
q('blk_latency_min_us_value','div_u64_scalar',[((999,),(999,1000),0,0),((1000,),(1000,1000),1,1)])
q('blk_latency_avg_us_value','div64_u64_scalar',[((999,),(999,1000),0,0),((1000,),(1000,1000),1,1)])
q('blk_latency_win_ms_value','div64_u64_scalar',[((999999,),(999999,1000000),0,0),((1000000,),(1000000,1000000),1,1)])
q('ilog2_u64_fallback','fls64',[((8,),(8,),4,3),((16,),(16,),5,4)])
q('ilog2_u32_fallback','fls32',[((8,),(8,),4,3),((16,),(16,),5,4)])
q('bits_per_32','bits_per',[((7,),(7,),3,3),((8,),(8,),4,4)])
q('order_base_2_32','order_base_2',[((8,),(8,),3,3),((9,),(9,),4,4)])
q('is_power_of_2_32','is_power_of_2',[((8,),(8,),1,1),((9,),(9,),0,0)])
q('rounddown_pow2_32_value','rounddown_pow2_value',[((7,),(7,),4,4),((8,),(8,),8,8)])
q('sched_calc_load_n_scalar_lp64','sched_calc_load_scalar_lp64',[((0,1884,2048,0),(0,2048,2048),0,0),((0,1884,2048,1),(0,1884,2048),164,164)])
q('mul_u64_long_add_u64_lo16_value','wide_product_low',[((9,7,3),(9,7,3),66,66),((10,7,3),(10,7,3),73,73)])
q('mul_u64_long_add_u64_hi16_value','wide_product_high',[((9,7,3),(9,7,3),0,0),((M,2,3),(M,2,3),2,2)])
ledger=[]
for ek,e in sorted(edges.items()):
 h,n,pr=ek;rp=proofs.get(ek,[]);cs=causal.get(ek,[])
 ledger.append(dict(**e,source_call_sites=srcsites[h][n],actual_relocated_call_sites=allrel[h][n],mandatory_branchless_normal_return_proofs=rp,previous_and_replayed_unique_mutant_causal_consumers=cs,explicit_paired_numeric_witnesses=[x['caller'] for x in paired if tuple(x['edge'])==ek],execution_instruction_trace_claimed=False,entry_path_status=('MUST_EXECUTE_RETURN_PATH' if rp else 'UNIQUE_MUTANT_CAUSAL_PATH' if cs else 'UNPROVEN_DYNAMIC_EDGE_HOLD')))
assert len(ledger)==316 and sum(len(e['actual_relocated_call_sites']) for e in ledger)==635
observed=set(proofs)|set(causal);siteproof={(v['object_call_offset'],e[0]) for e,l in proofs.items() for p in l for v in p['link_sites']}
end=resource()
print(json.dumps(dict(scope=lock['scope'],actual_selected_objects=180,held_objects=103,typed_object_symbol_provider_edges=316,source_call_sites=635,actual_relocated_machine_call_sites=635,actual_final_call_destinations_verified=1270,actual_normal_return_mandatory_edges=len(proofs),actual_mandatory_call_sites=len(siteproof),unique_mutant_causal_edges=len(causal),distinct_edges_with_mandatory_or_causal_evidence=len(observed),unproven_dynamic_edges=316-len(observed),paired_defined_numeric_exports=len(paired),paired_new_native_calls=len(paired)*2*2*2,mutant_new_native_calls=6,existing_mutant_link_no_new_build=True,paired_observable_rows=paired,mutant_rows=mutrows,edge_ledger=ledger,resource_before=start,resource_after=end,actual_new_builds=0,runtime_instruction_trace_claimed=False,full_kernel='HOLD',actual_linux_replacements=0),sort_keys=True,indent=2))
