#!/usr/bin/env python3
"""Fixed pure scalar return exclusion: overapproximate all call-avoiding machine paths."""
import argparse,collections,ctypes as C,hashlib,json,math,os,pathlib as P,re,subprocess
p=argparse.ArgumentParser()
for k in ('receipt-root','cfg-root','build-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-edge-conditioned-v1-lock.json').read_text())
M=(1<<64)-1
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,pin):assert all(pin[k]==v for k,v in ident(b).items());return b
def load(pin,root):
 f=root/pin['path'];return f,json.loads(check(f.read_bytes(),pin))
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
pf,plan=load(lock['plan'],a.receipt_root);selected=sum([json.loads(check((pf.parent/n).read_bytes(),v)) for n,v in sorted(plan['shards'].items()) if n.startswith('selected_rows-')],[]);assert len(selected)==180
af,actual=load(lock['actual'],a.receipt_root);act=actual['terminal_summary']
cf,cfg_receipt=load(lock['cfg_receipt'],a.cfg_root);ledger=sum([json.loads(check((cf.parent/n).read_bytes(),v)) for n,v in sorted(cfg_receipt['shards'].items()) if n.startswith('edge_ledger-')],[])
pre={(e['caller_object'],e['symbol'],e['provider_object']):e for e in ledger};assert len(pre)==316
owners={n:r['object_sha256'] for r in selected for n in r['exports']};assert len(owners)==477
byobj={r['object_sha256']:r for r in selected}
def cmd(*args):return subprocess.check_output([str(z) for z in args],text=True)
def text_section(path):
 line=next(l for l in cmd('readelf','-WS',path).splitlines() if re.search(r'\] +\.text +PROGBITS',l))
 return tuple(int(x,16) for x in line.split('PROGBITS',1)[1].split()[:3])
def syms(path,dynamic):
 args=['nm']+(['-D'] if dynamic else [])+['--defined-only',path]
 return {l.split()[-1]:int(l.split()[0],16) for l in cmd(*args).splitlines() if len(l.split())==3 and l.split()[1] in ('T','t')}
imgs=[]
for i,path in enumerate((a.forward,a.reverse)):
 b=path.read_bytes();assert hashlib.sha256(b).hexdigest()==act['ordered_link_images'][i]['sha256'];va,off,size=text_section(path);imgs.append((b,va,off,size,syms(path,True)))
def finalbytes(img,pc,n):
 b,va,off,size,_=img;assert va<=pc and pc+n<=va+size;return b[off+pc-va:off+pc-va+n]
def instructions(path):
 out={}
 for l in cmd('objdump','-dw',path).splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\s*([0-9a-f]{2}(?: [0-9a-f]{2})*)\s+([^\s]+)(?:\s+(.*))?$',l)
  if m:out[int(m[1],16)]=(bytes.fromhex(m[2]),m[3],m[4] or '')
 return out
def target(pc,b):assert len(b)==5 and b[0]==0xe8;return pc+5+int.from_bytes(b[1:],byteorder='little',signed=True)
# Only an exact narrow x64 scalar abstract subset is admitted. Unknown values
# are top. Pointer values are abstract stack identities, never dereferenced
# addresses. No actual instructions or external calls are executed here.
regs64=('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15')
aliases={x:(x,64) for x in regs64}
for n in ('a','b','c','d'):
 aliases['e'+n+'x']=('r'+n+'x',32);aliases[n+'x']=('r'+n+'x',16);aliases[n+'l']=('r'+n+'x',8)
for n in ('si','di','bp','sp'):
 aliases['e'+n]=('r'+n,32);aliases[n]=('r'+n,16);aliases[n+'l']=('r'+n,8)
for i in range(8,16):
 for s,w in [('d',32),('w',16),('b',8)]:aliases[f'r{i}{s}']=(f'r{i}',w)
def ptradd(a,b):
 if isinstance(a,tuple) and isinstance(b,int):return (a[0],a[1]+b)
 if isinstance(a,int) and isinstance(b,int):return (a+b)&M
 return None
def memaddr(reg,op):
 z=re.fullmatch(r'(-?0x[0-9a-f]+)?\(%([a-z0-9]+)\)',op)
 if not z:raise ValueError('unmodeled memory syntax '+op)
 d=int(z[1],16) if z[1] else 0;v=reg.get(z[2]);return ptradd(v,d)
def read(reg,mem,op):
 if op.startswith('$'):return int(op[1:],0)&M
 if op.startswith('%'):
  base,w=aliases[op[1:]];v=reg.get(base)
  return v if w==64 else v&((1<<w)-1) if isinstance(v,int) else None
 adr=memaddr(reg,op)
 if adr is None:return None
 if isinstance(adr,tuple) and adr[0]=='inner':assert adr[1]<=-8
 return mem.get(adr)
def write(reg,mem,op,val,srcwidth=64):
 if op.startswith('%'):
  k,w=aliases[op[1:]]
  if w==64:reg[k]=val
  elif w==32:reg[k]=val&0xffffffff if isinstance(val,int) else None
  else:
   old=reg.get(k);mask=(1<<w)-1
   reg[k]=(old&~mask)|(val&mask) if isinstance(old,int) and isinstance(val,int) else None
  return
 adr=memaddr(reg,op)
 if not isinstance(adr,tuple) or srcwidth!=64:raise ValueError('unknown or partial memory store')
 if adr[0]=='inner':assert adr[1]<=-8
 # Concrete modeled slots must not overlap; a store at unknown width/address
 # cannot be silently skipped.
 if any(k[0]==adr[0] and 0<abs(k[1]-adr[1])<8 for k in mem):raise ValueError('overlap')
 mem[adr]=val
def run_ins(reg,mem,op,oper):
 args=oper.split(',') if oper else [];args=[x.strip() for x in args]
 if op=='push' and args==['%rbp']:
  reg['rsp']=ptradd(reg.get('rsp'),-8);write(reg,mem,'(%rsp)',reg.get('rbp'));return
 if op in ('leave','ret','retq'):return
 if op in ('mov','movabs','movq','movl'):
  v=read(reg,mem,args[0]);w=aliases[args[0][1:]][1] if args[0].startswith('%') else 64 if op in ('mov','movabs','movq') else 32
  write(reg,mem,args[1],v,w);return
 if op.startswith(('movz','movs')):
  # This narrow proof never relies on a sign-extension from an unknown.
  v=read(reg,mem,args[0]);write(reg,mem,args[1],v if op.startswith('movz') else None);return
 if op=='lea':
  write(reg,mem,args[1],memaddr(reg,args[0]));return
 if op.startswith('set'):
  write(reg,mem,args[0],None);return
 if op.startswith(('cmp','test','nop')):return
 if op in ('and','or','xor','add','sub','imul','shl','shr','sar'):
  x=read(reg,mem,args[0]);y=read(reg,mem,args[1]);v=None
  if op in ('add','sub') and isinstance(y,tuple) and isinstance(x,int):v=ptradd(y,x if op=='add' else -x)
  elif isinstance(x,int) and isinstance(y,int):
   if op=='and':v=x&y
   elif op=='or':v=x|y
   elif op=='xor':v=x^y
   elif op=='add':v=(y+x)&M
   elif op=='sub':v=(y-x)&M
   elif op=='imul':v=(x*y)&M
   elif op=='shl':v=(y<<(x&63))&M
   elif op=='shr':v=y>>(x&63)
   elif op=='sar':v=((y-(1<<64) if y>>63 else y)>>(x&63))&M
  write(reg,mem,args[1],v);return
 raise ValueError('unmodeled instruction '+op)
def cfg(code,begin,end,rel):
 # direct branches conservatively both paths, regardless of supplied flags;
 # no abstract interpretation of actual condition flags required.
 nodes={};rets=set();todo=[begin]
 while todo:
  pc=todo.pop()
  if pc in nodes:continue
  assert begin<=pc<end and pc in code
  b,op,oper=code[pc];nxt=pc+len(b)
  if op in ('ret','retq'):succ=[];rets.add(pc)
  elif op=='ud2':succ=[]
  elif op.startswith('j'):
   m=re.match(r'^([0-9a-f]+)\s+<',oper);assert m
   dst=int(m[1],16);succ=[dst] if op in ('jmp','jmpq') else [dst,nxt]
  else:succ=[nxt]
  nodes[pc]=succ;todo.extend(x for x in succ if x not in nodes)
 return nodes,rets
def no_call_return(code,root,end,blocked,reg,mem,outptr):
 graph,rets=cfg(code,root,end,{});back=collections.defaultdict(set)
 for v,su in graph.items():
  if v in blocked:continue
  for n in su:
   if n not in blocked:back[n].add(v)
 live=set();todo=[n for n in rets if n not in blocked]
 while todo:
  v=todo.pop()
  if v in live:continue
  live.add(v);todo.extend(back[v]-live)
 assert root in live # nonvacuous: at least one call-avoiding normal return
 outcomes=[];paths=[];todo=[(root,dict(reg),dict(mem),[])]
 while todo:
  pc,r,m,path=todo.pop()
  if pc not in live:continue
  assert pc not in path and len(path)<2048 # only finite acyclic admitted paths
  ib,op,oper=code[pc];path=path+[pc]
  if op in ('ret','retq'):
   value=m.get(outptr);assert isinstance(value,int);outcomes.append(value);paths.append(path);continue
  assert not op.startswith('call') # unknown intervening call: proof HOLD
  if op=='leave':assert code[pc+len(ib)][1] in ('ret','retq')
  if not op.startswith('j'):run_ins(r,m,op,oper)
  for v in graph[pc]:
   if v in live:todo.append((v,dict(r),dict(m),path))
 assert outcomes;return sorted(set(outcomes)),paths
def wrapper(code,os,values):
 regs={};mem={};regs['rsp']=('outer',0)
 for k,v in zip(('rdi','rsi','rdx','rcx','r8','r9'),values):regs[k]=v&M
 pc=os;path=[]
 while True:
  ib,op,oper=code[pc];path.append(pc)
  if op.startswith('call'):break
  assert not op.startswith(('j','ret'));run_ins(regs,mem,op,oper);pc+=len(ib)
 body=target(pc,ib);post=pc+len(ib);ip,optr=regs['rdi'],regs['rsi'];assert isinstance(ip,tuple) and isinstance(optr,tuple) and ip!=optr
 assert ip[0]==optr[0]==regs['rsp'][0]=='outer' and regs['rsp'][1]<=ip[1]<0 and regs['rsp'][1]<=optr[1]<0
 assert all(k[0]=='outer' and regs['rsp'][1]<=k[1]<0 for k in mem)
 # Exact wrapper suffix must load the same output location into RAX and return.
 ib1,op1,oper1=code[post];assert op1=='mov';src,dst=oper1.split(',');assert dst.strip()=='%rax' and memaddr(regs,src.strip())==optr
 nxt=post+len(ib1);b2,op2,_=code[nxt];assert op2=='leave';assert code[nxt+len(b2)][1] in ('ret','retq')
 return body,dict(rdi=ip,rsi=optr,rsp=('inner',0)),mem,optr,path
libs=[C.CDLL(str(x.resolve())) for x in (a.forward,a.reverse)]
K={'u64':C.c_uint64,'u32':C.c_uint32}
def scalar(lib,n,params,args):
 f=getattr(lib,n);f.argtypes=[K[x] for x in params];f.restype=C.c_uint64;return int(f(*args))&M
rows=[];proved=set();provider_calls=0
cases=[
 # both exact LCM general branches: no-call outcomes 0, valid branches nonzero
 ('native_linux_lcm32_linked_v1',['u64','u64'],(12,18),(0,18),36,0,['native_linux_gcd32_v1','native_linux_div64_u64_scalar_v1']),
 ('native_linux_lcm64_linked_v1',['u64','u64'],(12,18),(0,18),36,0,['native_linux_gcd64_v1','native_linux_div64_u64_scalar_v1']),
 # supplied old/observed mean, no-call arm returns copied old value;
 # independent modulo arithmetic for nonzero explicit total.
 ('native_linux_blk_stat_mean_scalar_v1',['u64','u64','u32','u32'],(9,100,2,4),(9,100,2,2),29,9,['native_linux_div_u64_scalar_v1']),
]
for n,params,args,bypass,want,bwant,imports in cases:
 h=owners[n];o=a.build_stage/'cold_0'/(h+'.o');raw=o.read_bytes();assert hashlib.sha256(raw).hexdigest()==h
 va,off,sz=text_section(o);ob=raw[off:off+sz];assert va==0;osym=syms(o,False);code=instructions(o);rel={}
 for l in cmd('readelf','-Wr',o).splitlines():
  m=re.match(r'^([0-9a-f]+)\s+\w+\s+R_X86_64_PLT32\s+\w+\s+(\w+)\s+-\s+4$',l)
  if m:rel[int(m[1],16)-1]=m[2]
 for img in imgs:
  bases={img[4][s]-osym[s] for s in byobj[h]['exports']};assert len(bases)==1;base=bases.pop();linked=bytearray(finalbytes(img,base,len(ob)))
  for pos,s in rel.items():assert target(base+pos,linked[pos:pos+5])==img[4][s];linked[pos+1:pos+5]=b'\0'*4
  assert bytes(linked)==ob
 args_body=wrapper(code,osym[n],args);bypass_body=wrapper(code,osym[n],bypass);assert args_body[0]==bypass_body[0]
 ends=set(osym.values())
 for pc,(ib,op,oper) in code.items():
  if op.startswith('call') and pc not in rel and len(ib)==5 and ib[0]==0xe8:ends.add(target(pc,ib))
 body,regs,mem,outptr,wpath=args_body;end=min(z for z in ends if z>body)
 assert (want,bwant)==(math.lcm(*args),math.lcm(*bypass)) if 'lcm' in n else (want,bwant)==((args[0]*args[2]+args[1])//args[3],bypass[0])
 actual_values=[(scalar(l,n,params,args),scalar(l,n,params,bypass)) for l in libs];assert actual_values==[(want,bwant)]*2
 for sym in imports:
  edge=(h,sym,owners[sym]);assert edge in pre and pre[edge]['status']=='UNPROVEN_DYNAMIC_EDGE_HOLD'
  blocked={pos for pos,s in rel.items() if s==sym and body<=pos<end};assert blocked
  noargs,paths=no_call_return(code,body,end,blocked,regs,mem,outptr)
  bb,br,bm,bo,bw=bypass_body;bn,paths2=no_call_return(code,bb,end,blocked,br,bm,bo)
  assert want not in noargs and bwant in bn
  if 'gcd' in sym:pargs=args;ptypes=['u64','u64'];pval=math.gcd(*args)
  elif 'lcm' in n:pargs=(args[0],math.gcd(*args));ptypes=['u64','u64'];pval=pargs[0]//pargs[1]
  else:pargs=((args[0]*args[2]+args[1])&M,args[3]);ptypes=['u64','u32'];pval=pargs[0]//pargs[1]
  pav=[scalar(l,sym,ptypes,pargs) for l in libs];assert pav==[pval,pval];provider_calls+=2
  proved.add(edge);rows.append(dict(provider_independent_args=pargs,provider_expected=pval,provider_actual_both=pav,edge=list(edge),export=n,params=params,defined_args=args,bypass_args=bypass,expected_defined=want,expected_bypass=bwant,actual_both=actual_values,wrapper_path=wpath,body_entry=body,body_end=end,call_offsets_blocked=sorted(blocked),defined_no_call_possible_returns=noargs,bypass_no_call_possible_returns=bn,no_call_return_paths=paths,bypass_no_call_return_paths=paths2,all_conditional_branches_overapproximated=True,unknown_paths_accepted=False,normal_return_contradiction_requires_edge_for_defined_fixture=True))
end=resource();print(json.dumps(dict(scope=lock['scope'],prior_mandatory_or_causal=cfg_receipt['terminal_summary']['cumulative_actual_mandatory_or_causal_edges'],new_proved_distinct_edges=len(proved),cumulative_mandatory_or_causal=cfg_receipt['terminal_summary']['cumulative_actual_mandatory_or_causal_edges']+len(proved),remaining_unproven_dynamic_edges=316-cfg_receipt['terminal_summary']['cumulative_actual_mandatory_or_causal_edges']-len(proved),actual_new_native_calls=len(cases)*2*2+provider_calls,selected_objects=180,held_objects=103,rows=rows,actual_new_builds=0,runtime_instruction_trace_claimed=False,actual_linux_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),sort_keys=True,indent=2))
