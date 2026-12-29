#!/usr/bin/env python3
"""Fixed pure scalar return exclusion: overapproximate all call-avoiding machine paths."""
import argparse,collections,ctypes as C,hashlib,json,math,os,pathlib as P,re,subprocess,traceback
from dataclasses import dataclass
p=argparse.ArgumentParser()
for k in ('receipt-root','cfg-root','condition-root','condition-v2-root','condition-v3-root','byteorder-root','view-root','local-view-root','local-scalar-root','cross-scalar-root','cross-view-root','mode-root','views3-root','math-root','sched-root','schedformat-root','schednumeric-root','bittemp-root','format-root','copy-root','bytecross-root','mathgrid-root','mathgrid2-root','zero-count-root','build-stage','forward','reverse'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-six-pr-selected-typed-edge-condition-zeroidiom-v1-lock.json').read_text())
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
@dataclass(frozen=True)
class Partial:
 value:int
 bits:int

WIDTH={'bool':8,'u8':8,'u32':32,'i32':32,'u64':64,'i64':64}
def normret(v,t):
 w=WIDTH[t]
 if isinstance(v,Partial):
  if v.bits<w:return None
  v=v.value
 if not isinstance(v,int):return None
 v&=(1<<w)-1
 if t=='bool':return int(bool(v))
 if t.startswith('i') and v>>(w-1):return (v-(1<<w))&M
 return v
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
 z=re.fullmatch(r'(-?0x[0-9a-f]+)?\(%([a-z0-9]+)(?:,%([a-z0-9]+),([1248]))?\)',op)
 if not z:raise ValueError('unmodeled memory syntax '+op)
 d=int(z[1],16) if z[1] else 0;v=reg.get(z[2])
 if z[3]:
  index=reg.get(z[3]);
  if not isinstance(index,int):return None
  d+=index*int(z[4])
 return ptradd(v,d)
VIEW_LENGTHS={};VIEW_WRITABLE=set()
def read(reg,mem,op,width=64):
 if op.startswith('$'):return int(op[1:],0)&M
 if op.startswith('%'):
  base,w=aliases[op[1:]];v=reg.get(base)
  if w==64:return v
  if isinstance(v,Partial):return (v.value&((1<<w)-1)) if v.bits>=w else v
  return v&((1<<w)-1) if isinstance(v,int) else None
 adr=memaddr(reg,op)
 if adr is None:return None
 if isinstance(adr,tuple) and adr[0]=='stack':assert adr[1]<=0 and isinstance(reg.get('rsp'),tuple) and reg['rsp'][0]=='stack' and reg['rsp'][1]<=adr[1]
 if isinstance(adr,tuple) and adr[0] in VIEW_LENGTHS:
  n=width//8;assert width in (8,16,32,64) and 0<=adr[1]<=VIEW_LENGTHS[adr[0]]-n
  bs=[mem.get((adr[0],adr[1]+i)) for i in range(n)]
  return int.from_bytes(bytes(bs),'little') if all(isinstance(v,int) and 0<=v<=255 for v in bs) else None
 v=mem.get(adr)
 if width==64:return v
 if isinstance(v,int):return v&((1<<width)-1)
 if isinstance(v,Partial):return v.value&((1<<width)-1) if v.bits>=width else v
 return None
def write(reg,mem,op,val,srcwidth=64):
 if op.startswith('%'):
  k,w=aliases[op[1:]]
  if w==64:reg[k]=val
  elif w==32:
   if isinstance(val,Partial):reg[k]=val.value&0xffffffff if val.bits>=32 else val
   else:reg[k]=val&0xffffffff if isinstance(val,int) else None
  else:
   old=reg.get(k);mask=(1<<w)-1
   if isinstance(val,int):
    if isinstance(old,int):reg[k]=(old&~mask)|(val&mask)
    elif isinstance(old,Partial) and old.bits>=w:reg[k]=Partial((old.value&~mask)|(val&mask),old.bits)
    else:reg[k]=Partial(val&mask,w)
   elif isinstance(val,Partial):reg[k]=Partial(val.value&((1<<min(w,val.bits))-1),min(w,val.bits))
   else:reg[k]=None
  return
 adr=memaddr(reg,op)
 if isinstance(adr,tuple) and adr[0] in VIEW_LENGTHS:
  assert adr[0] in VIEW_WRITABLE and srcwidth in (8,16,32,64)
  n=srcwidth//8;assert 0<=adr[1]<=VIEW_LENGTHS[adr[0]]-n
  for i in range(n):mem[adr[0],adr[1]+i]=(val>>(8*i))&255 if isinstance(val,int) else None
  return
 if not isinstance(adr,tuple) or srcwidth!=64:raise ValueError('unknown or partial stack store')
 if adr[0]=='stack':assert adr[1]<0 and isinstance(reg.get('rsp'),tuple) and reg['rsp'][0]=='stack' and reg['rsp'][1]<=adr[1]
 # Concrete modeled slots must not overlap; a store at unknown width/address
 # cannot be silently skipped.
 if any(k[0]==adr[0] and 0<abs(k[1]-adr[1])<8 for k in mem):raise ValueError('overlap')
 mem[adr]=val

def flags_for(op,x,y,w):
 mask=(1<<w)-1;sign=1<<(w-1);x&=mask;y&=mask
 if op.startswith('cmp'):
  z=(y-x)&mask;cf=y<x;of=bool((y^x)&(y^z)&sign)
 else:
  assert op.startswith('test');z=x&y;cf=False;of=False
 return dict(ZF=z==0,SF=bool(z&sign),CF=cf,OF=of,PF=(z&255).bit_count()%2==0)
def cond(flags,code):
 if flags is None:return None
 z,s,c,o,p=(flags[k] for k in ('ZF','SF','CF','OF','PF'))
 mp={'e':z,'z':z,'ne':not z,'nz':not z,'b':c,'c':c,'nae':c,'ae':not c,'nb':not c,'nc':not c,'be':c or z,'na':c or z,'a':not c and not z,'nbe':not c and not z,'s':s,'ns':not s,'o':o,'no':not o,'l':s!=o,'nge':s!=o,'ge':s==o,'nl':s==o,'le':z or s!=o,'ng':z or s!=o,'g':not z and s==o,'nle':not z and s==o,'p':p,'pe':p,'np':not p,'po':not p}
 return mp.get(code)
for w in (8,16,32,64):
 hi=1<<(w-1);mask=(1<<w)-1
 assert cond(flags_for('cmp',1,0,w),'b') and cond(flags_for('cmp',0,1,w),'a')
 assert cond(flags_for('cmp',1,hi,w),'o') and cond(flags_for('cmp',1,hi,w),'l')
 assert cond(flags_for('cmp',mask,mask,w),'e') and cond(flags_for('test',0,mask,w),'z')
 assert cond(flags_for('test',1,1,w),'np')

def run_ins(reg,mem,op,oper):
 # Conservative ordinary string move only, no host pointer or live memory.
 if op=='xor' and (mzero:=re.fullmatch(r'(%[a-z0-9]+),\1',oper)):
  assert mzero[1][1:] in aliases and aliases[mzero[1][1:]][1] in (32,64)
  write(reg,mem,mzero[1],0);reg['_flags']=None;return
 if op=='cld':
  assert not oper;reg['_df']=0;return
 if op=='rep':
  assert oper=='movsb %ds:(%rsi),%es:(%rdi)' and reg.get('_df')==0
  src=reg.get('rsi');dst=reg.get('rdi');n=reg.get('rcx')
  assert isinstance(src,tuple) and isinstance(dst,tuple) and src[0] in VIEW_LENGTHS and dst[0] in VIEW_WRITABLE and src[0]!=dst[0]
  assert isinstance(n,int) and 0<=n<=4096
  assert 0<=src[1]<=VIEW_LENGTHS[src[0]]-n and 0<=dst[1]<=VIEW_LENGTHS[dst[0]]-n
  for i in range(n):
   v=mem.get((src[0],src[1]+i));assert v is None or isinstance(v,int) and 0<=v<=255
   mem[(dst[0],dst[1]+i)]=v
  reg['rsi']=ptradd(src,n);reg['rdi']=ptradd(dst,n);reg['rcx']=0;return
 args=[];depth=0;begin=0
 for i,ch in enumerate(oper):
  if ch=='(':depth+=1
  elif ch==')':depth-=1
  elif ch==',' and depth==0:args.append(oper[begin:i].strip());begin=i+1
 if oper:args.append(oper[begin:].strip())
 if op=='push' and args==['%rbp']:
  reg['rsp']=ptradd(reg.get('rsp'),-8);write(reg,mem,'(%rsp)',reg.get('rbp'));return
 if op=='leave':
  rbp=reg.get('rbp');assert isinstance(rbp,tuple) and rbp[0]=='stack' and reg['rsp'][1]<=rbp[1]<0
  reg['rsp']=rbp;reg['rbp']=mem.get(rbp);reg['rsp']=ptradd(reg['rsp'],8);return
 if op in ('ret','retq'):return
 if op in ('mov','movabs','movq','movl','movw','movb'):
  w=aliases[args[0][1:]][1] if args[0].startswith('%') else aliases[args[1][1:]][1] if args[1].startswith('%') else {'movq':64,'movl':32,'movw':16,'movb':8}.get(op,64)
  v=read(reg,mem,args[0],w);write(reg,mem,args[1],v,w);return
 if op.startswith(('movz','movs')):
  # This narrow proof never relies on a sign-extension from an unknown.
  sw=aliases[args[0][1:]][1] if args[0].startswith('%') else {'movzbl':8,'movzbq':8,'movzwl':16,'movzwq':16,'movsbl':8,'movsbq':8,'movswl':16,'movswq':16,'movslq':32}.get(op)
  if sw is None:raise ValueError('unknown extension width')
  v=read(reg,mem,args[0],sw)
  if isinstance(v,int) and op.startswith('movs'):
   w=sw;v=(v-(1<<w) if v>>(w-1) else v)&M
  elif isinstance(v,Partial):v=None # not all extension source bits known
  write(reg,mem,args[1],v);return
 if op=='lea':
  write(reg,mem,args[1],memaddr(reg,args[0]));return
 if op in ('neg','not','inc','dec'):
  assert len(args)==1 and args[0].startswith('%');_,w=aliases[args[0][1:]];v=read(reg,mem,args[0]);reg['_flags']=None
  if isinstance(v,int):v=({'neg':-v,'not':~v,'inc':v+1,'dec':v-1}[op])&((1<<w)-1)
  else:v=None
  write(reg,mem,args[0],v);return
 if op in ('cqto','cqo','cltd','cdq'):
  rax=read(reg,mem,'%rax' if op in ('cqto','cqo') else '%eax');w=64 if op in ('cqto','cqo') else 32
  write(reg,mem,'%rdx' if w==64 else '%edx',((1<<w)-1 if rax>>(w-1) else 0) if isinstance(rax,int) else None);reg['_flags']=None;return
 if op in ('mul','imul','div','idiv') and len(args)==1:
  assert args[0].startswith('%');_,w=aliases[args[0][1:]];assert w in (32,64);mask=(1<<w)-1
  lo='%rax' if w==64 else '%eax';hi='%rdx' if w==64 else '%edx'
  x=read(reg,mem,args[0]);y=read(reg,mem,lo);z=read(reg,mem,hi);reg['_flags']=None
  if not all(isinstance(v,int) for v in (x,y)) or op in ('div','idiv') and not isinstance(z,int):
   write(reg,mem,lo,None);write(reg,mem,hi,None);return
  if op in ('mul','imul'):
   if op=='imul':x=x-(1<<w) if x>>(w-1) else x;y=y-(1<<w) if y>>(w-1) else y
   val=(x*y)&((1<<(2*w))-1);q,rem=val&mask,(val>>w)&mask
  else:
   assert x!=0;num=(z<<w)|y
   if op=='idiv':
    num=num-(1<<(2*w)) if num>>(2*w-1) else num;x=x-(1<<w) if x>>(w-1) else x
    q=(abs(num)//abs(x))*(-1 if (num<0)!=(x<0) else 1);rem=num-q*x;assert -(1<<(w-1))<=q<(1<<(w-1))
   else:q,rem=divmod(num,x);assert q<=mask
  write(reg,mem,lo,q&mask);write(reg,mem,hi,rem&mask);return
 if op in ('bsf','bsr','popcnt'):
  assert len(args)==2 and args[1].startswith('%');_,w=aliases[args[1][1:]];v=read(reg,mem,args[0],w);reg['_flags']=None
  if isinstance(v,int):v=v.bit_count() if op=='popcnt' else (v.bit_length()-1 if op=='bsr' else (v&-v).bit_length()-1) if v else None
  else:v=None
  write(reg,mem,args[1],v);return
 if op.startswith('cmov'):
  assert args[1].startswith('%');base,w=aliases[args[1][1:]];cc=cond(reg.get('_flags'),op[4:])
  if cc is True:write(reg,mem,args[1],read(reg,mem,args[0],w))
  elif cc is None:reg[base]=None # unknown condition: conservatively lose all destination bits
  return
 if op.startswith('set'):
  cc=cond(reg.get('_flags'),op[3:]);write(reg,mem,args[0],int(cc) if cc is not None else None);return
 if op.startswith(('cmp','test')):
  w=aliases[args[1][1:]][1] if args[1].startswith('%') else aliases[args[0][1:]][1] if args[0].startswith('%') else {'b':8,'w':16,'l':32,'q':64}.get(op[-1])
  if w is None or any(x.startswith('$') and not 0<=int(x[1:],0)<=127 for x in args):reg['_flags']=None;return
  x=read(reg,mem,args[0],w);y=read(reg,mem,args[1],w)
  reg['_flags']=flags_for(op,x,y,w) if isinstance(x,int) and isinstance(y,int) else None;return
 if op.startswith('nop'):return
 if op in ('and','or','xor','add','sub','imul','shl','shr','sar'):
  reg['_flags']=None
  if not args[1].startswith('%') or not (args[0].startswith('%') or args[0].startswith('$')):raise ValueError('unsupported arithmetic memory operand')
  w=aliases[args[1][1:]][1];mm=(1<<w)-1
  x=read(reg,mem,args[0]);y=read(reg,mem,args[1]);v=None
  if op in ('add','sub') and isinstance(y,tuple) and isinstance(x,int):
   if w!=64 or not 0<=x<=(1<<20):raise ValueError('unmodeled pointer arithmetic')
   v=ptradd(y,x if op=='add' else -x)
  elif isinstance(x,int) and isinstance(y,int):
   x&=mm;y&=mm
   if op=='and':v=x&y
   elif op=='or':v=x|y
   elif op=='xor':v=x^y
   elif op=='add':v=(y+x)&mm
   elif op=='sub':v=(y-x)&mm
   elif op=='imul':v=(x*y)&mm
   elif op=='shl':v=(y<<(x&(63 if w==64 else 31)))&mm
   elif op=='shr':v=y>>(x&(63 if w==64 else 31))
   elif op=='sar':v=((y-(1<<w) if y>>(w-1) else y)>>(x&(63 if w==64 else 31)))&mm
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
  elif op.startswith(('loop','retf','sys','int','hlt')):raise ValueError('unknown control transfer')
  elif op.startswith('j'):
   m=re.match(r'^([0-9a-f]+)\s+<',oper);assert m
   dst=int(m[1],16);succ=[dst] if op in ('jmp','jmpq') else [dst,nxt]
  else:succ=[nxt]
  nodes[pc]=succ;todo.extend(x for x in succ if x not in nodes)
 return nodes,rets
def no_call_return(code,root,end,blocked,reg,mem,outptr,result_type):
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
 outcomes=[];paths=[];todo=[(root,dict(reg),dict(mem),[])];budget=0;known_decisions=0;known_pruned_nonreturn=0
 while todo:
  pc,r,m,path=todo.pop();budget+=1
  assert budget<=30000 and len(paths)<64
  if pc not in live:continue
  assert pc not in path and len(path)<2048 # only finite acyclic admitted paths
  ib,op,oper=code[pc];path=path+[pc]
  if op in ('ret','retq'):
   value=normret(m.get(outptr),result_type);assert isinstance(value,int)
   out=[m.get(('outview',i)) for i in range(VIEW_LENGTHS['outview'])];assert all(v is None or isinstance(v,int) and 0<=v<=255 for v in out)
   outcomes.append(dict(status=value,known_output_bytes=out));paths.append(path);continue
  if op.startswith('call'):raise ValueError('retained call offset '+hex(pc)+' '+oper) # no modeled intervention
  if op=='leave':assert code[pc+len(ib)][1] in ('ret','retq')
  if not op.startswith('j'):run_ins(r,m,op,oper)
  succ=graph[pc]
  if op.startswith('j') and op not in ('jmp','jmpq') and len(succ)==2:
   truth=cond(r.get('_flags'),op[1:])
   if truth is not None:
    known_decisions+=1;chosen=succ[0] if truth else succ[1];succ=[chosen]
    if chosen not in live:known_pruned_nonreturn+=1
  for v in succ:
   if v in live:todo.append((v,dict(r),dict(m),path))
 assert outcomes or known_pruned_nonreturn>0
 return outcomes,paths,dict(known_branch_decisions=known_decisions,known_pruned_nonreturn_paths=known_pruned_nonreturn,abstract_steps=budget)

@dataclass(frozen=True)
class ReturnTag:
 pc:int
 caller:int

def static_live(code,starts,rel,symbol):
 starts=sorted(starts);limits={x:starts[i+1] if i+1<len(starts) else max(code)+len(code[max(code)][0]) for i,x in enumerate(starts)}
 gs={}
 for x in starts:
  try:gs[x]=cfg(code,x,limits[x],rel)
  except (AssertionError,ValueError,KeyError):pass
 dead=set();live={}
 for _ in range(len(starts)+1):
  grew=False;now={}
  for x,(nodes,rets) in gs.items():
   blocked={pc for pc in nodes if rel.get(pc)==symbol}
   for pc in nodes:
    b,op,_=code[pc]
    if op.startswith('call') and pc not in rel and target(pc,b) in dead:blocked.add(pc)
   back=collections.defaultdict(set)
   for pc,ss in nodes.items():
    if pc not in blocked:
     for k in ss:
      if k not in blocked:back[k].add(pc)
   q=[pc for pc in rets if pc not in blocked];seen=set()
   while q:
    pc=q.pop()
    if pc in seen:continue
    seen.add(pc);q.extend(back[pc]-seen)
   now[x]=seen
   if x not in seen and x not in dead:dead.add(x);grew=True
  live=now
  if not grew:break
 else:raise AssertionError('local static fixed point exceeded')
 return live,limits

def no_call_local(code,entry,rel,starts,symbol,values,params,result_type):
 live,limits=static_live(code,starts,rel,symbol);assert entry in live
 VIEW_LENGTHS.clear();mem={('stack',0):ReturnTag(-1,-1)};reg={'rsp':('stack',0)};max_depth=0
 assert len(values)==len(params)<=6
 for k,v,t in zip(('rdi','rsi','rdx','rcx','r8','r9'),values,params):
  w=WIDTH[t];assert isinstance(v,int)
  if t=='bool':assert v in (0,1)
  reg[k]=v&M if w==64 else Partial(v&((1<<w)-1),w)
 # State is an abstract ordinary relative stack with exact synthetic bytes;
 # normal ret must consume the exact tag installed by a direct call.
 todo=[(entry,entry,dict(reg),dict(mem),[],{},[])];outcomes=[];paths=[];steps=0;pruned=0;known=0;local_calls=0;maxloop=0
 while todo:
  pc,fn,r,m,stack,vis,path=todo.pop();steps+=1;assert steps<=200000 and len(paths)<64
  if fn not in live:raise ValueError('unknown local function CFG')
  if pc not in live[fn]:pruned+=1;continue
  key=(pc,tuple(stack));vis=dict(vis);vis[key]=vis.get(key,0)+1;maxloop=max(maxloop,vis[key]);assert vis[key]<=128
  b,op,oper=code[pc];nxt=pc+len(b);path=path+[pc]
  if op in ('ret','retq'):
   assert not oper and isinstance(r.get('rsp'),tuple) and r['rsp'][0]=='stack'
   sp=r['rsp'];tag=m.get(sp);assert isinstance(tag,ReturnTag)
   del m[sp];r['rsp']=ptradd(sp,8)
   # Discard stale deallocated stack slots, never assume residual bytes.
   for k in list(m):
    if isinstance(k,tuple) and k[0]=='stack' and k[1]<r['rsp'][1]:m.pop(k)
   if not stack:
    assert tag==ReturnTag(-1,-1) and r['rsp']==('stack',8)
    val=normret(r.get('rax'),result_type);assert isinstance(val,int)
    outputs=[[m.get((tag,i)) for i in range(VIEW_LENGTHS[tag])] for tag in mutable];assert all(v is None or isinstance(v,int) and 0<=v<=255 for out in outputs for v in out)
    outcomes.append(dict(status=val,known_outputs=outputs));paths.append(dict(steps=len(path),abstract_path_sha256=hashlib.sha256(','.join(map(str,path)).encode()).hexdigest()))
   else:
    expect=stack[-1];assert (tag.pc,tag.caller)==expect
    todo.append((tag.pc,tag.caller,r,m,stack[:-1],vis,path))
   continue
  if op=='ud2':continue
  if op.startswith('call'):
   if pc in rel:
    if rel[pc]==symbol:pruned+=1;continue
    raise ValueError('retained other external '+rel[pc])
   dst=target(pc,b);assert dst in limits and len(stack)<12
   assert isinstance(r.get('rsp'),tuple) and r['rsp'][0]=='stack'
   # Model real push of return address, checked on return.
   r['rsp']=ptradd(r['rsp'],-8);sp=r['rsp'];assert sp[1]<0;m[sp]=ReturnTag(nxt,fn)
   local_calls+=1;max_depth=max(max_depth,len(stack)+1)
   todo.append((dst,dst,r,m,stack+[(nxt,fn)],vis,path));continue
  if op.startswith('j'):
   mm=re.match(r'^([0-9a-f]+)\s+<',oper);assert mm
   dst=int(mm[1],16);succ=[dst] if op in ('jmp','jmpq') else [dst,nxt]
   if len(succ)==2:
    v=cond(r.get('_flags'),op[1:])
    if v is not None:known+=1;succ=[dst if v else nxt]
  else:
   if op=='leave':assert code[nxt][1] in ('ret','retq')
   run_ins(r,m,op,oper);succ=[nxt]
  for v in succ:todo.append((v,fn,dict(r),dict(m),list(stack),vis,path))
 assert outcomes or pruned>0
 return outcomes,paths,dict(known_branch_decisions=known,abstract_pruned_nonreturn_paths=pruned,abstract_steps=steps,abstract_local_calls=local_calls,maximum_local_depth=max_depth,maximum_same_pc_visits=maxloop)

def wrapper(code,os,values,params,result_type):
 assert params==['readbuf','mutbuf'] and result_type=='u64' and len(values)==2
 regs={};mem={};regs['rsp']=('outer',0)
 VIEW_LENGTHS.clear()
 for (view,tag,typ,ptr,ln) in zip(values,('inview','outview'),params,('rdi','rdx'),('rsi','rcx')):
  assert view['type']==typ;raw=bytes.fromhex(view['bytes_hex']);n=view['length'];assert 0<=n==len(raw)<=4096
  VIEW_LENGTHS[tag]=n;regs[ptr]=(tag,0);regs[ln]=n;mem.update({(tag,i):v for i,v in enumerate(raw)})
 pc=os;path=[]
 while True:
  ib,op,oper=code[pc];path.append(pc)
  if op.startswith('call'):break
  assert not op.startswith(('j','ret'));run_ins(regs,mem,op,oper);pc+=len(ib)
 body=target(pc,ib);post=pc+len(ib);ip,optr=regs['rdi'],regs['rsi'];assert isinstance(ip,tuple) and isinstance(optr,tuple) and ip!=optr
 assert ip[0]==optr[0]==regs['rsp'][0]=='outer' and regs['rsp'][1]<=ip[1]<0 and regs['rsp'][1]<=optr[1]<0
 assert all(k[0] in VIEW_LENGTHS or (k[0]=='outer' and regs['rsp'][1]<=k[1]<0) for k in mem)
 # Exact wrapper suffix must load the same output location into RAX and return.
 ib1,op1,oper1=code[post];assert op1=='mov';src,dst=oper1.split(',');assert dst.strip()=='%rax' and memaddr(regs,src.strip())==optr
 nxt=post+len(ib1);b2,op2,operand=code[nxt]
 # Explicit ABI low-width suffix may alter high bits only.
 if (op2,operand.replace(' ','')) in [('mov','%eax,%eax'),('movslq','%eax,%rax')] and WIDTH[result_type]<=32:nxt+=len(b2);b2,op2,operand=code[nxt]
 elif (op2,operand.replace(' ','')) in [('movzbl','%al,%eax'),('movsbl','%al,%eax')] and WIDTH[result_type]<=8:nxt+=len(b2);b2,op2,operand=code[nxt]
 assert op2=='leave';assert code[nxt+len(b2)][1] in ('ret','retq')
 return body,dict(rdi=ip,rsi=optr,rsp=('inner',0)),mem,optr,path
libs=[C.CDLL(str(x.resolve())) for x in (a.forward,a.reverse)]
K={'u64':C.c_uint64,'u32':C.c_uint32,'i64':C.c_int64,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool}
def scalar(lib,n,params,args,result_type):
 f=getattr(lib,n);f.argtypes=[K[x] for x in params];f.restype=K[result_type];return int(f(*args))&M
oldproof={e for e,x in pre.items() if x['status']!='UNPROVEN_DYNAMIC_EDGE_HOLD'}
for k,root,prefix in [('condition_receipt',a.condition_root,'conditioned-row-'),('condition_v2_receipt',a.condition_v2_root,'rows-'),('narrow_receipt',a.condition_v3_root,'rows-'),('byteorder_receipt',a.byteorder_root,'rows'),('view_receipt',a.view_root,'rows'),('local_view_receipt',a.local_view_root,'rows'),('local_scalar_receipt',a.local_scalar_root,'rows'),('cross_scalar_receipt',a.cross_scalar_root,'rows'),('cross_view_receipt',a.cross_view_root,'rows'),('mode_receipt',a.mode_root,'rows'),('views3_receipt',a.views3_root,'rows'),('zero_count_receipt',a.zero_count_root,'rows'),('bytecross_receipt',a.bytecross_root,'rows'),('mathgrid_receipt',a.mathgrid_root,'rows'),('mathgrid2_receipt',a.mathgrid2_root,'rows'),('copy_receipt',a.copy_root,'rows'),('format_receipt',a.format_root,'rows'),('bittemp_receipt',a.bittemp_root,'rows'),('schednumeric_receipt',a.schednumeric_root,'rows'),('schedformat_receipt',a.schedformat_root,'rows')]:
 f,r=load(lock[k],root)
 for n,v in sorted(r['shards'].items()):
  if n.startswith(prefix):
   for x in json.loads(check((f.parent/n).read_bytes(),v)):oldproof.add(tuple(x['edge']))
assert len(oldproof)==281

all_entries={}
check((a.mathgrid_root/lock['fixture_runner0']['path']).read_bytes(),lock['fixture_runner0'])
for p in lock['fixture_pins0']:check((a.math_root/p['path']).read_bytes(),p)
entry={}
def add(n,args,v,pin):
 name='native_linux_'+n+'_v1'
 z=dict(params=['u64']*len(args),result='u64',args=args,expected=v&M,output_hex=[],fixture='exact prior positive deterministic scalar grid pair, independent integer arithmetic',receipt=pin['path'],receipt_blob=pin['git_blob_sha1'])
 if z not in entry.setdefault(name,[]):entry[name].append(z)
pins=lock['fixture_pins0']
# Both 2 and 3 are explicit in every frozen original grid, all type widths
# represent them exactly. Pair 3/2 has nonzero remainder distinguishing floor vs ceiling.
for ka,kb in ((3,3),(3,2),(2,3),(7,3),(3,7),(2,2),(7,7),(4,4)):
 for n,pin,v in [('div_round_up_pow2_mixed',pins[0],2),('roundup_mixed',pins[3],4),('rounddown_mixed',pins[4],2)]:
  add(n+'_flags',[ka,kb,3,2],0,pin)
  add(n+('_value' if n=='rounddown_mixed' else '_kernel_value'),[ka,kb,3,2],v,pin)
 for m in range(4):
  add('math64_round_mixed_flags',[m,ka,kb,3,2],0,pins[1])
  add('math64_round_mixed_kernel_value',[m,ka,kb,3,2],2,pins[1])
for m in range(4):
 add('div64_alias_flags',[m,3,2],0,pins[2])
 add('div64_alias_kernel_value',[m,3,2],1,pins[2])

for nn,rr in entry.items():all_entries.setdefault(nn,[]).extend(rr)
check((a.mathgrid2_root/lock['fixture_runner1']['path']).read_bytes(),lock['fixture_runner1'])
for p in lock['fixture_pins1']:check((a.math_root/p['path']).read_bytes(),p)
entry={}
def add(n,args,v,pin):
 name='native_linux_'+n+'_v1'
 z=dict(params=['u64']*len(args),result='u64',args=args,expected=v&M,output_hex=[],fixture='exact prior positive deterministic scalar grid pair, independent integer arithmetic',receipt=pin['path'],receipt_blob=pin['git_blob_sha1'])
 if z not in entry.setdefault(name,[]):entry[name].append(z)
pins=lock['fixture_pins1']
# Exact original pair grid 1/127, explicit proof 0 and both
# homogeneous types, including C bool normalization.
for k in (3,7,8,2,4,0,1,6,5):
 for m in (0,1):
  val=1 if k==8 or m==0 else 127
  args=[m,k,k,0,1,127]
  add('minmax_proven_pair_flags',args,0,pins[0])
  add('minmax_proven_pair_value',args,val,pins[0])
# Exact original triple first witness (0,1,2); all same types.
for k in (3,7,8,2,4,0,1,6,5):
 for m in (0,1,2):
  val=0 if m==0 else int(k!=8)+1 if m==1 else 1
  args=[m,k|(k<<4)|(k<<8),0,0,1,2]
  add('minmax_proven_triple_flags',args,0,pins[1])
  add('minmax_proven_triple_value',args,val,pins[1])
# Explicit-type actual sampled a,b,k determines c, first witness.
for ka,kb,k in ((3,3,3),(7,7,7),(8,8,8),(8,3,3),(3,8,8),(2,2,2),(0,0,0)):
 kc=(ka+2*kb+3*k)%9
 for m in (0,1,2,3):
  dest=ka if m==3 else k
  # positive 0/1/2 normalized only if bool
  z=1 if kc==8 or dest==8 else 2
  val=0 if m==0 else 1 if m==1 else 1 if z>0 else z
  args=[m,ka|(kb<<4)|(kc<<8)|(dest<<12),0,0,1,2]
  add('minmax_explicit_type_flags',args,0,pins[2])
  add('minmax_explicit_type_value',args,val,pins[2])
# Exact strided mult_frac grid (i,j)=(3,0) and (1,1).
for k in (3,7,2,6,0,4,1,5):
 for x,n,d in ((3,3,3),(1,2,3)):
  args=[k,k,k,x,n,d]
  add('mult_frac_mixed_flags',args,0,pins[3])
  add('mult_frac_mixed_kernel_value',args,x*n//d,pins[3])
for ka,kb in ((3,3),(7,7),(2,2),(3,2),(2,3),(6,6),(0,1)):
 for m in (0,1,2):
  args=[m,ka,kb,3,2]
  add('ull_round_mixed_flags',args,0,pins[4])
  add('ull_round_mixed_kernel_value',args,1 if m==0 else 2,pins[4])

for nn,rr in entry.items():all_entries.setdefault(nn,[]).extend(rr)
check((a.schednumeric_root/lock['fixture_runner2']['path']).read_bytes(),lock['fixture_runner2'])
import struct
for p in lock['fixture_pins2']:check((a.sched_root/p['path']).read_bytes(),p)
entry={}
def view(t,b):return dict(type=t,length=len(b),bytes_hex=b.hex())
def add(n,params,args,expected,want,pin):
 entry.setdefault(n,[]).append(dict(params=params,result='u64',args=args,expected=expected,output_hex=[want.hex()],fixture='exact old deterministic caller-owned numeric fixture, independent arithmetic or literal',receipt=pin['path'],receipt_blob=pin['git_blob_sha1']))
def copied(n,raw,want,pin):
 r=struct.pack('<'+'Q'*len(raw),*raw);w=struct.pack('<'+'Q'*len(want),*want)
 add(n,['readbuf','mutbuf'],[view('readbuf',r),view('mutbuf',b'\xaa'*len(w))],0,w,pin)
p=lock['fixture_pins2']
# Prior uniform supplied grid with page shift 12,14,16; no actual memory.
for pr in (12,14,16):
 for v in (1,1024,0):
  copied('native_linux_sched_meminfo_numeric_fields_lp64_v1',[v]*10+[pr],[(2*v<<(pr-10))&M,(2*v<<(pr-10))&M,0,0,(2*v<<(pr-10))&M],p[0])
# Prior explicit copied (s,n,idle) grid, no actual uptime call or read.
for sec,frac,idle in ((1,10000000,999999999),(1,999999999,1000000001),(1,10000000,1000000000),(0,0,0)):
 q,r=divmod(idle,1000000000)
 copied('native_linux_sched_proc_uptime_fields_lp64_v1',[sec,frac,idle],[sec,frac//10000000,q,r//10000000],p[1])
# Prior original pair format test n in (0,1,9,10,...) f in range(100),
# exact offset and capacity. No actual process label or proc read.
for sec,frac,off in ((0,1,0),(1,0,1),(9,99,0),(10,2,0),(1,0,0)):
 old=b'\xa5'*(off+23);txt=f'{sec}.{frac:02d}'.encode()
 add('native_linux_sched_decimal_pair_at_v1',['mutbuf','u64','u64','u64'],[view('mutbuf',old),off,sec,frac],len(txt),old[:off]+txt+old[off+len(txt):],p[2])

for nn,rr in entry.items():all_entries.setdefault(nn,[]).extend(rr)
entry=all_entries
attempts=collections.Counter();proven={};newrows=[];fail=[];native_calls=0;obj_cache={}
def data(h):
 if h in obj_cache:return obj_cache[h]
 o=a.build_stage/'cold_0'/(h+'.o');raw=o.read_bytes();assert hashlib.sha256(raw).hexdigest()==h
 va,off,sz=text_section(o);ob=raw[off:off+sz];assert va==0;osym=syms(o,False);code=instructions(o);rel={}
 for l in cmd('readelf','-Wr',o).splitlines():
  m=re.match(r'^([0-9a-f]+)\s+\w+\s+R_X86_64_PLT32\s+\w+\s+(\w+)\s+-\s+4$',l)
  if m:rel[int(m[1],16)-1]=m[2]
 for img in imgs:
  bases={img[4][s]-osym[s] for s in byobj[h]['exports']};assert len(bases)==1;base=bases.pop();linked=bytearray(finalbytes(img,base,len(ob)))
  for pos,s in rel.items():assert target(base+pos,linked[pos:pos+5])==img[4][s];linked[pos+1:pos+5]=b'\0'*4
  assert bytes(linked)==ob
 ends=set(osym.values())
 for pc,(ib,op,oper) in code.items():
  if op.startswith('call') and pc not in rel and len(ib)==5 and ib[0]==0xe8:ends.add(target(pc,ib))
 obj_cache[h]=(code,osym,rel,ends);return obj_cache[h]

@dataclass(frozen=True)
class CrossReturnTag:
 h:str
 pc:int
 caller:int

def no_call_cross(e,export,values,params,result_type,block_target=True):
 h0,symbol,provider=e;VIEW_LENGTHS.clear();VIEW_WRITABLE.clear();mem={('stack',0):CrossReturnTag('',-1,-1)};reg={'rsp':('stack',0)}
 slots=iter(('rdi','rsi','rdx','rcx','r8','r9'));mutable=[]
 for i,(t,v) in enumerate(zip(params,values)):
  slot=next(slots)
  if t in ('readbuf','mutbuf'):
   tag='view'+str(i);assert v['type']==t;raw=bytes.fromhex(v['bytes_hex']);n=v['length'];assert 0<=n==len(raw)<=4096
   VIEW_LENGTHS[tag]=n;reg[slot]=(tag,0);reg[next(slots)]=n;mem.update({(tag,j):b for j,b in enumerate(raw)})
   if t=='mutbuf':VIEW_WRITABLE.add(tag);mutable.append(tag)
  else:
   w=WIDTH[t];raw=v&((1<<w)-1);reg[slot]=raw if w==64 else Partial(raw,w)
 data_cache={};live_cache={};cnt=collections.Counter()
 def get(h):
  if h not in data_cache:
   code,osym,rel,ends=data(h)
   live,limits=static_live(code,ends,rel,symbol if block_target and h==h0 else '__no_blocked_edge__')
   data_cache[h]=(code,osym,rel,ends);live_cache[h]=(live,limits)
  return data_cache[h],live_cache[h]
 (code,osym,rel,ends),(live,limits)=get(h0);entry=osym[export];assert entry in live
 # Abstract path commitment is a hash of this mathematical exploration, not
 # an observed runtime trace. No provider is actually executed by this model.
 todo=[(h0,entry,entry,dict(reg),dict(mem),[],{},0,hashlib.sha256())];outcomes=[];paths=[];steps=0;pruned=0;known=0;local_calls=0;cross_calls=0;max_depth=0;maxloop=0
 while todo:
  h,pc,fn,r,m,stack,vis,length,digest=todo.pop();steps+=1;assert steps<=120000 and len(paths)<64
  (code,osym,rel,ends),(live,limits)=get(h)
  if fn not in live:raise ValueError('unknown local function CFG')
  if pc not in live[fn]:pruned+=1;continue
  vk=(h,pc,tuple(stack));vis[vk]=vis.get(vk,0)+1;maxloop=max(maxloop,vis[vk]);assert vis[vk]<=128
  ib,op,oper=code[pc];nxt=pc+len(ib);length+=1;digest.update(f'{h}:{pc};'.encode())
  if op in ('ret','retq'):
   assert not oper and isinstance(r.get('rsp'),tuple) and r['rsp'][0]=='stack';sp=r['rsp'];tag=m.get(sp);assert isinstance(tag,CrossReturnTag)
   del m[sp];r['rsp']=ptradd(sp,8)
   for k in list(m):
    if isinstance(k,tuple) and k[0]=='stack' and k[1]<r['rsp'][1]:m.pop(k)
   if not stack:
    assert tag==CrossReturnTag('',-1,-1) and r['rsp']==('stack',8);val=normret(r.get('rax'),result_type);assert isinstance(val,int)
    outputs=[[m.get((tag,i)) for i in range(VIEW_LENGTHS[tag])] for tag in mutable];assert all(v is None or isinstance(v,int) and 0<=v<=255 for out in outputs for v in out)
    outcomes.append(dict(status=val,known_outputs=outputs));paths.append(dict(steps=length,abstract_path_sha256=digest.hexdigest()))
   else:
    expect=stack[-1];assert (tag.h,tag.pc,tag.caller)==expect
    todo.append((tag.h,tag.pc,tag.caller,r,m,stack[:-1],vis,length,digest))
   continue
  if op=='ud2':continue
  if op.startswith('call'):
   if pc in rel:
    name=rel[pc];ph=owners.get(name);assert ph is not None and (h,name,ph) in pre
    if block_target and (h,name,ph)==e:pruned+=1;continue
    (dcode,dsym,dr,de),(dl,dlm)=get(ph);dst=dsym[name];assert dst in dlm
    cross_calls+=1;cnt[f'{h}:{name}:{ph}']+=1;next_h=ph
   else:
    dst=target(pc,ib);assert dst in limits;local_calls+=1;next_h=h
   assert len(stack)<16 and isinstance(r.get('rsp'),tuple) and r['rsp'][0]=='stack'
   r['rsp']=ptradd(r['rsp'],-8);sp=r['rsp'];assert sp[1]<0;m[sp]=CrossReturnTag(h,nxt,fn);max_depth=max(max_depth,len(stack)+1)
   todo.append((next_h,dst,dst,r,m,stack+[(h,nxt,fn)],vis,length,digest));continue
  if op.startswith('j'):
   mm=re.match(r'^([0-9a-f]+)\s+<',oper);assert mm;dst=int(mm[1],16);succ=[dst] if op in ('jmp','jmpq') else [dst,nxt]
   if len(succ)==2:
    v=cond(r.get('_flags'),op[1:])
    if v is not None:known+=1;succ=[dst if v else nxt]
  else:
   if op=='leave':assert code[nxt][1] in ('ret','retq')
   run_ins(r,m,op,oper);succ=[nxt]
  if len(succ)==1:todo.append((h,succ[0],fn,r,m,stack,vis,length,digest))
  else:
   for v in succ:todo.append((h,v,fn,dict(r),dict(m),list(stack),dict(vis),length,digest.copy()))
 assert outcomes or pruned>0
 return outcomes,paths,dict(known_branch_decisions=known,abstract_pruned_nonreturn_paths=pruned,abstract_steps=steps,abstract_local_calls=local_calls,abstract_cross_calls=cross_calls,maximum_cross_depth=max_depth,maximum_same_pc_visits=maxloop,modeled_exact_provider_edges=dict(cnt),modeled_objects=len(data_cache))

def actual_view(lib,n,r):
 types=[];args=[];buffers=[];wanted=iter(r['output_hex'])
 for t,v in zip(r['params'],r['args']):
  if t in ('readbuf','mutbuf'):
   raw=bytes.fromhex(v['bytes_hex']);ln=v['length'];buf=C.create_string_buffer(b'\x71'*16+raw+b'\xb7'*16)
   buffers.append((buf,bytes(buf),ln,raw if t=='readbuf' else bytes.fromhex(next(wanted)),t))
   types.extend((C.c_void_p,C.c_size_t));args.extend((C.addressof(buf)+16,ln))
  else:types.append(K[t]);args.append(v)
 f=getattr(lib,n);f.argtypes=types;f.restype=K[r['result']];got=int(f(*args))&M
 assert got==r['expected'];outs=[]
 for b,old,ln,w,t in buffers:
  raw=bytes(b);assert raw[:16]==old[:16] and raw[16+ln:]==old[16+ln:] and raw[16:16+ln]==w
  if t=='mutbuf':outs.append(w.hex())
 return dict(status=got,output_hex=outs)
def compatible(x,wanted,expected):
 return x['status']==expected and len(x['known_outputs'])==len(wanted) and all(len(a)==len(b) and all(v is None or v==b[i] for i,v in enumerate(a)) for a,b in zip(x['known_outputs'],wanted))
# Explicit model-only checks: one-byte copied, no input change, zero count,
# and unknown direction, bound and same-region rejection.
def model_copy_controls():
 VIEW_LENGTHS.clear();VIEW_LENGTHS.update({'a':2,'b':2});VIEW_WRITABLE.clear();VIEW_WRITABLE.add('b')
 initial={('a',0):65,('a',1):66,('b',0):145,('b',1):145};reg={'rsi':('a',0),'rdi':('b',1),'rcx':1};mem=dict(initial)
 run_ins(reg,mem,'cld','');run_ins(reg,mem,'rep','movsb %ds:(%rsi),%es:(%rdi)')
 assert mem==dict(initial,**{})|{('b',1):65} and reg['rcx']==0 and reg['rsi']==('a',1) and reg['rdi']==('b',2)
 ctl=[dict(name='bounded_single_byte',accepted=True),dict(name='input_unchanged',accepted=True)]
 for seed in ({'rsi':('a',0),'rdi':('b',1),'rcx':2,'_df':0},{'rsi':('a',0),'rdi':('b',1),'rcx':1},{'rsi':('b',0),'rdi':('b',1),'rcx':1,'_df':0}):
  mem=dict(initial)
  try:run_ins(seed,mem,'rep','movsb %ds:(%rsi),%es:(%rdi)')
  except AssertionError:assert mem==initial;ctl.append(dict(name='restricted_model_reject',accepted=False));continue
  raise AssertionError('invalid abstract copy accepted')
 reg={'rsi':('a',2),'rdi':('b',2),'rcx':0,'_df':0};mem=dict(initial);run_ins(reg,mem,'rep','movsb %ds:(%rsi),%es:(%rdi)');assert mem==initial;ctl.append(dict(name='zero_count_no_write',accepted=True));return ctl
copy_controls=model_copy_controls()
# Exact self-XOR 32-bit write zero-extends even unknown prior register bits.
zero_controls=[]
for initial in (None,Partial(7,8),M,('a',0)):
 rr={'rdx':initial};run_ins(rr,{},'xor','%edx,%edx');assert rr['rdx']==0;zero_controls.append(True)
# Different source/dest must not be treated as the zero idiom.
rr={'rdx':3,'rcx':1};run_ins(rr,{},'xor','%edx,%ecx');assert rr['rcx']==2;zero_controls.append(True)

for e in sorted(pre):
 if e in oldproof:continue
 h,sym,pr=e
 if byobj[h]['source']['pr'] not in (439,442):continue
 for n in byobj[h]['exports']:
  if n not in entry:continue
  for fixture in entry[n][:48]:
   args=fixture['args'];params=fixture['params'];res=fixture['result'];want=[list(bytes.fromhex(x)) for x in fixture['output_hex']];expected=fixture['expected']
   attempts['candidate_existing_disjoint_view_rows']+=1
   try:
    outcomes,paths,evidence=no_call_cross(e,n,args,params,res)
    if any(compatible(x,want,expected) for x in outcomes):attempts['observed_value_compatible_with_no_call']+=1;continue
    pos,pospaths,posev=no_call_cross(e,n,args,params,res,False)
    if not any(x['status']==expected and x['known_outputs']==want for x in pos):attempts['positive_model_not_exact_HOLD']+=1;continue
   except (AssertionError,ValueError,KeyError,IndexError,StopIteration) as ex:
    attempts['conservative_proof_refusals']+=1
    if len(fail)<80:
     frame=traceback.extract_tb(ex.__traceback__)[-1];fail.append(dict(edge=list(e),export=n,error_type=type(ex).__name__,reason=str(ex)[:140],proof_function=frame.name,proof_line=frame.line))
    continue
   got=[actual_view(l,n,fixture) for l in libs];native_calls+=2
   proven[e]=n;newrows.append(dict(edge=list(e),export=n,fixture=fixture,actual_both=got,no_call_possible_status_and_known_bytes=outcomes,abstract_no_call_paths=paths,abstract_cross_and_local_evidence=evidence,positive_model_status_and_known_bytes=pos,positive_model_paths=pospaths,positive_model_evidence=posev,unknown_path_accepted=False,normal_return_requires_edge_for_recorded_input=True))
   break
  if e in proven:break
assert not oldproof&set(proven)
end=resource();print(json.dumps(dict(scope=lock['scope'],model_copy_controls=copy_controls,model_zero_idiom_controls=zero_controls,prior_mandatory_or_causal=281,new_proved_distinct_edges=len(proven),cumulative_mandatory_or_causal=281+len(proven),remaining_unproven_dynamic_edges=316-281-len(proven),actual_new_native_calls=native_calls,actual_new_builds=0,selected_objects=180,held_objects=103,attempts=dict(attempts),limited_conservative_refusal_examples=fail,rows=newrows,runtime_instruction_trace_claimed=False,abstract_path_hashes_are_not_actual_runtime_trace=True,actual_linux_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),sort_keys=True,indent=2))
