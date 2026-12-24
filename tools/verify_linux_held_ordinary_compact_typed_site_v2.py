#!/usr/bin/env python3
"""Exact compact ordinary graph nine typed physical sites; unchanged old model."""
import argparse,collections,ctypes as C,hashlib,json,math,os,pathlib as P,re,struct,subprocess,traceback
from dataclasses import dataclass
p=argparse.ArgumentParser()
for k in ('old-graph-root','old-site-root','new-root','new-build','lib-root','old-build','errname-root','errname-build','cp874-root','cp874-build','iso-root','iso-build','cp1255-root','cp1255-build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-compact-typed-site-v2-lock.json').read_text());M=(1<<64)-1
a.forward=a.new_build/'forward.so';a.reverse=a.new_build/'reverse.so'
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,p):assert all(p[k]==v for k,v in ident(b).items());return b
def load(pin,root):
 f=root/pin['path'];return f,json.loads(check(f.read_bytes(),pin))
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
source=check((a.old_site_root/lock['old_model']['path']).read_bytes(),lock['old_model']).decode()
model=source[source.index('@dataclass(frozen=True)\nclass Partial:'):source.index('libs=[C.CDLL')]+source[source.index('@dataclass(frozen=True)\nclass CrossReturnTag:'):source.index('# Every prior graph')]
assert hashlib.sha256(model.encode()).hexdigest()==lock['model_sections_sha256']
mine=P.Path(__file__).read_text();mine_model=mine[mine.index('@dataclass(frozen=True)\nclass Partial:'):mine.index('\nlibs=[C.CDLL')+1]+mine[mine.index('@dataclass(frozen=True)\nclass CrossReturnTag:'):mine.index('\n# Every prior graph')+1]
assert mine_model==model
def rows(f,r,k):return [x for n,v in sorted(r['shards'].items()) if n.startswith(k+'-') for x in json.loads(check((f.parent/n).read_bytes(),v))]
af,actual=load(lock['old_graph'],a.old_graph_root);sf,oldsite=load(lock['old_site'],a.old_site_root)
_,newlock=load(lock['new_lock'],a.new_root);nf,newgraph=load(lock['new_graph'],a.new_root);act=newgraph['terminal_summary'];assert act['strict_pass_per_order']==75 and act['strict_hold_per_order']==0 and act['ordinary_objects']==11 and act['ordinary_unique_exports']==75
for x in act['results']:
 assert hashlib.sha256((a.new_build/(x['order']+'.so')).read_bytes()).hexdigest()==x['elf']['sha256']
selected=[]
def module(name,src,oid,path,oldidentity):
 raw=check(src.read_bytes(),act['sources'][name]);bs=check(path.read_bytes(),oid);exports=re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(',')
 selected.append(dict(module=name,object_sha256=oid['sha256'],object_path=path,source=ident(raw),exports=exports,old_object_sha256=oldidentity))
oldobjects={x['module']:x['object_sha256'] for x in newlock['old_objects']}
regular=a.old_build/'cold0/linux_unaligned_fixed_v1.o';rp=newlock['regular_source'];module('linux_unaligned_fixed_v1',a.lib_root/rp['path'],ident(regular.read_bytes()),regular,oldobjects['linux_unaligned_fixed_v1']);assert selected[-1]['object_sha256']==oldobjects['linux_unaligned_fixed_v1']
for tag,rr,bb in [('errname',a.errname_root,a.errname_build),('cp874',a.cp874_root,a.cp874_build),('iso8859_6',a.iso_root,a.iso_build),('cp1255',a.cp1255_root,a.cp1255_build)]:
 q=newlock['selected'][tag];n='linux_errname_v1' if tag=='errname' else f'linux_nls_{tag}_values_v1';record=act['selected_four'][tag]['object'];assert record==q['object']
 module(n,rr/q['source']['path'],record,bb/'new0.o',oldobjects[n])
for tag,pr in newlock['profiles'].items():
 r=json.loads(check((nf.parent/act['profile_shards'][tag]).read_bytes(),newgraph['shards'][act['profile_shards'][tag]]));n=f'linux_nls_{tag}_values_v1';module(n,a.new_root/pr['new_source']['path'],r['new_object'],a.new_build/tag/'new0.o',oldobjects[n])
byobj={x['object_sha256']:x for x in selected};bymod={x['module']:x['object_sha256'] for x in selected};owners={n:x['object_sha256'] for x in selected for n in x['exports']};assert len(owners)==75 and len(selected)==11
edges=rows(af,actual,'typed_edges');pre={(bymod[x['caller']],x['symbol'],bymod[x['provider']]):x for x in edges};assert len(pre)==9
def cmd(*args):return subprocess.check_output([str(z) for z in args],text=True)
def text_section(path):
 line=next(l for l in cmd('readelf','-WS',path).splitlines() if re.search(r'\] +\.text +PROGBITS',l))
 return tuple(int(x,16) for x in line.split('PROGBITS',1)[1].split()[:3])
def syms(path,dynamic):
 args=['nm']+(['-D'] if dynamic else [])+['--defined-only',path]
 return {l.split()[-1]:int(l.split()[0],16) for l in cmd(*args).splitlines() if len(l.split())==3 and l.split()[1] in ('T','t')}
imgs=[]
for i,path in enumerate((a.forward,a.reverse)):
 b=path.read_bytes();assert hashlib.sha256(b).hexdigest()==act['results'][i]['elf']['sha256'];va,off,size=text_section(path);imgs.append((b,va,off,size,syms(path,True)))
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

libs=[C.CDLL(str(x.resolve())) for x in (a.forward,a.reverse)]
K={'u64':C.c_uint64,'u32':C.c_uint32,'i64':C.c_int64,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool}
obj_cache={}
def data(h):
 if h in obj_cache:return obj_cache[h]
 o=byobj[h]['object_path'];raw=o.read_bytes();assert hashlib.sha256(raw).hexdigest()==h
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

def no_call_cross(e,export,values,params,result_type,block_target=True,block_site=None):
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
   live,limits=static_live(code,ends,rel,'__no_blocked_edge__')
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
    if block_target and (h,name,ph)==e and pc==block_site:pruned+=1;continue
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
# Every prior graph char2uni ASCII-A result has exact original C small
# comparison and the twin fixed selected actual return. The single ABI site
# is separately identified by its real object relocation offset.
smoke=rows(af,actual,'smoke_rows');proof=[];native=0
for e in sorted(pre):
 h,sym,ph=e;assert sym=='native_linux_put_unaligned_le16_v1'
 m=byobj[h]['module'];n='native_'+m.removesuffix('_values_v1')+'_char2uni_v1'
 prior=next(x for x in smoke if x['module']==m and x['op']=='char2uni' and x['input']==[65,1])
 assert prior['actual_status']==1
 r=dict(params=['readbuf','mutbuf','u64'],result='u64',args=[dict(type='readbuf',length=1,bytes_hex='41'),dict(type='mutbuf',length=4,bytes_hex='91919191'),1],expected=1,output_hex=[prior['output_hex']],receipt=lock['old_graph']['path'])
 offsets=[pc for pc,s in data(h)[2].items() if s==sym];assert len(offsets)==1;offset=offsets[0]
 # Decode the real exact imported ABI and provider ABI record from the original object sections.
 def abi_records(path):
  line=next(l for l in cmd('readelf','-WS',path).splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',l))
  va,off,sz=(int(x,16) for x in line.split('PROGBITS',1)[1].split()[:3]);raw=path.read_bytes()[off:off+sz];assert raw[:8]==b'HIALVW01'
  v,n,stride=struct.unpack_from('<QQQ',raw,8);assert v==1 and stride==320 and len(raw)==32+n*320
  res=[]
  for i in range(n):
   z=32+i*320;k,l,ar,ret,effects=struct.unpack_from('<5Q',raw,z);pars=list(struct.unpack_from('<'+'Q'*ar,raw,z+40));name=raw[z+168:z+168+l].decode()
   if name==sym:res.append(dict(kind=k,arity=ar,result=ret,effects=effects,parameters=pars,name=name))
  assert len(res)==1;return res[0]
 ca=abi_records(byobj[h]['object_path']);pa=abi_records(byobj[ph]['object_path']);assert ca['kind']!=pa['kind'] and {k:v for k,v in ca.items() if k!='kind'}=={k:v for k,v in pa.items() if k!='kind'}
 code,osym,_,_=data(h);sites=[]
 for img,order in zip(imgs,('forward','reverse')):
  base=img[4][n]-osym[n];pc=base+offset;ib=finalbytes(img,pc,5);assert target(pc,ib)==img[4][sym]
  sites.append(dict(order=order,linked_pc=pc,encoded_call=ib.hex(),provider_address=img[4][sym],target_exact=True))

 want=[list(bytes.fromhex(prior['output_hex']))];out,paths,ev=no_call_cross(e,n,r['args'],r['params'],'u64',True,offset)
 assert not any(compatible(x,want,1) for x in out)
 pos,pp,pe=no_call_cross(e,n,r['args'],r['params'],'u64',False)
 assert any(x['status']==1 and x['known_outputs']==want for x in pos)
 got=[actual_view(l,n,r) for l in libs];native+=2
 proof.append(dict(edge=list(e),module=m,export=n,object_call_offset=offset,linked_sites=sites,caller_abi=ca,provider_abi=pa,fixture=r,prior_original_c_and_native_smoke_row=prior,actual_both=got,no_site_outcomes=out,no_site_paths=paths,no_site_evidence=ev,positive_model_outcomes=pos,positive_model_paths=pp,positive_model_evidence=pe,normal_return_requires_specific_site_for_fixture=True))
assert len(proof)==9 and native==18
end=resource();print(json.dumps(dict(scope=lock['scope'],independent_objects=11,independent_exports=75,independent_typed_edges_with_witness=9,independent_single_physical_sites_with_witness=9,actual_new_native_calls=native,actual_new_builds=0,old_frozen_180_103_316_635_unchanged=True,actual_kernel_replacements=0,whole_linux='HOLD',runtime_trace_claimed=False,selected_75_strict_unchanged=True,selected_identities=[{k:v for k,v in row.items() if k!="object_path"} for row in selected],rows=proof,resource_before=start,resource_after=end),sort_keys=True,indent=2))
