#!/usr/bin/env python3
"""Independent ordinary 11-object graph; exact existing sources, no adoption."""
import argparse,collections,ctypes as C,hashlib,json,os,pathlib as P,re,resource,struct,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--eligibility-root',type=P.Path,required=True);p.add_argument('--lib-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
lock=json.loads((P.Path(__file__).resolve().parents[1]/'compatibility/native-linux-held-ordinary-independent-graph-v1-lock.json').read_text());M=(1<<64)-1;INVALID=1<<63
build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);assert not any(build.iterdir());lib=a.lib_root.resolve();compiler=a.compiler.resolve()
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,p):assert all(p[k]==v for k,v in ident(b).items() if k in p);assert 'sha256' in p;return b
def load(root,p):
 f=root/p['path'];return f,json.loads(check(f.read_bytes(),p))
snap=[];cap=8<<20
def gate(tag):
 s=os.statvfs(build);available=s.f_bavail*s.f_frsize;used=sum(f.stat().st_blocks*512 for f in build.rglob('*') if f.is_file());assert available>=int(5.3*(1<<30)) and s.f_favail>=70000 and used<=cap
 snap.append(dict(stage=tag,available_bytes=available,available_inodes=s.f_favail,allocated_build_bytes=used))
gate('start');assert snap[0]['available_bytes']-cap>=int(5.3*(1<<30));assert hashlib.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
ep,elig=load(a.eligibility_root,lock['eligibility']);rows=[x for n,v in sorted(elig['shards'].items()) for x in json.loads(check((ep.parent/n).read_bytes(),v))]
es={x['detail']['module']:x['detail'] for x in rows if x['eligibility']=='EXACT_COPIED_VALUE_INDEPENDENT_CANDIDATE'};assert len(es)==10 and sum(len(x['exports']) for x in es.values())==55
reg=elig['terminal_summary']['support_regular_provider'];assert reg['mutually_exclusive'];_,current=load(lib,lock['evidence'][0]);_,inv=load(lib,lock['evidence'][1]);_,err=load(lib,lock['evidence'][2])
current_map={x['module']:x for x in current['objects']};inventory={x['module']:x for x in inv['selected_modules']}
es[reg['module']]=dict(module=reg['module'],source_sha256=reg['source_sha256'],object_sha256=reg['object_sha256'],exports=reg['exports'],imports=[],object_bytes=current_map[reg['module']]['object_bytes'])
assert len(es)==11 and sum(len(x['exports']) for x in es.values())==75
def run(cmd,**kw):return S.check_output(list(map(str,cmd)),timeout=60,**kw)
def signature(ps,rs,ef):return tuple(ps),tuple(rs.split(',') if rs else []),tuple(sorted(ef.split(',') if ef else []))
sources={};exports={};imports={};owners={}
for pin in lock['sources']:
 m=pin['module'];e=es[m];raw=check((lib/pin['path']).read_bytes(),pin);assert pin['sha256']==e['source_sha256']==inventory[m]['source_sha256'];sources[m]=raw;t=raw.decode()
 names=set(re.search(r'^exports\((.*?)\)',t,re.M).group(1).split(','));assert names==set(e['exports'])
 fns={n:signature([x.split(':')[1] for x in args.split(',') if x],res,ef) for n,args,res,ef in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 exports[m]={n:fns[n] for n in names};imports[m]={n:signature(args.split(',') if args else [],res,ef) for n,args,res,ef in re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 assert set(imports[m])==set(e['imports']) and current_map[m]['object_sha256']==e['object_sha256']
 for n,v in exports[m].items():assert n not in owners;owners[n]=(m,v)
edges=[]
for m,ims in imports.items():
 for n,sig in ims.items():
  pm,ps=owners[n];assert ps==sig and pm==reg['module']
  edges.append(dict(caller=m,provider=pm,symbol=n,signature=sig))
assert len(owners)==75 and len(edges)==9
TYPE={'u64':1,'u32':3,'u8':4,'bool':5,'readbuf':6,'mutbuf':7,'i64':11,'i32':13};EFFECT={'read':2,'write':4,'trap':8}
def abi(raw):
 assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
 shoff=struct.unpack_from('<Q',raw,40)[0];stride,n,si=struct.unpack_from('<HHH',raw,58);assert stride==64 and 0<si<n and shoff+n*stride<=len(raw)
 sec=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*stride) for i in range(n)]
 def section(q):
  off,sz=q[4:6];assert off+sz<=len(raw);return raw[off:off+sz]
 names=section(sec[si]);q=[q for q in sec if names[q[0]:].split(b'\0',1)[0]==b'.hia.abi'];assert len(q)==1;d=section(q[0]);assert d[:8]==b'HIALVW01'
 ver,count,width=struct.unpack_from('<3Q',d,8);assert ver==1 and width==320 and len(d)==32+320*count
 out={}
 for i in range(count):
  off=32+320*i;k,l,ar,rt,ef=struct.unpack_from('<5Q',d,off);assert k in (1,2) and 0<l<=128 and ar<=16
  ps=struct.unpack_from('<'+'Q'*ar,d,off+40);n=d[off+168:off+168+l].decode();_,calls,_=struct.unpack_from('<3Q',d,off+296)
  assert (k,n) not in out;out[k,n]=(tuple(ps),rt,ef,calls)
 return out
def enc(sig):
 ps,rs,e=sig;assert len(rs)==1;return tuple(TYPE[x] for x in ps),TYPE[rs[0]],sum(EFFECT[x] for x in e)
def mach(m,raw,f):
 rec=abi(raw);exp={(2,n):enc(v) for n,v in exports[m].items()};exp.update({(1,n):enc(v) for n,v in imports[m].items()});assert set(rec)==set(exp) and all(rec[k][:3]==v for k,v in exp.items())
 assert {l.split()[-1] for l in run(['nm','-g','--defined-only',f]).decode().splitlines() if l.strip()}==set(exports[m])
 assert {l.split()[-1] for l in run(['nm','-u',f]).decode().splitlines() if l.strip()}==set(imports[m])
 rels=[l.split() for l in run(['readelf','-Wr',f]).decode().splitlines() if re.match(r'^\s*[0-9a-fA-F]{8,}\s+[0-9a-fA-F]{8,}\s+R_',l)]
 cc=collections.Counter()
 for row in rels:assert row[2]=='R_X86_64_PLT32' and row[4] in imports[m] and row[-2:]==['-','4'];cc[row[4]]+=1
 for (k,n),v in rec.items():
  if k==1:assert cc[n]==v[3]
 return dict(module=m,object_sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),abi_records=len(rec),import_relocations=dict(cc))
sets=[];machine=[]
for cold in (0,1):
 d=build/f'cold{cold}';d.mkdir();fs={}
 for m,raw in sources.items():
  b=run([compiler],input=raw,env={'PATH':''});e=es[m];assert len(b)==e['object_bytes'] and hashlib.sha256(b).hexdigest()==e['object_sha256'];f=d/(m+'.o');f.write_bytes(b);z=mach(m,b,f);fs[m]=f
  if cold==0:machine.append(z)
  else:assert b==sets[0][m].read_bytes()
  gate(f'cold{cold}-{m}')
 sets.append(fs)
assert sum(x['abi_records'] for x in machine)==84 and sum(sum(x['import_relocations'].values()) for x in machine)==9
def limit():
 resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,2<<20))
def link(name,objs,success=True):
 f=build/(name+'.so');r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(f),*map(str,objs)],stdout=S.PIPE,stderr=S.PIPE,timeout=40,preexec_fn=limit)
 assert (r.returncode==0)==success
 if not success:return dict(returncode=r.returncode,stderr_sha256=hashlib.sha256(r.stderr).hexdigest(),expected_undefined='native_linux_put_unaligned_le16_v1' in r.stderr.decode(errors='replace'))
 assert f.stat().st_size<=2<<20
 syms={l.split()[-1] for l in run(['nm','-D','--defined-only',f]).decode().splitlines() if l.strip()};assert syms==set(owners)
 assert not run(['nm','-D','-u',f]).strip() and '(NEEDED)' not in run(['readelf','-Wd',f]).decode()
 rel=run(['readelf','-Wr',f]).decode();assert 'There are no relocations' in rel
 stack=next(x for x in run(['readelf','-Wl',f]).decode().splitlines() if 'GNU_STACK' in x);assert 'RWE' not in stack
 return f,dict(order=name,bytes=f.stat().st_size,sha256=hashlib.sha256(f.read_bytes()).hexdigest(),dynamic_exports=len(syms),undefined=0,dynamic_relocations=0,non_executable_stack=True)
fwd,fi=link('forward',list(sets[0].values()));rev,ri=link('reverse',list(reversed(list(sets[1].values()))));missing=link('missing_regular',[v for m,v in sets[0].items() if m!=reg['module']],False);assert missing['expected_undefined'];gate('linked')
# Small original C reference only, reproduce the earlier locked table+inline
# extraction without invoking original module registration or init/exit.
header=check((lib/lock['nls_header']['path']).read_bytes(),lock['nls_header']).decode()
st=re.search(r'^struct nls_table \{.*?\};',header,re.M|re.S).group();inline=header[header.index('static inline unsigned char nls_tolower('):header.index('#define MODULE_ALIAS_NLS(')]
def original_lines(raw):
 body=raw[raw.index('static const wchar_t charset2uni[256]'):raw.index('static int __init init_nls_')]
 return '''#include <stdint.h>
#include <stddef.h>
#include <errno.h>
_Static_assert(EINVAL==22 && ENAMETOOLONG==36,"x86 errno");
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+st+"\n"+body+"\n"+inline+'''
int wrapped_uni2char(wchar_t u,unsigned char *out,int n){return table.uni2char(u,out,n);}
int wrapped_char2uni(const unsigned char *s,int n,wchar_t *out){return table.char2uni(s,n,out);}
unsigned char wrapped_tolower(unsigned char c){return nls_tolower(&table,c);}
unsigned char wrapped_toupper(unsigned char c){return nls_toupper(&table,c);}
int wrapped_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&table,a,b,n);}
int wrapped_nullsize(void){return nls_nullsize(&table);}
'''
libs=[C.CDLL(str(fwd)),C.CDLL(str(rev))];U=C.c_uint64;V=C.c_void_p
def cfn(l,n,args,result=U):f=getattr(l,n);f.argtypes=args;f.restype=result;return f
def view(b):q=C.create_string_buffer(b'\x71'*12+b+b'\xb7'*12);return q,C.addressof(q)+12,bytes(q)
def checkbuf(q,before,old,want):raw=bytes(q);assert raw[:12]==before[:12] and raw[12+len(old):]==before[12+len(old):] and raw[12:12+len(old)]==want
smoke=[];c_counts=0;native_counts=0;profiles=[]
def note(module,op,inp,status,output=None):smoke.append(dict(module=module,op=op,input=inp,actual_status=status&M,output_hex=output.hex() if output is not None else None))
def actual_pair(module,op,args,types,expected,bufchecks=()):
 global native_counts
 name='native_'+module.removesuffix('_values_v1')+'_'+op+'_v1'
 # all copied view arrays are independently initialized for each native call
 for l in libs:
  built=[];actualargs=[]
  for x,t in zip(args,types):
   if t=='read':
    q,ptr,old=view(x);built.append((q,old,x,x));actualargs.extend([ptr,len(x)])
   elif t=='write':
    init,want=x;q,ptr,old=view(init);built.append((q,old,init,want));actualargs.extend([ptr,len(init)])
   else:actualargs.append(x)
  f=cfn(l,name,[v for t in types for v in ([V,C.c_size_t] if t in ('read','write') else [U])]);got=f(*actualargs);assert got==expected&M
  for q,old,init,want in built:checkbuf(q,old,init,want)
  native_counts+=1
for pin in lock['nls_receipts']:
 m=pin['module'];_,r=load(lib,pin);tag=m.removeprefix('linux_nls_').removesuffix('_values_v1');filename='nls_'+tag.replace('_','-')+'.c'
 src=lib/'tests/linux_reference/nls_singlebyte_locked/fs/nls'/filename;raw=check(src.read_bytes(),dict(sha256=r['original_source_sha256'],git_blob_sha1=r['original_git_blob'])).decode()
 d=build/m;d.mkdir();c=d/'original.c';c.write_text(original_lines(raw));assert hashlib.sha256(c.read_bytes()).hexdigest()==r['original_tu_sha256']
 cs=[];rh=[]
 for opt in ('-O0','-O2'):
  so=d/(opt[2:]+'.so');run(['cc','-shared','-fPIC',opt,c,'-o',so]);cs.append(C.CDLL(str(so)));rh.append(dict(opt=opt,sha256=hashlib.sha256(so.read_bytes()).hexdigest()))
 profiles.append(dict(module=m,exact_original_tu_sha256=r['original_tu_sha256'],small_original_builds=rh))
 for x in (65,0,128):
  vals=[];old=b'\x91'*4
  for cl in cs:
   g,gp,gb=view(bytes([x]));q,qp,qb=view(old);rc=cfn(cl,'wrapped_char2uni',[V,C.c_int,V],C.c_int)(gp,1,qp);vals.append((rc&M,bytes(q)[12:16]));checkbuf(g,gb,bytes([x]),bytes([x]));checkbuf(q,qb,old,vals[-1][1]);c_counts+=1
  assert vals[0]==vals[1];rc,want=vals[0];actual_pair(m,'char2uni',[bytes([x]),(old,want),1],['read','write','u64'],rc);note(m,'char2uni',[x,1],rc,want)
 for cp in (65,0,0xffff):
  vals=[];old=b'\x91'*2
  for cl in cs:
   q,qp,qb=view(old);rc=cfn(cl,'wrapped_uni2char',[C.c_uint16,V,C.c_int],C.c_int)(cp,qp,1);vals.append((rc&M,bytes(q)[12:14]));checkbuf(q,qb,old,vals[-1][1]);c_counts+=1
  assert vals[0]==vals[1];rc,want=vals[0];actual_pair(m,'uni2char',[(old,want),cp,1],['write','u64','u64'],rc);note(m,'uni2char',[cp,1],rc,want)
 for op,x in (('tolower',65),('tolower',128),('toupper',97),('toupper',128)):
  vals=[cfn(cl,'wrapped_'+op,[C.c_ubyte],C.c_ubyte)(x) for cl in cs];c_counts+=2;assert vals[0]==vals[1];actual_pair(m,op,[x],['u64'],vals[0]);note(m,op,[x],vals[0])
 for left,right,n in ((b'A',b'a',1),(b'A',b'z',1),(b'',b'',0)):
  vals=[]
  for cl in cs:
   g,gp,gb=view(left);q,qp,qb=view(right);rc=cfn(cl,'wrapped_strnicmp',[V,V,C.c_int],C.c_int)(gp,qp,n);vals.append(rc&M);checkbuf(g,gb,left,left);checkbuf(q,qb,right,right);c_counts+=1
  assert vals[0]==vals[1];actual_pair(m,'strnicmp',[left,right,n],['read','read','u64'],vals[0]);note(m,'strnicmp',[left.hex(),right.hex(),n],vals[0])
 vals=[cfn(cl,'wrapped_nullsize',[],C.c_int)() for cl in cs];c_counts+=2;assert vals==[1,1];actual_pair(m,'nullsize',[],[],1);note(m,'nullsize',[],1)
 # Separate checked adapter shapes, no invocation of invalid original C.
 actual_pair(m,'char2uni',[b'A',(b'\x91',b'\x91'),1],['read','write','u64'],INVALID);note(m,'char2uni_short_output',[65,1],INVALID,b'\x91')
 gate('original-small-'+m)
# Original errno fixed numeric display label, prior exact original C small profiles.
d=build/'errname';d.mkdir()
base=lib/'tests/linux_reference/errname_locked';text={}
for path,pin in err['original_locks'].items():text[path]=check((base/path).read_bytes(),dict(sha256=pin['sha256'],git_blob_sha1=pin['git_blob'])).decode()
for sub in ('linux','asm'):(d/sub).mkdir()
(d/'linux/build_bug.h').write_text('#define BUILD_BUG_ON_ZERO(e) (0*sizeof(char[1-2*!!(e)]))\n#define static_assert _Static_assert\n')
(d/'linux/kernel.h').write_text('#include <stddef.h>\n#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define IS_ENABLED(x) 0\n#define EXPORT_SYMBOL(x)\n')
(d/'linux/errname.h').write_text('const char *errname(int err);\n');(d/'asm/errno.h').write_text('#include <asm-generic/errno.h>\n')
math=text['include/linux/math.h'];defs=[]
for n in ('abs(x)','__abs_choose_expr(x, type, other)'):
 at=math.index('#define '+n);end=math.index('\n\n',at);defs.append(math[at:end])
(d/'linux/math.h').write_text('\n'.join(defs)+'\n')
cs=[];rh=[]
for opt in ('-O0','-O2'):
 so=d/('original'+opt[2:]+'.so');run(['cc','-shared','-fPIC','-fno-strict-overflow',opt,'-I'+str(d),'-I'+str(base/'include'),'-I'+str(base/'include/uapi'),base/'lib/errname.c','-o',so]);cs.append(C.CDLL(str(so)));rh.append(dict(opt=opt,sha256=hashlib.sha256(so.read_bytes()).hexdigest()))
profiles.append(dict(module='linux_errname_v1',small_original_builds=rh))
for raw in (5,-5,11,-11,0,(1<<32)|5):
 vals=[]
 for cl in cs:
  p0=cfn(cl,'errname',[C.c_int],V)(C.c_int(raw&0xffffffff).value);vals.append(C.string_at(p0) if p0 else None);c_counts+=1
 assert vals[0]==vals[1];want=vals[0];old=b'\x91'*32;out=old if want is None else want+b'\0'+old[len(want)+1:];status=M if want is None else len(want)
 for l in libs:
  q,ptr,before=view(old);got=cfn(l,'native_linux_errname_v1',[U,V,C.c_size_t])(raw&M,ptr,len(old));assert got==status;checkbuf(q,before,old,out);native_counts+=1
 note('linux_errname_v1','errname',[raw&M],status,out)
for l in libs:
 old=b'\x91'*3;q,ptr,before=view(old);assert cfn(l,'native_linux_errname_v1',[U,V,C.c_size_t])(5,ptr,len(old))==INVALID;checkbuf(q,before,old,old);native_counts+=1
note('linux_errname_v1','errname_short_output',[5,3],INVALID,b'\x91'*3);gate('original-errname')
# Existing regular support provider smoke, not new source coverage.
for order,width in [('le',16),('le',24),('le',32),('le',64),('be',16),('be',24),('be',32),('be',48),('be',64)]:
 n=width//8;raw=bytes(range(1,n+2));endian='little' if order=='le' else 'big';num=int.from_bytes(raw[1:1+n],endian);v=0x102030405060708&((1<<width)-1);want=raw[:1]+v.to_bytes(n,endian)+raw[1+n:]
 for l in libs:
  q,ptr,before=view(raw);assert cfn(l,f'native_linux_get_unaligned_{order}{width}_v1',[V,C.c_size_t,U])(ptr,len(raw),1)==num;checkbuf(q,before,raw,raw)
  q,ptr,before=view(raw);assert cfn(l,f'native_linux_put_unaligned_{order}{width}_v1',[V,C.c_size_t,U,U])(ptr,len(raw),1,v)==0;checkbuf(q,before,raw,want);native_counts+=2
 note('linux_unaligned_fixed_v1','get_'+order+str(width),[raw.hex(),1],num);note('linux_unaligned_fixed_v1','put_'+order+str(width),[raw.hex(),1,v],0,want)
for order in ('le','be'):
 raw=bytes(range(1,10));old=b'\x91'*8;num=int.from_bytes(raw[1:9],'little' if order=='le' else 'big');want=num.to_bytes(8,'little')
 for l in libs:
  q,ptr,before=view(raw);o,op,ob=view(old);assert cfn(l,f'native_linux_get_unaligned_{order}64_checked_v1',[V,C.c_size_t,U,V,C.c_size_t])(ptr,len(raw),1,op,len(old))==0;checkbuf(q,before,raw,raw);checkbuf(o,ob,old,want);native_counts+=1
 note('linux_unaligned_fixed_v1','get_'+order+'64_checked',[raw.hex(),1],0,want)
gate('complete')
print(json.dumps(dict(scope=lock['scope'],frozen_180_103_unchanged=True,frozen_316_635_unchanged=True,independent_objects=11,independent_exports=75,independent_candidate_objects=10,independent_candidate_exports=55,support_provider=reg['object_sha256'],old_fast_not_linked=reg['old_fast_selected_object'],two_cold_machine_objects_identical=True,machine=machine,typed_edges=edges,forward_reverse_images=[fi,ri],missing_regular_negative=missing,actual_original_small_c_comparisons=c_counts,actual_twin_native_calls=native_counts,prior_original_c_comparisons_not_new=elig['terminal_summary']['prior_original_c_comparisons_sum_not_new'],small_original_profiles=profiles,smoke_rows=smoke,resource_snapshots=snap,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
