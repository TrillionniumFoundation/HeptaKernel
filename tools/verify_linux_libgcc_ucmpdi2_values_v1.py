#!/usr/bin/env python3
"""Original unsigned scalar helper C and independent ordinary HIA x86-64 values."""
import argparse,ctypes as C,hashlib,importlib.util,itertools,json,os,pathlib as P,random,re,struct,subprocess as S
p=argparse.ArgumentParser()
for k in ('compiler','qemu-i386','upstream','analyzer','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-libgcc-ucmpdi2-values-v1-source-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 x=os.statvfs(a.upstream);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();qemu=a.qemu_i386.resolve()
assert ident(comp.read_bytes())['sha256']==lock['compiler_sha256'] and ident(qemu.read_bytes())['sha256']==lock['qemu_i386_sha256']
def extract(t,m,e):i=t.index(m);return t[i:t.index(e,i)+len(e)]
h=check((a.upstream/'libgcc.h').read_bytes(),lock['upstream']['include/linux/libgcc.h']).decode();c=check((a.upstream/'ucmpdi2.c').read_bytes(),lock['upstream']['lib/ucmpdi2.c']).decode()
text=extract(h,'typedef int word_type','\n} DWunion;')+'\n'+extract(c,'word_type notrace __ucmpdi2(','\n}')+'\n';assert text.encode()==check((root/lock['fixture']['path']).read_bytes(),lock['fixture'])
reference='#define __LITTLE_ENDIAN 1\n#define notrace\ntypedef unsigned long long U;\n'+text+'U wrap_cmp(U a,U b){return __ucmpdi2(a,b);}\n'
cf=b/'original.c';cf.write_text(reference);refs=[];profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=b/f'original{i}.so';run('gcc','-shared','-fPIC','-fno-builtin',*flags,cf,'-o',so);l=C.CDLL(str(so));f=l.wrap_cmp;f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64;refs.append(f);profiles.append(dict(flags=flags,elf=ident(so.read_bytes())))
raw=check((root/lock['source']['path']).read_bytes(),lock['source'])
def native(tag,source):
 obj=b/(tag+'.o');so=b/(tag+'.so');obj.write_bytes(run(comp,input=source,env={'PATH':''}));run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
 l=C.CDLL(str(so));f=l.native_linux_libgcc_ucmpdi2_v1;f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64
 return f,obj,so,dict(object=ident(obj.read_bytes()),elf=ident(so.read_bytes()),nm=run('nm','-g','--defined-only',obj).decode())
f0,o0,s0,r0=native('cold0',raw);f1,o1,s1,r1=native('cold1',raw);assert r0==r1
M=(1<<64)-1
edges={0,M,0x5555555555555555,0xaaaaaaaaaaaaaaaa}
for bit in range(64):
 v=1<<bit;edges.update((v,v-1,v+1,M^v))
parts=(0,1,2,0x7fffffff,0x80000000,0xfffffffe,0xffffffff)
for hi,lo in itertools.product(parts,repeat=2):edges.add((hi<<32)|lo)
edges=sorted(edges);rng=random.Random(0x55434d50444932)
cross=list(itertools.product(edges,repeat=2));randomrows=[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(16384)]
samehi=[((h<<32)|l,(h<<32)|r) for h,l,r in itertools.product(parts,repeat=3)];same_lo=[((h<<32)|l,(r<<32)|l) for h,l,r in itertools.product(parts,repeat=3)]
rows=cross+randomrows+samehi+same_lo;h=hashlib.sha256();class_counts=[0,0,0];target=[]
def model(x,y):return 0 if x<y else 2 if x>y else 1
for i,(x,y) in enumerate(rows):
 v=model(x,y);got=[f(x,y) for f in [*refs,f0,f1]];assert got==[v]*5,(x,y,v,got);class_counts[v]+=1;h.update(struct.pack('<QQQ',x,y,v))
 if i%47==0 or i>=len(cross)+len(randomrows) or x==y:target.append((x,y,v))
# Genuine original C i386 scalar ABI in a normal QEMU user-mode process. Expected table generated independently in Python.
t='\n'.join('{'+f'{x}ULL,{y}ULL,{v}ULL'+'},' for x,y,v in target)
i386=b/'original32.c';i386.write_text(reference+'''
_Static_assert(sizeof(word_type)==4,"i386 original word_type");
struct row{U x,y,v;};static const struct row rows[]={
'''+t+'''
};
void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
 const struct row *p=&rows[i];if(wrap_cmp(p->x,p->y)!=p->v){status=1;break;}}
 __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}
''')
def build32(src,exe,opt):run('gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,src,'-o',exe)
i386_profiles=[]
for opt in ('-O0','-O2'):
 exe=b/('i386'+opt);build32(i386,exe,opt);info=run('readelf','-h',exe).decode();assert 'ELF32' in info and 'Intel 80386' in info;run(qemu,exe);i386_profiles.append(dict(opt=opt,rows=len(target),elf=ident(exe.read_bytes()),ordinary_qemu_user_return=0))
badref=b/'wrong_expected.c';badref.write_text(i386.read_text().replace('!=p->v','!=p->v+1ULL',1));badexe=b/'i386-wrong';build32(badref,badexe,'-O2');assert S.run([str(qemu),str(badexe)],capture_output=True).returncode==1
mut=[]
signed=raw.replace(b'  less:bool = compare.lt(a,b)\n  more:bool = compare.lt(b,a)',b'  sa:i64 = int.cast(a) {"mode":"wrap"}\n  sb:i64 = int.cast(b) {"mode":"wrap"}\n  less:bool = compare.lt(sa,sb)\n  more:bool = compare.lt(sb,sa)')
assert signed!=raw
for d,changed in [('reverse_order',raw.replace(b'compare.lt(a,b)',b'compare.lt(b,a)')),('equality_is_two',raw.replace(b'{"value":1}',b'{"value":2}')),('unsigned_as_signed_same_abi',signed)]:
 assert changed!=raw
 f,o,s,receipt=native(d,changed);bad=sum(f(x,y)!=model(x,y) for x,y in cross);assert bad;mut.append(dict(name=d,disagreements=bad,**receipt))
 # Exact same public ABI record under every semantic mutant.
 def abi(p):
  l=next(x for x in run('readelf','-WS',p).decode().splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',x));_,off,sz=map(lambda x:int(x,16),l.split('PROGBITS',1)[1].split()[:3]);return p.read_bytes()[off:off+sz]
 assert abi(o)==abi(o0)
# Strict original ordinary fixed-frame analyzer and unchanged isolated 16KiB + caller reserve.
anfile=a.analyzer.resolve();check(anfile.read_bytes(),lock['ordinary_analyzer']);spec=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(spec);spec.loader.exec_module(an);an.NAMES={'native_linux_libgcc_ucmpdi2_v1'}
static=an.analyze(s0,len(re.findall(rb'^fn ',raw,re.M)));assert static['engineering_pass']==1 and static['engineering_hold']==0
host=root/lock['stack_consumer']['path'];check(host.read_bytes(),lock['stack_consumer']);obs=[]
for i,so in enumerate((s0,s1)):
 exe=b/f'consumer-{i}';run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(b),'-Wl,--no-undefined','-l:'+so.name,'-o',exe);assert b'U native_linux_libgcc_ucmpdi2_v1' in run('nm','-D',exe)
 p=S.run([str(exe)],env=dict(os.environ,LD_LIBRARY_PATH=str(b)),capture_output=True,timeout=30);assert p.returncode==0,(p.returncode,p.stderr)
 guard=json.loads(p.stdout);assert guard==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=64,guard_faults=2);obs.append(dict(cold=i,guard=guard,consumer=ident(exe.read_bytes())))
end=resource();print(json.dumps(dict(scope=lock['scope'],status='QUALIFIED_ORDINARY_ORIGINAL_UNSIGNED_COMPARE',source=ident(raw),original_fixture=ident(text.encode()),native_two_cold=r0,original_lp64_profiles=profiles,original_i386_profiles=i386_profiles,original_i386_wrong_expected_refused=True,rows=len(rows),crossproduct_rows=len(cross),random_rows=len(randomrows),same_high_word_rows=len(samehi),same_low_word_rows=len(same_lo),result_class_counts=class_counts,original_lp64_c_calls=3*len(rows),native_calls=2*len(rows),independent_model='unsigned mathematical 0 (less), 1 (equal), 2 (greater)',transcript_sha256=h.hexdigest(),compiled_same_symbol_mutants=mut,strict_ordinary_stack=static,ordinary_guard=obs,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),indent=2,sort_keys=True))
