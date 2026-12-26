#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-aggregate-units-optin-v1.json'
MASK32=(1<<32)-1;MASK64=(1<<64)-1;ERR=(1<<64)-22
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def run(cmd,**kw):return subprocess.run([str(x) for x in cmd],check=True,capture_output=True,**kw).stdout
def verify_bytes(r,d):
    assert (len(d),sha(d),blob(d))==(r['bytes'],r['sha256'],r['git_blob'])
def main():
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    bundle=a.bundle.resolve();b=a.build.resolve();co=a.compiler.resolve();m=json.loads(MANIFEST.read_text());assert m['deployment'] is False
    assert sha(co.read_bytes())==m['compiler_sha256']
    assert b!=bundle and bundle not in b.parents;b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    rows=m['rows'];assert len(rows)==21 and len({r['bundle_path'] for r in rows})==21
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==9
    objects=[];cold=[]
    for tag in ('a','b'):
        d=b/tag;d.mkdir();paths=[]
        for r in mods:
            n=r['module'];src=(bundle/r['bundle_path']).read_bytes();o=d/(n+'.o');o.write_bytes(run([co],input=src,env={'PATH':''}));assert sha(o.read_bytes())==r['object_sha256']
            syms=run(['nm','-u',o]).decode().split();assert set(syms[1::2])==set(r['typed_relocations'])
            rel=run(['readelf','-Wr',o]).decode();assert rel.count('R_X86_64_PLT32')==sum(r['typed_relocations'].values())
            for sym,count in r['typed_relocations'].items():assert len(re.findall(r'R_X86_64_PLT32[^\n]*\b'+re.escape(sym)+r'\b',rel))==count
            paths.append(o)
        objects.append(paths);so=d/'bundle.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*paths]);cold.append(so)
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objects)) and cold[0].read_bytes()==cold[1].read_bytes()
    rev=b/'reverse.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',rev,*reversed(objects[0])])
    libs=[C.CDLL(str(x)) for x in cold+[rev]]
    fs=[]
    for l in libs:
        f=getattr(l,m['entries'][0]);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;fs.append(f)
    linux=bundle/'linux'
    text=lambda p:(linux/p).read_text()
    vs=text('lib/vsprintf.c');dv=text('include/asm-generic/div64.h')
    a0=vs.index('static const u16 decpair[100]');a1=vs.index('#elif BITS_PER_LONG == 32',a0);digits=vs[a0:a1]+'\n#endif\n'
    def get_c(s,signature):
        a=s.index(signature);return s[a:s.index('\n}',a)+2]+'\n'
    d0=dv.index('# define do_div(n,base)');divmacro=dv[d0:dv.index('\n\n#elif',d0)]
    seq=text('fs/seq_file.c');head=text('include/linux/seq_file.h');st=text('lib/string.c')
    prefix=head[head.index('struct seq_file {'):head.index('\tsize_t pad_until;')]+'};\n'
    defs=[get_c(seq,'static void seq_set_overflow('),get_c(seq,'int seq_write('),get_c(seq,'void seq_putc('),get_c(seq,'void __seq_puts('),get_c(head,'static __always_inline void seq_puts('),get_c(seq,'void seq_put_decimal_ull_width('),get_c(seq,'void seq_put_decimal_ull('),get_c(seq,'void seq_put_decimal_ll(')]
    mm=re.search(r'^(?:static |__visible )?(?:size_t |int |void \*)memcpy\([^\n]*\)\n\{',st,re.M);assert mm
    memcpy=st[mm.start():st.index('\n}',mm.start())+2]
    stc=text('fs/proc/stat.c');enum_source=text('include/linux/kernel_stat.h');timec=text('kernel/time/time.c');math=text('include/linux/math64.h')
    def extract(s,pattern):v=re.search(pattern,s,re.S|re.M);assert v;return v.group(0)+'\n'
    enum=extract(enum_source,r'enum cpu_usage_stat \{[\s\S]*?\n\};')
    sumfrag=extract(stc,r'\t\tuser\s*\+= cpustat\[CPUTIME_USER\];[\s\S]*?\t\tguest_nice\s*\+= cpustat\[CPUTIME_GUEST_NICE\];')
    a0=stc.index('\tseq_put_decimal_ull(p, "cpu  "');a1=stc.index("\tseq_putc(p, '\\n');",a0)+len("\tseq_putc(p, '\\n');");linefrag=stc[a0:a1]
    fields=('user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice')
    assert tuple(re.findall(r'nsec_to_clock_t\((\w+)\)',linefrag))==fields
    macros='\n'.join([re.search(r'#define __USER_HZ[^\n]*',text('include/uapi/asm-generic/param.h')).group(),re.search(r'# define USER_HZ[^\n]*',text('include/asm-generic/param.h')).group(),re.search(r'#define NSEC_PER_SEC[^\n]*',text('include/vdso/time64.h')).group()])+'\n'
    tick=extract(timec,r'u64 nsec_to_clock_t\(u64 x\)[\s\S]*?\n\}')
    div=extract(math,r'static inline u64 div_u64_rem[\s\S]*?\n\}')+extract(math,r'static inline u64 div_u64\(u64 dividend[\s\S]*?\n\}')
    cbase='''#include <stdint.h>
#define BITS_PER_LONG 64
#define BITS_PER_LONG_LONG 64
#define __aligned(x) __attribute__((aligned(x)))
#define __force
#define cpu_to_le16(x) ((uint16_t)(x))
#define noinline_for_stack __attribute__((noinline))
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
'''+divmacro+'\n'+digits+'\n'+get_c(vs,'int num_to_str(')+'''
#include <stddef.h>
#define memcpy original_memcpy
#define strlen original_strlen
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
'''+prefix+'\n'+get_c(st,'size_t strlen(')+memcpy+'\n'+'\n'.join(defs)+'\n'+macros+div+tick+enum+'''
_Static_assert(sizeof(long)==8 && USER_HZ==100,"LP64 fixed numerical unit");
void aggregate(const u64*in,u64*out,struct seq_file*p){
 u64 user=0,nice=0,system=0,idle=0,iowait=0,irq=0,softirq=0,steal=0,guest=0,guest_nice=0;
 for(u64 i=0;i<in[0];i++){
  const u64 *cpustat=in+1+i*10;
'''+sumfrag+'''
 }
 u64 raw_fields[]={user,nice,system,idle,iowait,irq,softirq,steal,guest,guest_nice};
 for(int i=0;i<10;i++){out[i]=raw_fields[i];out[i+10]=nsec_to_clock_t(raw_fields[i]);}
'''+linefrag+'\n}\n'
    class State(C.Structure):_fields_=[('buf',C.c_void_p),('size',C.c_uint64),('from_',C.c_uint64),('count',C.c_uint64)]
    refs=[];cp=b/'original-aggregate.c';cp.write_text(cbase)
    for core in (False,True):
        for tag,san in [('O0',False),('O2',False),('O1',True)]:
            so=b/f'original-{int(core)}-{tag}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+tag,*(['-DCONFIG_SCHED_CORE'] if core else []),*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),cp,'-o',so]);lib=C.CDLL(str(so));f=lib.aggregate;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64),C.POINTER(State)];f.restype=None;refs.append(f)
    def pack(rows,n=None):
        return (len(rows) if n is None else n,)+tuple(x for r in rows+[(0,)*10]*(4-len(rows)) for x in r)
    order=(0,1,2,5,6,4,3,7,8,9)
    def model(row,cap):
        raw=tuple(sum(row[1+j*10+i] for j in range(row[0]))&MASK64 for i in order);ticks=tuple(x//10000000 for x in raw)
        buf=bytearray(b'\x91'*cap);pos=0
        for j,num in enumerate(ticks):
            lab=b'cpu  ' if j==0 else b' '
            if pos+2>=cap:pos=cap;continue
            if pos+len(lab)>=cap:pos=cap;continue
            buf[pos:pos+len(lab)]=lab;pos+=len(lab)
            if pos+1>=cap:pos=cap;continue
            v=str(num).encode()
            if pos+len(v)>cap:pos=cap;continue
            buf[pos:pos+len(v)]=v;pos+=len(v)
        if pos<cap:buf[pos]=10;pos+=1
        return pos,bytes(buf),struct.pack('<20Q',*raw,*ticks)+b'cpu  \0 \0'
    def orig(f,row,cap):
        off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);s=State(C.addressof(b)+off,cap,0,0);v=(C.c_uint64*41)(*row);o=(C.c_uint64*20)();f(v,o,C.byref(s));z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return s.count,z[off:off+cap],struct.pack('<20Q',*o)+b'cpu  \0 \0'
    def native(f,row,cap,il=328,sl=168,skew=0):
        off=17+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<41Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*208+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o);n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
        assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+168:]==w0[off+168:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
        if n==ERR:assert x==w0 and z==o0;return n,None,None
        return n,z[off:off+cap],x[off:off+168]
    rng=random.Random(0x7751);digest=hashlib.sha256();cases=guards=0
    rows=[pack([]),pack([(MASK64,)*10]*4),pack([(9999999,)*10]*4),pack([tuple(range(10))])]
    rows.extend(pack([tuple(10000000 if i==j else 0 for i in range(10))]*n) for j in range(10) for n in range(5))
    rows += [pack([tuple(rng.randrange(1<<64) for _ in range(10)) for j in range(rng.randrange(5))]) for _ in range(128)]
    for j,row in enumerate(rows):
        for cap in (0,8,64,216):
            want=model(row,cap);assert all(orig(f,row,cap)==want for f in refs) and all(native(f,row,cap,skew=j%8)==want for f in fs);cases+=1;digest.update(want[1]+want[2])
    for row,il,sl,cap in ((pack([],5),328,168,216),(pack([],MASK64),328,168,216),(pack([]),327,168,216),(pack([]),329,168,216),(pack([]),328,167,216),(pack([]),328,169,216),(pack([]),328,168,65537)):
        assert all(native(f,row,cap,il,sl)==(ERR,None,None) for f in fs);guards+=1
    missing=[]
    for name,symbol in [('linux_sched_proc_stat_sum_lp64_v1','native_linux_sched_proc_stat_sum_lp64_v1'),('linux_times_values_v1','native_linux_times_nsec_to_clock_t_v1'),('linux_sched_numeric_line_values_v2','native_linux_sched_stat_tick_line_v2')]:
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if x.stem!=name]],capture_output=True);assert proc.returncode and symbol in proc.stderr.decode();missing.append(name)
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(m['rows']),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),cold_same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),cold_objects_and_images_identical=True,reverse_order_semantics_pass=True,comparison_cases=cases,raw_rows=len(rows),original_c_profiles=['enum base/optional extra member','O0/O2/UBSan'],original_c_source_sha256=sha(cbase.encode()),shape_domain_refusals=guards,missing_provider_refusals=missing,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
