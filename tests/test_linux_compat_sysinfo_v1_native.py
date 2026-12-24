#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse, ctypes as C, hashlib as H, json, pathlib as P, random, struct, subprocess as S, sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_compat_sysinfo_v1 import load, ident, author
U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
def run(cmd,**kw):return S.run([str(c) for c in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux,build):
    s=(linux/'kernel/sys.c').read_text();u=(linux/'include/uapi/linux/sysinfo.h').read_text()
    nstart=u.index('struct sysinfo {');nend=u.index('\n};',nstart)+3
    cstart=s.index('struct compat_sysinfo {');cend=s.index('\n};',cstart)+3
    fstart=s.index('mem_total = info->totalram + info->totalswap;');fend=s.index('\nout:\n\treturn 0;',fstart)+len('\nout:\n\treturn 0;')
    gstart=s.index('if (upper_32_bits(s.totalram) || upper_32_bits(s.totalswap))');gend=s.index('\n\tif (copy_to_user(info, &s_32,',gstart)
    assert 'val->mem_unit = PAGE_SIZE;' in (linux/'mm/show_mem.c').read_text()
    sw=(linux/'mm/swapfile.c').read_text();start=sw.index('void si_swapinfo(');end=sw.index('\n}',start)
    assert 'mem_unit' not in sw[start:end]
    assert 'select HAVE_PAGE_SIZE_4KB' in (linux/'arch/x86/Kconfig').read_text()
    assert 'default\t12 if PAGE_SIZE_4KB' in (linux/'arch/Kconfig').read_text()
    code='''#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef long __kernel_long_t;
typedef unsigned long __kernel_ulong_t;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef int32_t s32;
typedef uint32_t u32;
typedef uint16_t u16;
#define PAGE_SIZE 4096UL
#define upper_32_bits(x) ((uint32_t)((x)>>32))
'''+u[nstart:nend]+'\n'+s[cstart:cend]+'''
_Static_assert(sizeof(struct sysinfo)==112,"native ABI");
_Static_assert(sizeof(struct compat_sysinfo)==64,"compat ABI");
_Static_assert(offsetof(struct sysinfo,uptime)==0 && offsetof(struct sysinfo,loads)==8 && offsetof(struct sysinfo,totalram)==32 && offsetof(struct sysinfo,totalswap)==64 && offsetof(struct sysinfo,procs)==80 && offsetof(struct sysinfo,totalhigh)==88 && offsetof(struct sysinfo,mem_unit)==104,"native offsets");
_Static_assert(offsetof(struct compat_sysinfo,uptime)==0 && offsetof(struct compat_sysinfo,loads)==4 && offsetof(struct compat_sysinfo,totalram)==16 && offsetof(struct compat_sysinfo,totalswap)==32 && offsetof(struct compat_sysinfo,procs)==40 && offsetof(struct compat_sysinfo,totalhigh)==44 && offsetof(struct compat_sysinfo,mem_unit)==52,"compat offsets");
static int native_scale(struct sysinfo *info) {
    unsigned long mem_total,sav_total;
    unsigned int mem_unit,bitcount;
    '''+s[fstart:fend]+'''
}
void original(const void *raw,void *out) {
    struct sysinfo s;
    struct compat_sysinfo s_32;
    memcpy(&s,raw,sizeof(s));
    native_scale(&s);
    '''+s[gstart:gend]+'''
    memcpy(out,&s_32,sizeof(s_32));
}
'''
    src=build/'oracle.c';src.write_text(code);result=[]
    for opt in ('O0','O2'):
        so=build/('oracle_'+opt+'.so')
        run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
        f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_void_p];f.restype=None;result.append(f)
    return result
def cref(f,raw):
    i=C.create_string_buffer(raw);o=C.create_string_buffer(64);f(i,o);return bytes(o)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr and not run(['nm','-u',obj]).strip()
    so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_compat_sysinfo_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,raw,il=112,ol=64,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128));oi,oo=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+64:]==oo[off+64:]
    if rc:assert now==oo;return rc,None
    return rc,now[off:off+64]
def make(fields,procs,pad=0,unit=4096,tail=0):
    assert len(fields)==12
    return struct.pack('<10QHHI2QII',*fields[:10],procs,pad&65535,(pad>>16)&U32,*fields[10:],unit,tail)
def model(raw):
    vals=list(struct.unpack_from('<10Q',raw));mem=vals[4:]+list(struct.unpack_from('<2Q',raw,88))
    procs=struct.unpack_from('<H',raw,80)[0];unit=4096
    total=(mem[0]+mem[4])&U64
    # Independent literal stepwise modulo arithmetic matching original loop.
    ok=total>=mem[0] and total>=mem[4]
    if ok:
        for _ in range(12):
            nxt=(total<<1)&U64
            if nxt<total:ok=False;break
            total=nxt
    if ok:
        mem=[(x<<12)&U64 for x in mem];unit=1
    down=bool((mem[0]>>32) or (mem[4]>>32))
    if down and unit==1:mem=[x>>12 for x in mem];unit=4096
    return struct.pack('<10IHH3I8x',*[x&U32 for x in vals[:4]+mem[:6]],procs,0,*[x&U32 for x in mem[6:]],unit),(ok,down)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args()
    linux=a.linux_root.resolve();lock=load(linux);build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve()
    assert H.sha256(compiler.read_bytes()).hexdigest()==lock['compiler_sha256']
    source=(ROOT/'src/linux_compat_sysinfo_v1.hepta').read_bytes();assert source==author().encode()
    refs=original(linux,build);f,o=native(build,compiler,source,'native_a');g,ob=native(build,compiler,source,'native_b');assert o.read_bytes()==ob.read_bytes()
    rng=random.Random(20261224);cases=[]
    boundary=sorted({0,1,2,1023,1024,4095,4096,U32-1,U32,U32+1,U64-1,U64,*(v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1))})
    for r in boundary:
        for sw in (0,1,0xfffff,0x100000,(1<<52)-1,1<<52,U64):
            v=[rng.getrandbits(64) for _ in range(12)];v[4]=r;v[8]=sw;cases.append(make(v,r&65535,rng.getrandbits(48),tail=rng.getrandbits(32)))
    for _ in range(12000):
        v=[rng.getrandbits(rng.choice((16,20,32,40,52,64))) for _ in range(12)]
        cases.append(make(v,rng.getrandbits(16),rng.getrandbits(48),tail=rng.getrandbits(32)))
    d=H.sha256();categories={}
    for k,raw in enumerate(cases):
        m,c=model(raw);categories[str(c)]=categories.get(str(c),0)+1
        for h in refs:assert cref(h,raw)==m
        for h in (f,g):assert call(h,raw,skew=k%8)==(0,m),(k,call(h,raw),m.hex())
        d.update(raw+m)
    guards=0
    for unit in (0,1,2,4095,4096,4097,U32):
      raw=make([U64]*12,65535,0x123456789abc,unit,0xffffffff)
      for il,ol in ((0,64),(111,64),(113,64),(112,0),(112,63),(112,65),(112,64)):
        if il==112 and ol==64 and unit==4096:continue
        for h in (f,g):assert call(h,raw,il,ol,guards%8)==(ERR,None)
        guards+=1
    mutants=[]
    # Independent original C should observe each compilable changed semantics.
    for label,old,new,raw in [
     ('sum_limit',b'{"value":4503599627370495}',b'{"value":0}',make([0,0,0,0,1,0,0,0,0,0,0,0],0)),
     ('down_limit',b'{"value":4294967295}\n  rtoo',b'{"value":4294967296}\n  rtoo',make([0,0,0,0,1<<20,0,0,0,0,0,0,0],0)),
     ('padding',b'{"value":42}',b'{"value":43}',make([0]*12,0xffff)),
     ('shift',b'{"value":12}\n  bu',b'{"value":11}\n  bu',make([0,0,0,0,1,0,0,0,0,0,0,0],0))]:
        assert source.count(old)==1,label
        bad=source.replace(old,new);m,_=native(build,compiler,bad,'mutant_'+label)
        assert call(m,raw)!=(0,cref(refs[0],raw)),label;mutants.append(label)
    wrong=build/'wrong_source';wrong.mkdir(exist_ok=True)
    for path in lock['source']:
        o_path=wrong/path;o_path.parent.mkdir(parents=True,exist_ok=True)
        o_path.write_bytes((linux/path).read_bytes()+(b'\n' if path=='kernel/sys.c' else b''))
    try:load(wrong)
    except ValueError as exc:assert str(exc)=='wrong source: kernel/sys.c'
    else:raise AssertionError('changed original source accepted')
    receipt={'linux_commit':lock['linux_commit'],'source':ident(source),'compiler_sha256':lock['compiler_sha256'],'oracle_source':ident((build/'oracle.c').read_bytes()),'native_object':ident(o.read_bytes()),'cases_per_native_build':len(cases),'guard_cases_per_native_build':guards,'native_builds':2,'c_compilers':['gcc -O0','gcc -O2'],'gcc_version':run(['gcc','-dumpfullversion']).decode().strip(),'ld_version':run(['ld','--version']).decode().splitlines()[0],'path_counts_native_scaled_and_upper32':categories,'expected_transcript_sha256':d.hexdigest(),'negative_mutants':mutants,'source_lock_wrong_original':'REFUSED','live_acquisition':False,'copy_to_user':False,'default_dispatch_changed':False,'status':'PASS'}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
