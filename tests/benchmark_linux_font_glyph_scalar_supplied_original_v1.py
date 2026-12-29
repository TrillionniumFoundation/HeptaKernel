#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched scalar-only native HIA vs original numeric C; no actual font or pointer uses."""
import argparse,ctypes as C,json,os,random,statistics,struct,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
R=Path(__file__).resolve().parents[1];MASK=(1<<32)-1;NAMES=('pitch','size','bit_pitch','pos');BAD=1<<63
REF_COMMIT='ed0ee82a3807af059152c54fa9fd13ec85c0c921'
REFS={
'tests/linux_font_glyph_scalar_supplied_native_v1.py':('de491c68b8cac870b2c603c5d96e1b9d828edd53','35b0563f4c0eea345c7568838da4221104c406efad4297738f06228709864698'),
'tests/linux_font_glyph_rotate_supplied_native_v1.py':('6400a4ab1b72a0efaa44c2e0e259704d1b57d084','07af50f48e1b8f5d04eeac0a0bb1ba2d6bc780fecb44b9612f8412a0500eda9d'),
'src/linux_font_glyph_scalar_supplied_v1.hepta':('123c55c57c3fd9b491f234461ae57549e710f56a','fcfdde275ca3af15e195d2f8b59c30662d3d6e2f543f4aaf01c84026482720ca'),
'tests/fixtures/linux_font_glyph_values_v1/scalar_target.c':('b0ee9605f683ffd62a877e20420c2910997c5d59','932efa5fbbfd3dd43f9a028ecc43e1b13d2bd64b09669ac4fb133bd1f084b1ef'),
'validation/native-linux-font-glyph-scalar-values-v1-20261224/receipt.json':('f4d3adacf193cfcc9ca1e97a2a197f4d15b861ce','d22a82f31844dd85c1192ef8da6849c11e4463e8c19e8246570c672fe0796d95'),
'tests/linux_reference/font_glyph_locked/lib/fonts/font_rotate.c':('275406008823b6194a768646063b6aa49aaa96f4','78bc7e73d9e4dcfc5ba43c72e44b96d69e4781d92082dd24f5e3f4fd2c3dbf64'),
'tests/linux_reference/font_glyph_locked/include/linux/font.h':('5e1cf9830084d51c9e477666e54b0d934b5cb6ad','f5b132c19eb697395e8817e41f9617c189c88bb9ab40770b7caead39e3bc2ede'),
'tests/linux_reference/font_glyph_locked/include/linux/math.h':('1e8fb3efbc8ce9099e11f43db6ff3088f1570e46','e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1'),
'tests/linux_reference/font_glyph_locked/include/uapi/linux/const.h':('565f309b9df8b158b8c5f91ccec25b55e957480d','806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855')}
def extract(root):
    for path,(bl,sh) in REFS.items():
        b=(root/path).read_bytes();assert (blob(b),sha(b))==(bl,sh)
    c,h,m,k=[(root/path).read_bytes() for path in list(REFS)[-4:]]
    def macro(f,token):
        i=f.index(token);end=f.index(b'\n',i)
        while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
        return f[i:end]
    def body(b,needle):
        i=b.index(needle);return b[i:b.index(b'\n}',i)+2]
    macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP')])
    code=macros+b'\n'+body(h,b'static inline unsigned int font_glyph_pitch(')+b'\n'+body(h,b'static inline unsigned int font_glyph_size(')+b'\n'+body(c,b'static unsigned int font_glyph_bit_pitch(')+b'\n'+body(c,b'static unsigned int __font_glyph_pos(')
    prior=json.loads((root/list(REFS)[4]).read_bytes());assert sha(code)==prior['exact_original_excerpts_sha256']
    return code,prior
def records():
    rng=random.Random(20261224);edge=list(range(18))+[31,32,63,64,127,128,255,256,65535,65536,1<<31]+list(range(MASK-16,MASK+1));rows=[]
    for w in edge:
        for h in edge:rows.append((w,h,rng.choice(edge),rng.choice(edge),rng.choice(edge)))
    for i in range(2048):rows.append(tuple(rng.getrandbits(32) for _ in range(5)))
    oo=[]
    for w,h,x,y,p in rows:
        pitch=((w+7)&MASK)//8;size=(pitch*h)&MASK;bitpitch=(w+7)&(MASK-7);off=(x+y*p)&MASK
        oo.append((w,h,x,y,p,pitch,size,bitpitch,off//8,128>>(off%8)))
    return oo,b''.join(struct.pack('<10I',*r) for r in oo)
HARNESS=r'''
#include <stdint.h>
/* Only the represented u32 domain is timed. Position/mask remain numbers. */
uint64_t original_pitch(uint64_t w){return font_glyph_pitch((unsigned int)w);}
uint64_t original_size(uint64_t w,uint64_t h){return font_glyph_size((unsigned int)w,(unsigned int)h);}
uint64_t original_bit_pitch(uint64_t w){return font_glyph_bit_pitch((unsigned int)w);}
uint64_t original_pos(uint64_t x,uint64_t y,uint64_t p){
 unsigned int bit=0;unsigned int byte=__font_glyph_pos((unsigned)x,(unsigned)y,(unsigned)p,&bit);
 return (uint64_t)byte|((uint64_t)bit<<32);
}
struct row {uint32_t w,h,x,y,p,pitch,size,bitpitch,byte,mask;};
typedef uint64_t (*one)(uint64_t);
typedef uint64_t (*two)(uint64_t,uint64_t);
typedef uint64_t (*three)(uint64_t,uint64_t,uint64_t);
uint64_t bench_pitch(one f,const struct row*r,uint64_t n,uint64_t loops){
 uint64_t total=0;for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<n;i++){
 uint64_t x=f(r[i].w);if(x!=r[i].pitch)return UINT64_MAX;total+=x;}return total;
}
uint64_t bench_size(two f,const struct row*r,uint64_t n,uint64_t loops){
 uint64_t total=0;for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<n;i++){
 uint64_t x=f(r[i].w,r[i].h);if(x!=r[i].size)return UINT64_MAX;total+=x;}return total;
}
uint64_t bench_bit_pitch(one f,const struct row*r,uint64_t n,uint64_t loops){
 uint64_t total=0;for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<n;i++){
 uint64_t x=f(r[i].w);if(x!=r[i].bitpitch)return UINT64_MAX;total+=x;}return total;
}
uint64_t bench_pos(three f,const struct row*r,uint64_t n,uint64_t loops){
 uint64_t total=0;for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<n;i++){
 uint64_t x=f(r[i].x,r[i].y,r[i].p);if(x!=((uint64_t)r[i].byte|((uint64_t)r[i].mask<<32)))return UINT64_MAX;total+=x;}return total;
}
'''
def funcs(lib,original):
    out=[]
    for name,arity in zip(NAMES,(1,2,1,3)):
        f=getattr(lib,'original_'+name if original else 'native_linux_font_glyph_'+name+'_supplied_v1');f.argtypes=[C.c_uint64]*arity;f.restype=C.c_uint64;out.append(f)
    return out
def sweeps(lib):
    ss=[]
    for n in NAMES:
        f=getattr(lib,'bench_'+n);f.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;ss.append(f)
    return ss
def totals(rows):
    return [sum(r[5] for r in rows),sum(r[6] for r in rows),sum(r[7] for r in rows),sum(r[8]|(r[9]<<32) for r in rows)]
def worker(root,b,arm):
    _,prior=extract(root);rows,raw=records();assert len(rows)==4164==prior['actual_rows'] and sha(raw)==prior['input_transcript_sha256']
    buf=C.create_string_buffer(raw,len(raw));values=totals(rows)
    ol=C.CDLL(str(b/'original-O2.so'));hl=C.CDLL(str(b/'hia.so'));fs=funcs(ol if arm=='C' else hl,arm=='C');bs=sweeps(ol);rs=[]
    for i,n in enumerate(NAMES):
        ptr=C.cast(fs[i],C.c_void_p);bench=bs[i]
        def sweep(loops):
            start=time.perf_counter_ns();v=bench(ptr,buf,len(rows),loops);elapsed=time.perf_counter_ns()-start;assert v==values[i]*loops;return elapsed/(loops*len(rows))
        cold=sweep(1);warm=sweep(2);hot=[sweep(64) for _ in range(5)]
        rs.append(dict(function=n,cold_first_ns_per_call=cold,warmup_ns_per_call=warm,hot_ns_per_call=hot,median_hot_ns_per_call=statistics.median(hot),checked_calls=len(rows)*(1+2+5*64)))
    assert buf.raw==raw
    return dict(arm=arm,functions=rs)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path);ap.add_argument('--reference-root',type=Path,required=True);ap.add_argument('--build',type=Path,required=True);ap.add_argument('--worker',choices=('C','HIA'));a=ap.parse_args();b=a.build.resolve();root=a.reference_root.resolve()
    if a.worker:print(json.dumps(worker(root,b,a.worker)));return
    fs=os.statvfs(b.parent);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
    b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    code,prior=extract(root);rows,raw=records();assert len(rows)==4164==prior['actual_rows'] and sha(raw)==prior['input_transcript_sha256'];buf=C.create_string_buffer(raw,len(raw))
    src=(root/list(REFS)[2]).read_bytes();objs=[compile_hia(co,src,b,k,{}) for k in ('cold-a','cold-b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==prior['object_sha256'];linked([objs[0]],b,'hia')
    cp=b/'original.c';cp.write_bytes(code+b'\n'+HARNESS.encode());profiles={};values=totals(rows)
    for name,opt,flags in [('O0','-O0',[]),('O2','-O2',[]),('UBtrap','-O2',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
        so=b/f'original-{name}.so';run(['gcc','-m64',opt,'-fno-builtin','-fPIC','-shared',*flags,cp,'-o',so]);lib=C.CDLL(str(so));ss=sweeps(lib);fs=funcs(lib,True)
        for i in range(4):assert ss[i](C.cast(fs[i],C.c_void_p),buf,len(rows),1)==values[i]
        profiles[name]=dict(so_sha256=sha(so.read_bytes()),actual_checked_calls=len(rows)*4)
    assert buf.raw==raw
    # Invalid >u32 controls retained only on the HIA adapter, never cast into C.
    hf=funcs(C.CDLL(str(b/'hia.so')),False);bad=1<<32
    assert hf[0](bad)==BAD and hf[2](bad)==BAD and hf[1](bad,1)==BAD and hf[1](1,bad)==BAD and hf[3](bad,1,1)==BAD and hf[3](1,bad,1)==BAD and hf[3](1,1,bad)==BAD
    schedules=[['C','HIA','HIA','C'],['HIA','C','C','HIA']];trials=[]
    for block,order in enumerate(schedules):
        for i,arm in enumerate(order):
            result=run([sys.executable,__file__,'--reference-root',root,'--build',b,'--worker',arm],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
            trials.append(dict(block=block,position=i,**json.loads(result)))
    groups={}
    for i,n in enumerate(NAMES):
        cc=[t['functions'][i] for t in trials if t['arm']=='C'];hh=[t['functions'][i] for t in trials if t['arm']=='HIA'];assert len(cc)==len(hh)==4
        cold=[statistics.median([t['cold_first_ns_per_call'] for t in r]) for r in (cc,hh)];hot=[statistics.median([t['median_hot_ns_per_call'] for t in r]) for r in (cc,hh)]
        groups[n]=dict(cold_ns_per_call_C_HIA=cold,hot_ns_per_call_C_HIA=hot,cold_C_over_HIA=cold[0]/cold[1],hot_C_over_HIA=hot[0]/hot[1],HIA_faster_cold=cold[1]<cold[0],HIA_faster_hot=hot[1]<hot[0])
    out=dict(status='MEASURED',scope='anonymous uint32 geometry numerical values only, not actual font/address/memory/device or kernel',root_reference_commit=REF_COMMIT,root_reference_files=REFS,exact_original_excerpts_sha256=sha(code),input_transcript_sha256=sha(raw),source_sha256=sha(src),native_object_sha256=sha(objs[0].read_bytes()),compiler_sha256=PIN,compiler_info=run(['gcc','--version']).decode().splitlines()[0],original_c_harness_sha256=sha(cp.read_bytes()),qualified_rows=len(rows),actual_original_C_profiles=profiles,actual_new_C_correctness_calls=4*len(rows)*3,HIA_invalid_controls=7,matched_timed_and_warm_calls=sum(f['checked_calls'] for t in trials for f in t['functions']),trials=trials,groups=groups,cold_definition='first per-function corpus sweep in fresh process after dlopen and corpus preparation, no physical cache eviction',hot_definition='median of five 64-pass sweeps after first and two warmup passes',cpu_affinity=list(os.sched_getaffinity(0)),original_domain='valid represented uint32; C wrapper packs numeric byte/mask pair, HIA also validates u64 inputs',live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'matched_timed_and_warm_calls':out['matched_timed_and_warm_calls'],'groups':groups}))
if __name__=='__main__':main()
