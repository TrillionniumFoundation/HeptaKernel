#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generic string function host cost using exact public benchmark lengths and seed."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,extract
from linux_string_move_native_v1 import native,link
from linux_strnlen_early_nul_native_v1 import REV,KUNIT_BLOB,KUNIT_SHA
from linux_put_dec_reverse_values_native_v1 import body
import linux_taus113_supplied_values_native_v1 as taus
import argparse,hashlib,json,struct,tempfile,os,shutil,subprocess,re,statistics
from pathlib import Path
FIX=ROOT/'tests/fixtures/linux_string_literal_cost_v1/bench.c'
PINS=[('linux_string_v1','eb4d0e706dddd01a7acbc8cb7f753989cede8e7735c7c46b1f23f0e2ae1ab46a','a3df54e0ae7ed51d9c0f561782ff160880d8898cd936fbe44cfb86a6efd31827'),('linux_string_cstr_v1','99085c2e777190afdfa752592bde54adb2482c3e5f37865d05f7768db6bd7e6d','ee3c45f4f6d24f4d248e09c48d66595cd3c0f5a55d64219cc6db1751bcd71415')]
OPS=('strlen','strnlen','strchr','strrchr')
def original_c():
    raw=ORIGINAL.read_bytes();assert sha(raw)==ORIGINAL_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==ORIGINAL_BLOB
    text=raw.decode();defs=[extract(text,'strlen'),extract(text,'strnlen')]
    defs.extend(body(raw,('char *'+name+'(').encode()).decode() for name in ('strchr','strrchr'))
    c='#include <stddef.h>\n'+'\n'.join('#define '+n+' original_'+n for n in OPS)+'\n'+'\n'.join(defs)+'\n'
    return c.encode()
def original_seed():
    h=taus.orig('include/linux/prandom.h');r=taus.orig('lib/random32.c')
    pre=b'''#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint32_t u32;typedef uint64_t u64;typedef uint8_t u8;
struct rnd_state {u32 s1,s2,s3,s4;};
#define BITS_PER_BYTE 8
static void put_word(u32 val,void *p){memcpy(p,&val,4);}
#define put_unaligned(v,p) put_word((v),(p))
'''
    code=b'\n'.join([taus.function(h,b'static inline u32 __seed('),taus.function(h,b'static inline void prandom_seed_state('),taus.function(r,b'u32 prandom_u32_state('),taus.function(r,b'void prandom_bytes_state(')])
    adapter=b'''\nvoid original_fill_benchmark(unsigned char*b,size_t n){struct rnd_state st;prandom_seed_state(&st,888);prandom_bytes_state(&st,b,n);for(size_t i=0;i<n;i++)if(!b[i])b[i]=1;b[n-1]=0;}\n'''
    return pre+code+adapter
def independent_bytes(n):
    words=taus.model_seed(888);out=bytearray()
    while len(out)<n:
        v,words=taus.model_step(words);out+=v.to_bytes(4,'little')
    out=out[:n]
    for i,v in enumerate(out):
        if not v:out[i]=1
    out[-1]=0;return bytes(out)
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','linux','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+5*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    k=run('git','-C',str(a.linux),'show',REV+':lib/tests/string_kunit.c');assert sha(k)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==KUNIT_BLOB
    lens=k[k.index(b'static const size_t bench_lens[]'):];lens=lens[:lens.index(b'};')+2];ls=[int(x) for x in re.findall(rb'\d+',lens)]
    assert ls==[0,1,7,8,16,31,64,127,512,1024,3173,4096] and b'#define STRING_BENCH_SEED\t888' in k and b'#define STRING_BENCH_WORKLOAD\t(1 * MEGA)' in k
    expected=independent_bytes(4097)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'lengths.inc').write_bytes(lens);(d/'host.c').write_bytes(FIX.read_bytes())
        c,seed=original_c(),original_seed();(d/'original.c').write_bytes(c);(d/'seed.c').write_bytes(seed)
        run('cc','-shared','-fPIC','-O2','-fno-builtin','-fno-strict-aliasing','-ffile-prefix-map='+str(d)+'=.','original.c','seed.c','-o','original.so',cwd=d)
        objects=[]
        for m,s,o in PINS:
            raw=(ROOT/'src'/(m+'.hepta')).read_bytes();assert sha(raw)==s;obj=native(comp,raw);assert sha(obj)==o;x=d/(m+'.o');x.write_bytes(obj);objects.append(x)
        so=link(d,objects,'native.so');assert so.read_bytes()==link(d,objects,'native-replay.so').read_bytes()
        run('cc','-O2','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','host.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:original.so','-l:native.so','-o','host',cwd=d)
        results=[]
        for mode in (0,1):
            proc=subprocess.run([str(d/'host'),str(mode)],capture_output=True,timeout=180);assert proc.returncode==0,(proc.returncode,proc.stderr)
            lines=proc.stdout.decode().splitlines();assert lines[0].startswith('input ') and bytes.fromhex(lines[0][6:])==expected and lines[-1]=='unchanged'
            for line in lines[1:-1]:
                op,li,iters,round,order,*ts=map(int,line.split());assert iters==min(16384,1000000//max(ls[li],1)) and len(ts)==4 and min(ts)>0
                kinds=[order,1-order,1-order,order];cc=[v for v,z in zip(ts,kinds) if z==0];hia=[v for v,z in zip(ts,kinds) if z==1]
                results.append(dict(process=mode,op=OPS[op],length=ls[li],iters=iters,round=round,ABBA_order='HCC H' if order else 'CHH C',raw_ns=ts,C_ns=sum(cc),HIA_ns=sum(hia),paired_HIA_over_C=sum(hia)/sum(cc),verified_per_arm_return_checksum=2*iters*ls[li]))
        assert len(results)==2*4*12*3
        measurements=[]
        for op in OPS:
            for n in ls:
                row=[q for q in results if q['op']==op and q['length']==n];rr=[q['paired_HIA_over_C'] for q in row]
                measurements.append(dict(op=op,length=n,paired_median=statistics.median(rr),paired_min=min(rr),paired_max=max(rr),pairs=len(rr)))
        report=dict(status='MEASURED_HOST_COST_NOT_KERNEL',original_revision=REV,original_KUnit_git_blob=KUNIT_BLOB,original_KUnit_sha256=KUNIT_SHA,original_bench_len_excerpt_sha256=sha(lens),original_lengths=ls,original_seed=888,original_workload_declared='1 * MEGA',host_iterations='min(16384,1000000/max(length,1)); changed only host timing budget, not original benchmark body',original_generic_C_source_sha256=sha(c),original_fixed_numeric_seed_source_sha256=sha(seed),original_generic_C_object_sha256=sha((d/'original.so').read_bytes()),host_source_sha256=sha(FIX.read_bytes()),host_ELF_sha256=sha((d/'host').read_bytes()),HIA_pins=PINS,HIA_linked_sha256=sha(so.read_bytes()),compiler_sha256=COMPILER_SHA,whole_input_sha256=sha(expected),actual_timed_calls=sum(q['iters']*4 for q in results),measured_pairs=results,summary=measurements,scope='Two independent host caller processes per original exact 12 public KUnit lengths and fixed seed888 anonymous suffix buffer. Original generic Linux C vs existing pinned HIA, both noinline wrapper + volatile function pointer, same bounded warmups and ABBA, exact return checksums and unchanged input. Host CLOCK_MONOTONIC_RAW, shared CPU scheduling, not kernel KUnit/ktime/preemption/log or target kernel performance. No source replacement, no production.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print('timed calls',report['actual_timed_calls'])
        for op in OPS:
            row=[x['paired_median'] for x in measurements if x['op']==op];print(op,min(row),statistics.median(row),max(row))
if __name__=='__main__':main()
