#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three-way paired cost using unchanged original fixture workload and exact old/new objects."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA
from linux_string_move_native_v1 import native,link
import linux_string_literal_cost_native_v1 as base
import linux_string_nul_scan_unrolled_native_v1 as sem
import argparse,hashlib,json,statistics,subprocess,tempfile,os,shutil,re
from pathlib import Path
BASE=ROOT/'validation/native-linux-string-literal-cost-v1-20261224/report.json'
SEM=ROOT/'validation/native-linux-string-nul-scan-unrolled-v1-20261224/report.json'
def derive_fixture():
    src=base.FIX.read_text();assert sha(src.encode())=='601824f1e19a01793fe52a49c26f2cff39a5814a641b3b39972ba2545b85aa95'
    src=src.replace('#include <assert.h>','#include <assert.h>\n#include <dlfcn.h>')
    a=src.index('extern uint64_t native_linux_strlen_v1');b=src.index('typedef uint64_t(*call_fn)',a)
    src=src[:a]+'''typedef uint64_t(*native_len)(const void*,uint64_t);
typedef uint64_t(*native_search)(const void*,uint64_t,uint64_t);
static native_len nlen[2];static native_search nbounded[2],nfirst[2],nlast[2];
'''+src[b:]
    a=src.index('static NOINLINE uint64_t h0');b=src.index('static uint64_t now_ns(',a)
    src=src[:a]+'''static NOINLINE uint64_t h0(const unsigned char*p,uint64_t n){return nlen[0](p,n+1);}
static NOINLINE uint64_t h1(const unsigned char*p,uint64_t n){return nbounded[0](p,n+1,n);}
static NOINLINE uint64_t h2(const unsigned char*p,uint64_t n){return nfirst[0](p,n+1,0);}
static NOINLINE uint64_t h3(const unsigned char*p,uint64_t n){return nlast[0](p,n+1,0);}
static NOINLINE uint64_t a0(const unsigned char*p,uint64_t n){return nlen[1](p,n+1);}
static NOINLINE uint64_t a1(const unsigned char*p,uint64_t n){return nbounded[1](p,n+1,n);}
static NOINLINE uint64_t a2(const unsigned char*p,uint64_t n){return nfirst[1](p,n+1,0);}
static NOINLINE uint64_t a3(const unsigned char*p,uint64_t n){return nlast[1](p,n+1,0);}
static call_fn fs[3][4]={{c0,c1,c2,c3},{h0,h1,h2,h3},{a0,a1,a2,a3}};
'''+src[b:]
    src=src.replace('int main(int argc,char**argv){assert(argc==2);unsigned initial=atoi(argv[1]);assert(initial<2);','''int main(int argc,char**argv){assert(argc==4);unsigned initial=atoi(argv[1]);assert(initial<3);
 void *libs[2];
 for(unsigned i=0;i<2;i++){libs[i]=dlopen(argv[2+i],RTLD_NOW|RTLD_LOCAL);assert(libs[i]);nlen[i]=(native_len)dlsym(libs[i],"native_linux_strlen_v1");nbounded[i]=(native_search)dlsym(libs[i],"native_linux_strnlen_v1");nfirst[i]=(native_search)dlsym(libs[i],"native_linux_strchr_v1");nlast[i]=(native_search)dlsym(libs[i],"native_linux_strrchr_v1");assert(nlen[i]&&nbounded[i]&&nfirst[i]&&nlast[i]);}
''')
    src=src.replace('assert(cfs[op](bp,n)==n&&hfs[op](bp,n)==n);','assert(fs[0][op](bp,n)==n&&fs[1][op](bp,n)==n&&fs[2][op](bp,n)==n);')
    a=src.index('   unsigned mode=');b=src.index('\n  }',a)
    src=src[:a]+'''   unsigned mode=(initial+round+op+li)%3;uint64_t t[6];unsigned one=(mode+1)%3,two=(mode+2)%3;unsigned kinds[6]={mode,one,two,two,one,mode};
   for(unsigned i=0;i<6;i++)t[i]=timed(fs[kinds[i]][op],bp,n,iters);
   printf("%u %u %" PRIu64 " %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\\n",op,li,iters,round,mode,t[0],t[1],t[2],t[3],t[4],t[5]);'''+src[b:]
    src=src.replace('assert(!memcmp(buf,copy,sizeof(buf)));puts("unchanged");','assert(!memcmp(buf,copy,sizeof(buf)));puts("unchanged");assert(!dlclose(libs[0])&&!dlclose(libs[1]));')
    return src.encode()
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','linux','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert sha(BASE.read_bytes())=='c687fd1765bc9748e61ac45515ba45c790af13f13306d749c3654458125cf7c1' and sha(SEM.read_bytes())=='9fcfdde7c98ad776fc344061d15c0b7fec9ae902af4c97a7ff9ebd6f5704d7bf'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+6*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    old=json.loads(BASE.read_text())
    k=run('git','-C',str(a.linux),'show',base.REV+':lib/tests/string_kunit.c');assert sha(k)==base.KUNIT_SHA
    lens=k[k.index(b'static const size_t bench_lens[]'):];lens=lens[:lens.index(b'};')+2];ls=old['original_lengths'];assert sha(lens)==old['original_bench_len_excerpt_sha256']
    expected=base.independent_bytes(4097);assert sha(expected)==old['whole_input_sha256']
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'lengths.inc').write_bytes(lens);fixture=derive_fixture();(d/'host.c').write_bytes(fixture)
        c,seed=base.original_c(),base.original_seed();assert sha(c)==old['original_generic_C_source_sha256'] and sha(seed)==old['original_fixed_numeric_seed_source_sha256']
        (d/'original.c').write_bytes(c);(d/'seed.c').write_bytes(seed)
        run('cc','-shared','-fPIC','-O2','-fno-builtin','-fno-strict-aliasing','-ffile-prefix-map='+str(d)+'=.','original.c','seed.c','-o','original.so',cwd=d)
        native_libs=[]
        for name,pins in [('old',base.PINS),('alt',[x[:3] for x in sem.PINS])]:
            objects=[]
            for m,s,o in pins:
                raw=(ROOT/'src'/(m+'.hepta')).read_bytes();assert sha(raw)==s;obj=native(comp,raw);assert sha(obj)==o;x=d/(m+'.o');x.write_bytes(obj);objects.append(x)
            so=link(d,objects,name+'.so');assert so.read_bytes()==link(d,objects,name+'-replay.so').read_bytes();native_libs.append(so)
        run('cc','-O2','-fno-builtin','-ffile-prefix-map='+str(d)+'=.','host.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:original.so','-ldl','-o','host',cwd=d)
        results=[]
        for mode in (0,1,2):
            proc=subprocess.run([str(d/'host'),str(mode),*(str(x) for x in native_libs)],capture_output=True,timeout=180);assert proc.returncode==0,(proc.returncode,proc.stderr)
            lines=proc.stdout.decode().splitlines();assert lines[0].startswith('input ') and bytes.fromhex(lines[0][6:])==expected and lines[-1]=='unchanged'
            for line in lines[1:-1]:
                op,li,iters,round,order,*ts=map(int,line.split());assert iters==min(16384,1000000//max(ls[li],1)) and len(ts)==6 and min(ts)>0
                one=(order+1)%3;two=(order+2)%3;kinds=[order,one,two,two,one,order];totals=[sum(v for v,z in zip(ts,kinds) if z==i) for i in (0,1,2)]
                results.append(dict(process=mode,op=base.OPS[op],length=ls[li],iters=iters,round=round,rotation=order,raw_ns=ts,arm_ns=totals[0],old_HIA_ns=totals[1],alt_HIA_ns=totals[2],old_over_C=totals[1]/totals[0],alt_over_C=totals[2]/totals[0],alt_over_old=totals[2]/totals[1],verified_per_arm_return_checksum=2*iters*ls[li]))
        assert len(results)==3*4*12*3
        measurements=[]
        for op in base.OPS:
            for n in ls:
                row=[q for q in results if q['op']==op and q['length']==n]
                measurement={'op':op,'length':n,'paired_blocks':len(row)}
                for key in ('old_over_C','alt_over_C','alt_over_old'):
                    rr=[q[key] for q in row];measurement[key]=dict(median=statistics.median(rr),minimum=min(rr),maximum=max(rr))
                measurements.append(measurement)
        report=dict(status='MEASURED_HOST_COST_NOT_KERNEL',prior_cost_receipt_sha256=sha(BASE.read_bytes()),complete_semantic_receipt_sha256=sha(SEM.read_bytes()),original_lengths=ls,original_seed=888,whole_input_sha256=sha(expected),original_generic_C_source_sha256=sha(c),original_numeric_seed_source_sha256=sha(seed),original_C_ELF_sha256=sha((d/'original.so').read_bytes()),derived_three_way_fixture_sha256=sha(fixture),base_fixture_sha256=sha(base.FIX.read_bytes()),timed_loop_input_unchanged=True,old_HIA_linked_sha256=sha(native_libs[0].read_bytes()),alt_HIA_linked_sha256=sha(native_libs[1].read_bytes()),host_ELF_sha256=sha((d/'host').read_bytes()),actual_timed_calls=sum(q['iters']*6 for q in results),measured_pairs=results,summary=measurements,scope='Original generic C, exact old HIA, single new unrolled HIA same original public 12 lengths/seed888/suffix and host timing budget. Original timed loop unchanged, equivalent old/new wrappers via separate local dlopen function pointers, three independent processes with all ABC-CBA rotations, exact checksums and input unchanged. Shared host, no kernel timing or target production claim. No further iterations or source change.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print('timed_calls',report['actual_timed_calls'])
        for op in base.OPS:
            print(op,*[(key,statistics.median([q[key]['median'] for q in measurements if q['op']==op]),min(q[key]['median'] for q in measurements if q['op']==op),max(q[key]['median'] for q in measurements if q['op']==op)) for key in ('alt_over_old','alt_over_C')])
if __name__=='__main__':main()
