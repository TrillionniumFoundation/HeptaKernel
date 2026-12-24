#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Optional fixed-width provider on unchanged ordinary synthetic numeric array consumers."""
import argparse,ast,ctypes as C,hashlib as H,inspect,json,struct,subprocess as S,tempfile
from pathlib import Path
import linux_sort_bsearch_fast_consumer_corpus as corpus
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-sort-bsearch-fast-unaligned-consumer-v1-inputs.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';MASK=(1<<64)-1;INVALID=1<<63
P,Q,Z=C.c_void_p,C.c_uint64,C.c_size_t
def sha(b):return H.sha256(b).hexdigest()
def blob(b):return H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def bind(lib,name,types,ret):
    f=getattr(lib,name);f.argtypes=types;f.restype=ret;return f
def original(b,stage):
    sroot=stage/'tests/linux_reference/sort_locked';broot=stage/'tests/linux_reference/bsearch_locked'
    s=b/'original_sort';s.mkdir();h=s/'linux';h.mkdir()
    (h/'types.h').write_text('''#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int (*cmp_func_t)(const void *,const void *);
typedef void (*swap_func_t)(void *,void *,int);
typedef int (*cmp_r_func_t)(const void *,const void *,const void *);
typedef void (*swap_r_func_t)(void *,void *,int,const void *);
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
''')
    (h/'export.h').write_text('#define EXPORT_SYMBOL(x)\n');(h/'sched.h').write_text('#include <stdlib.h>\n#define cond_resched() abort()\n')
    sp=s/'harness.c';sp.write_text('''#include <string.h>
#include <linux/sort.h>
static int cmp_u(const void *a,const void *b) {uint64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return cmp_int(x,y);}
static int cmp_s(const void *a,const void *b) {int64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return cmp_int(x,y);}
static int cmp_ur(const void *a,const void *b,const void *unused) {return cmp_u(a,b);}
static int cmp_sr(const void *a,const void *b,const void *unused) {return cmp_s(a,b);}
void sort_u(void *a,size_t n) {sort(a,n,8,cmp_u,NULL);}
void sort_s(void *a,size_t n) {sort(a,n,8,cmp_s,NULL);}
void sort_ur(void *a,size_t n) {sort_r(a,n,8,cmp_ur,NULL,NULL);}
void sort_sr(void *a,size_t n) {sort_r(a,n,8,cmp_sr,NULL,NULL);}
''')
    d=b/'original_bsearch';d.mkdir();k=d/'linux';k.mkdir()
    (k/'types.h').write_text('#include <stddef.h>\n#include <stdint.h>\n#ifndef __always_inline\n#define __always_inline inline __attribute__((always_inline))\n#endif\ntypedef int (*cmp_func_t)(const void *,const void *);\n');(k/'export.h').write_text('#define EXPORT_SYMBOL(x)\n');(k/'kprobes.h').write_text('#define NOKPROBE_SYMBOL(x)\n')
    bp=d/'harness.c';bp.write_text('''#include <string.h>
#include <linux/bsearch.h>
static int cmp_u(const void *a,const void *b) {uint64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return (x>y)-(x<y);}
static int cmp_s(const void *a,const void *b) {int64_t x,y;memcpy(&x,a,8);memcpy(&y,b,8);return (x>y)-(x<y);}
void *fixed_u(const void *base,size_t n,uint64_t key) {return bsearch(&key,base,n,8,cmp_u);}
void *fixed_s(const void *base,size_t n,uint64_t key) {return bsearch(&key,base,n,8,cmp_s);}
''')
    sr=[];br=[]
    for opt in ('-O0','-O2','-O3'):
        so=s/(opt[1:]+'.so');run(['gcc','-shared','-fPIC','-fno-builtin','-fno-strict-aliasing','-DCONFIG_64BIT=1',opt,'-I'+str(s),'-I'+str(sroot/'include'),sroot/'lib/sort.c',sp,'-o',so]);l=C.CDLL(str(so));sr.append([[bind(l,n,[P,Q],None) for n in ('sort_u','sort_ur')],[bind(l,n,[P,Q],None) for n in ('sort_s','sort_sr')]])
        so=d/(opt[1:]+'.so');run(['gcc','-shared','-fPIC','-fno-builtin','-Dbsearch=original_bsearch',opt,'-I'+str(d),'-I'+str(broot/'include'),broot/'lib/bsearch.c',bp,'-o',so]);l=C.CDLL(str(so));br.append([bind(l,n,[P,Q,Q],P) for n in ('fixed_u','fixed_s')])
    return sr,br
def buffer(data,alignment):
    a=C.create_string_buffer(len(data)+64);base=C.addressof(a);off=16+(alignment-base%8)%8;raw=b'\x81'*off+data+b'\x6f'*(len(a)-off-len(data));C.memmove(base,raw,len(raw))
    return a,base+off,off,raw
def check(a,off,raw,expected):
    z=bytes(a);assert z[:off]==raw[:off] and z[off:off+len(expected)]==expected and z[off+len(expected):]==raw[off+len(expected):]
def funcs(lib):
    return [[bind(lib,'native_linux_'+name+'_'+suffix+'64_v1',([P,Z,Q] if name=='sort' else [P,Z,Q,Q]),Q) for suffix in ('u','s')] for name in ('sort','bsearch','sort_bsearch')]
def semantic(f,sr,br,stage,small=False):
    stream=H.sha256();counts=[0,0];duplicates=hits=misses=0
    for index,(vals,key,sign,end,pad) in enumerate(corpus.bsearch_corpus()):
        if small and index%191:continue
        data=struct.pack('<'+'Q'*len(vals),*vals);a,ptr,off,raw=buffer(data,pad%8 if not end else 0);want=corpus.model(vals,key,sign);got=f[1][sign](ptr,len(data),len(vals),key);assert got==want;check(a,off,raw,data)
        for r in br:
            got=r[sign](ptr,len(vals),key);assert (got-ptr if got else MASK)==want
        counts[sign]+=1;hits+=want!=MASK;misses+=want==MASK;duplicates+=want!=MASK and vals.count(key)>1;stream.update(struct.pack('<Q',want))
    d1=stream.hexdigest();n1=sum(counts);old=json.loads((stage/'validation/native-linux-bsearch-fixed64-v1-20261224/report.json').read_text())
    if not small:assert (counts,hits,misses,duplicates,d1)==([old['counts']['u64'],old['counts']['s64']],old['counts']['hits'],old['counts']['misses'],old['counts']['duplicate_hit_rows'],old['result_stream_sha256'])
    stream=H.sha256();counts=[0,0];hits=misses=0
    for index,(vals,key,sign,end,pad) in enumerate(corpus.sort_corpus()):
        if small and index%191:continue
        n=len(vals);data=struct.pack('<'+'Q'*n,*vals);tail=b'tail' if n<8192 else b'';expected=sorted(vals,key=lambda x:corpus.order(x,sign));want=struct.pack('<'+'Q'*n,*expected)+tail;hit=corpus.model(expected,key,sign)
        for fn,is_pair in ((f[0][sign],False),(f[2][sign],True)):
            a,ptr,off,raw=buffer(data+tail,pad%8 if not end else (4 if tail else 0));got=fn(ptr,len(data+tail),n,key) if is_pair else fn(ptr,len(data+tail),n);assert got==(hit if is_pair else 0);check(a,off,raw,want)
        for r,rb in zip(sr,br):
            for fn in r[sign]:
                a,ptr,off,raw=buffer(data+tail,pad%8 if not end else (4 if tail else 0));fn(ptr,n);check(a,off,raw,want);z=rb[sign](ptr,n,key);assert (z-ptr if z else MASK)==hit
        counts[sign]+=1;hits+=hit!=MASK;misses+=hit==MASK;stream.update(struct.pack('<Q',hit)+want)
    d2=stream.hexdigest();n2=sum(counts);old=json.loads((stage/'validation/native-linux-sort-fixed64-v1-20261224/report.json').read_text())
    if not small:assert (counts,hits,misses,d2)==([old['counts']['u64'],old['counts']['s64']],old['counts']['pair_hit_rows'],old['counts']['pair_miss_rows'],old['result_stream_sha256'])
    return {'bsearch_rows':n1,'bsearch_stream':d1,'sort_rows':n2,'sort_pair_stream':d2,'native_entries':n1+2*n2,'original_C_comparisons':3*n1+12*n2,'full_historical_streams_exact':not small}
def refusals(f,sr,br):
    n=0
    for sign in (0,1):
        for extent in (0,1,65536,MASK):
            assert f[1][sign](None,extent,0,123)==MASK and all(not r[sign](None,0,123) for r in br);n+=1
            for k in (0,1):
                assert f[0][sign](None,extent,k)==0
                for r in sr:
                    for fn in r[sign]:fn(None,k)
                n+=1
        for extent,count in ((0,1),(7,1),(8,2),(65537,1),(65536,8193),(65536,MASK)):
            assert f[1][sign](None,extent,count,123)==INVALID;n+=1
        for extent,count in ((0,2),(15,2),(16,3),(65536,8193),(65537,2),(65536,MASK)):
            assert f[0][sign](None,extent,count)==INVALID and f[2][sign](None,extent,count,1)==INVALID;n+=2
        assert f[2][sign](None,0,0,1)==MASK and f[2][sign](None,0,1,1)==INVALID;n+=2
    return n
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','stage','build'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--small',action='store_true');a=p.parse_args();stage=a.stage.resolve();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    m=json.loads(LOCK.read_text())
    for r in m['inputs']:
        raw=(stage/r['path']).read_bytes();assert len(raw)==r['bytes'] and sha(raw)==r['sha256'] and blob(raw)==r['git_blob']
    for filename,generated in [('linux_bsearch_fixed64_native_v1.py',corpus.bsearch_corpus),('linux_sort_fixed64_native_v1.py',corpus.sort_corpus)]:
        raw=(stage/'tests'/filename).read_text();node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=='corpus');original_corpus=ast.get_source_segment(raw,node);assert inspect.getsource(generated).strip()==original_corpus.replace('def corpus(',f'def {generated.__name__}(',1).strip()
    oldlock=json.loads((stage/'compatibility/native-linux-sort-bsearch-unaligned-link-v2.json').read_text());oldreport=json.loads((stage/'validation/native-linux-sort-bsearch-unaligned-link-v2-20261224/report.json').read_text());alt=json.loads((stage/'compatibility/native-linux-unaligned-le64-unrolled-v2.json').read_text())['selected_modules'][0]
    expected=oldlock['selected_modules'];assert len(expected)==4 and sum(len(r['exports']) for r in expected)==26 and sum(len(r['import_relocations']) for r in expected)==11 and alt['exports']==expected[-1]['exports']
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sr,br=original(b,stage);graphs={};linked={}
        for label,provider in [('regular',expected[-1]),('fast',{'module':alt['module'],'source_sha256':alt['source_sha256'],'object_sha256':alt['object_sha256'],'exports':alt['exports'],'imports':[],'import_relocations':[]})]:
            rows=expected[:3]+[provider];objects=[]
            for r in rows:
                src=(stage/'src'/(r['module']+'.hepta')).read_bytes();assert sha(src)==r['source_sha256'];q=b/(label+'-'+r['module']+'.o');q.write_bytes(run([comp],input=src,env={'PATH':''}));assert sha(q.read_bytes())==r['object_sha256']
                assert syms(q,'-g','--defined-only')==set(r['exports']) and syms(q,'-u')==set(r['imports'])
                rel=run(['readelf','-Wr',q]).decode();assert rel.count('R_X86_64_PLT32')==len(r['import_relocations'])
                objects.append(q)
            libs=[]
            for suffix,seq in [('forward',objects),('reverse',objects[::-1])]:
                so=b/(label+'-'+suffix+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*seq]);assert len(syms(so,'-D','--defined-only'))==26 and '(NEEDED)' not in run(['readelf','-Wd',so]).decode(); libs.append(so)
            graphs[label]={'source_object_pins':rows,'link_sha256s':[sha(q.read_bytes()) for q in libs]};linked[label]=(objects,libs)
        assert all(x.read_bytes()==y.read_bytes() for x,y in zip(linked['regular'][0][:3],linked['fast'][0][:3]))
        fl=[funcs(C.CDLL(str(q))) for q in linked['fast'][1]];r=semantic(fl[0],sr,br,stage,a.small);rev=semantic(fl[1],sr,br,stage,True)
        n=sum(refusals(x,sr,br) for x in fl)
        # An exact same-symbol wrong fixed-width getter must be rejected by semantic comparison.
        pr=alt['module'];source=(stage/'src'/(pr+'.hepta')).read_bytes();begin=source.index(b'fn get_le64_unrolled(');end=source.index(b'\nend\n',begin);segment=source[begin:end];needle=b'shift0:u64 = const() {"value":0}';assert segment.count(needle)==1
        mutant=source[:begin]+segment.replace(needle,b'shift0:u64 = const() {"value":8}')+source[end:];bad=b/'bad.o';bad.write_bytes(run([comp],input=mutant,env={'PATH':''}));assert syms(bad,'-g','--defined-only')==set(alt['exports']) and sha(bad.read_bytes())!=alt['object_sha256']
        wrong=b/'wrong.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',wrong,*linked['fast'][0][:3],bad]);ff=funcs(C.CDLL(str(wrong)));data=struct.pack('<2Q',1,256);arr,ptr,off,raw=buffer(data,1);assert ff[1][0](ptr,len(data),2,1)!=0
        dup=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'dup.so',*linked['fast'][0],linked['regular'][0][-1]],capture_output=True);assert dup.returncode and b'multiple definition' in dup.stderr
        # Preserve actual trial images for independent short host timing.
        for key in linked:
            target=a.build/(key+'.so');target.write_bytes(linked[key][1][0].read_bytes())
        out={'status':'PASS','scope':'ordinary candidate synthetic fixed-u64/s64 arrays; only optional provider choice','compiler_sha256':PIN,'graphs':graphs,'unchanged_caller_objects':3,'exact_provider_export_count':20,'actual_relocations_per_graph':11,'historical_original_profiles':['O0','O2','O3'],'new_fast_semantic':r,'reverse_small_semantic':rev,'zero_trivial_and_bad_shape_native_calls':n,'same_symbol_wrong_getter_detected':True,'actual_duplicate_provider_link_refused':True,'historical_original_graph_report_sha256':sha((stage/'validation/native-linux-sort-bsearch-unaligned-link-v2-20261224/report.json').read_bytes()),'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='graphs'},sort_keys=True))
if __name__=='__main__':main()
