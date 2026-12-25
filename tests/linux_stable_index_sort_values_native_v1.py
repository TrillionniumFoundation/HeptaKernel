#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied key/index stable array sorting, original list_sort local C oracle only."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_stable_index_sort_values_v1.hepta'
REF=ROOT/'tests/linux_reference/stable_index_sort_locked'
PINS={'lib/list_sort.c':('ff99203f208f8b8b684da3c0e8fc35f49278e1a0','af8e3887d45ce4144e6204d66e9e70d5eecdd8e94cec05b2ad0cd6dea256c5d6'),'lib/tests/test_list_sort.c':('28158557b1641f9e6ccdedffdd1f83696ed0a404','ea64fb11724258406f0de2c0c0d9c1655fcfc6a82df4c0ec41dde118ee6d1dc7')}
def original(linux,author=False):
    raws={}
    for name,(blob,digest) in PINS.items():
        raw=run('git','-C',str(linux),'show',REV+':'+name);assert sha(raw)==digest and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==blob
        p=REF/name
        if author:p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        assert p.read_bytes()==raw;raws[name]=raw
    raw=raws['lib/list_sort.c'].decode();start=raw.index('/*\n * Returns a list organized');body=raw[start:]
    k=raws['lib/tests/test_list_sort.c'].decode();assert '#define TEST_LIST_LEN (512+128+2)' in k and 'get_random_u32_below(TEST_LIST_LEN / 3)' in k and 'KUNIT_CASE(list_sort_test)' in k
    return body
def cbuild(d,body):
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <assert.h>
struct list_head {struct list_head *next,*prev;};
typedef int (*list_cmp_func_t)(void *,const struct list_head*,const struct list_head*);
#define likely(x) (x)
#define EXPORT_SYMBOL(x)
'''+body+'''
/* Ordinary synthetic local C oracle only. No kernel/actual-list inputs. */
struct test_node {uint32_t poison1;struct list_head link;uint32_t poison2;int32_t key;uint32_t payload,serial;};
static struct test_node pool[8192];
static size_t n_live;
static const struct test_node *node(const struct list_head *p){
 const struct test_node *a=(const struct test_node*)((const char*)p - offsetof(struct test_node,link));
 assert(a->serial<n_live && a==&pool[a->serial] && a->poison1==0xDEADBEEF && a->poison2==0xA324354C);return a;
}
static int fixed_cmp(void *mode,const struct list_head *a,const struct list_head *b){
 const struct test_node*x=node(a),*y=node(b);return *(const int*)mode ? (x->key>y->key) : ((x->key>y->key)-(x->key<y->key));
}
uint64_t original(uint8_t*out,const uint8_t*in,uint64_t n,int mode){
 assert(n<=8192);n_live=n;struct list_head head;head.next=head.prev=&head;
 for(uint64_t i=0;i<n;i++){
  struct test_node *x=&pool[i];x->poison1=0xDEADBEEF;x->poison2=0xA324354C;x->serial=i;
  memcpy(&x->key,in+i*8,4);memcpy(&x->payload,in+i*8+4,4);
  x->link.next=&head;x->link.prev=head.prev;head.prev->next=&x->link;head.prev=&x->link;
 }
 list_sort(&mode,&head,fixed_cmp);
 struct list_head *prev=&head;uint64_t count=0;const struct test_node* last=0;
 for(struct list_head *p=head.next;p!=&head;p=p->next){
  assert(count<n && p->prev==prev);const struct test_node*x=node(p);
  if(last){assert(last->key<=x->key);if(last->key==x->key)assert(last->serial<x->serial);}
  memcpy(out+8*count,&x->key,4);memcpy(out+8*count+4,&x->payload,4);
  last=x;prev=p;count++;
 }
 assert(count==n&&head.prev==prev&&prev->next==&head);return count;
}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,P,U,C.c_int];f.restype=U;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v19.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_unaligned_fixed_v1','linux_string_write_v1')];rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'take_left:bool = compare.le(lorder,rorder)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,26,3,{SRC.stem:src.replace(needle,b'take_left:bool = compare.lt(lorder,rorder)')} if wrong else None);return f['native_linux_stable_index_sort_values_v1'],g
def packed(rows):return b''.join(struct.pack('<iI',k,i&0xffffffff) for k,i in rows)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    body=original(a.linux,a.author_reference);count=invalid=records=shape=0;digest=hashlib.sha256();rng=random.Random(24122665)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';m=d/'wrong'
        for x in (c,h,m):x.mkdir()
        refs,creport,csha=cbuild(c,body);f,g=hbuild(comp,h)
        def row(rows,shape_row=False,end=True):
            nonlocal count,records,shape
            n=len(rows);data=packed(rows);want=packed(sorted(rows,key=lambda x:x[0]));tail=b'\x83'*min(5,65536-len(data));stail=b'\x79'*min(7,65536-len(data));x=WriteGuard(data+tail,end);scratch_old=b'\xa5'*len(data)+stail;y=WriteGuard(scratch_old,not end);inp=Guard(data,not end)
            try:
                rc=f(x.pointer if x.data else x.base,len(x.data),y.pointer if y.data else y.base,len(y.data),n);assert rc==0;x.check(want+tail);y.check(want+stail if n>=2 else scratch_old)
                for ref in refs:
                    for cmp_mode in (0,1):
                        z=WriteGuard(b'\x95'*len(data)+tail,end)
                        try:assert ref(z.pointer if z.data else z.base,inp.pointer if data else inp.base,n,cmp_mode)==n;z.check(want+tail)
                        finally:z.close()
                count+=1;records+=n;shape+=shape_row;digest.update(struct.pack('<Q',n)+want)
            finally:x.close();y.close();inp.close()
        for seed in range(16):
            r=random.Random(seed);row([(r.randrange(214),i) for i in range(642)],True,bool(seed&1))
        for n in (0,1,2,3,4,5,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,641,642,643,1023,1024,1025,4095,4096,4097,8191,8192):
            for kind in range(4):
                keys=[(i if kind==0 else n-i if kind==1 else 7 if kind==2 else (-2147483648,2147483647,0,-1,1)[i%5]) for i in range(n)]
                row([(k,(i*0x12345)^0xdeadbeef) for i,k in enumerate(keys)],end=bool(kind&1))
        for i in range(512):
            n=i%129;row([(rng.randrange(-20,21) if i%2 else rng.randrange(-2147483648,2147483648),rng.getrandbits(32)) for _ in range(n)],end=bool(i&1))
        for n,dx,dy in ((2,15,16),(2,16,15),(8193,16,16),(MASK,16,16),(2,65537,16),(2,16,65537)):
            x=WriteGuard(b'X'*dx,True);y=WriteGuard(b'Y'*dy,True)
            try:assert f(x.pointer,dx,y.pointer,dy,n)==INVALID;x.check(x.data);y.check(y.data);invalid+=1
            finally:x.close();y.close()
        # Trivial count does not read even a zero-byte actual view.
        for n in (0,1):
            x=WriteGuard(b'',True);y=WriteGuard(b'',True)
            try:assert f(x.base,0,y.base,0,n)==0;x.check(b'');y.check(b'')
            finally:x.close();y.close()
        mf,mg=hbuild(comp,m,True);data=packed([(7,10),(7,20)]);x=WriteGuard(data,True);y=WriteGuard(b'X'*16,True)
        try:assert mf(x.pointer,16,y.pointer,16,2)==0;wrong=packed([(7,20),(7,10)]);x.check(wrong);y.check(wrong);assert wrong!=data
        finally:x.close();y.close()
        assert mg['modules'][1:]==g['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='ordinary caller-owned anonymous fixed 8B LE (signed32 key,u32 payload/index) tuple array and disjoint scratch, stable bottom-up array merges; original list_sort exact C over local synthetic test nodes, fixed pure safe comparator two documented styles; not actual kernel linked-list pointers/callback/merge schedule/production or stock KUnit',linux_revision=REV,original_whole_files=PINS,original_extracted_body_sha256=sha(body.encode()),original_TU_sha256=csha,compiler_sha256=COMPILER_SHA,graph=g,valid_rows=count,records_sorted=records,original_C_comparisons=6*count,original_642_shape_rows=shape,original_642_shape_rng='independent deterministic host values in original 0..213 range, no actual kernel RNG/KUnit body',maximum_count=8192,adapter_no_write_refusals=invalid,trivial_zero_view_no_access=2,compiled_wrong_stability_negative=mg['linked_sha256'],original_C_builds=creport,independent_model='Python stable sorted by signed32 key only; arbitrary payload is never tie-breaker',initial_compiler_duplicate_SSA_failure='initial local candidate duplicate lk SSA; changed identifier only before successful full replay',result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,production_symbols_replaced=0,stock_KUnit='NOT_RUN',full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,records,shape,invalid,allocated)
if __name__=='__main__':main()
