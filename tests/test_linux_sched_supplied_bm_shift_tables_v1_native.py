#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied pattern numeric shift tables only. No matcher execution."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR,MAX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-sched-supplied-bm-shift-tables-v1-source-lock.json';SRC=ROOT/'src/linux_sched_supplied_bm_shift_tables_v1.hepta'
NAME='native_linux_sched_supplied_bm_shift_tables_v1';IMPS={'native_linux_toupper_v1':1,'native_linux_tolower_v1':1}
def upper(x):return x-32 if 97<=x<=122 or (223<=x<=255 and x!=247) else x
def lower(x):return x+32 if 65<=x<=90 or (192<=x<=222 and x!=215) else x
def model(pattern,flags):
    p=bytes(map(upper,pattern)) if flags==2 else pattern;n=len(p)
    bad=[n]*256
    for i,x in enumerate(p[:-1]):
        bad[x]=n-1-i
        if flags==2:bad[lower(x)]=n-1-i
    good=[1]+[n]*(n-1)
    # Independent sliced suffix equality, rather than the original
    # decrementing character-index function.
    for g in range(1,n):
        i=n-g
        for j in range(i-1,-g,-1):
            if j<=0:
                matched=p[:g+j]==p[n-(g+j):]
            else:
                matched=p[j:j+g]==p[i:] and p[j-1]!=p[i-1]
            if matched:good[g]=n-j-g;break
    return tuple(bad+good)
def extract(root):
    bm=(root/'lib/ts_bm.c').read_text();start=bm.index('static int subpattern(');end=bm.index('static struct ts_config *bm_init',start);body=bm[start:end]
    h=(root/'include/linux/ctype.h').read_text();s=h.index('#define _U\t');e=h.index('#if __has_builtin',s);defs=h[s:e]
    s=h.index('static inline unsigned char __tolower');e=h.index('/*\n * Fast implementation',s);funcs=h[s:e]
    c=(root/'lib/ctype.c').read_text();s=c.index('const unsigned char _ctype[]');e=c.index('};',s)+2;table=c[s:e]
    flags=(root/'include/linux/textsearch.h').read_text();assert '#define TS_IGNORECASE\t2' in flags
    assert all(v in bm for v in ('#define ASIZE 256','unsigned int\tpatlen','bm->pattern[i] = toupper(((u8 *)pattern)[i])'))
    assert 'bm_find(' not in body and 'get_next_block' not in body
    return body,defs+funcs+table
def ccode(body,ctype,patterns,with_rows=True):
    base=r'''
typedef unsigned char u8;typedef unsigned int u32;
#define ASIZE 256
#define TS_IGNORECASE 2
struct ts_bm { unsigned int patlen; unsigned int bad_shift[ASIZE]; u8 *pattern; unsigned int good_shift[64]; };
'''+ctype+'\n'+body+r'''
void table_only(const u8 *p,unsigned int n,unsigned int flags,unsigned int *result){
 struct ts_bm bm;u8 local[64];unsigned int i;bm.patlen=n;bm.pattern=local;
 /* Only the original arithmetic byte normalization, no original init. */
 if(flags&TS_IGNORECASE)for(i=0;i<n;i++)bm.pattern[i]=toupper(((u8*)p)[i]);
 else for(i=0;i<n;i++)bm.pattern[i]=p[i];
 compute_prefix_tbl(&bm,flags);
 for(i=0;i<256;i++)result[i]=bm.bad_shift[i];
 for(i=0;i<n;i++)result[256+i]=bm.good_shift[i];
}
'''
    return base
def wrapped_code(body,ctype,patterns):
    base=ccode(body,ctype,patterns,False);table=[];flat=[];seen={};count=0
    for p,flags in patterns:
        if p not in seen:seen[p]=len(flat);flat.extend(p)
        table.append('{%d,%d,%d}'%(seen[p],len(p),flags));count+=256+len(p)
    arrays='\nstatic const u8 bytes[]={'+','.join(str(v) for v in flat)+'};\n'
    rows='static const struct arg {u32 at,n,flags;} rows[]={'+','.join(table)+'};\n'
    return base+arrays+rows+f'static u32 output[{count}];\n'+r'''
static void compute(void){
 unsigned int k,pos=0;for(k=0;k<sizeof(rows)/sizeof(rows[0]);k++){
  const struct arg *r=&rows[k];table_only(bytes+r->at,r->n,r->flags,output+pos);pos+=256+r->n;
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned int n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)output;unsigned int n=sizeof(output);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
#include <stdio.h>
int main(void){compute();return fwrite(output,1,sizeof(output),stdout)!=sizeof(output);}
#endif
'''
def get(lib):
    f=getattr(lib,NAME);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64];f.restype=C.c_uint64;return f
def native(f,p,flags,skew=0,output_size=None):
    n=len(p);out_size=4*(256+n) if output_size is None else output_size
    ib=b'\x9a'*skew+p+b'\x7b'*8;i=C.create_string_buffer(ib,len(ib));before=b'\xa5'*(out_size+2*skew+8);o=C.create_string_buffer(before,len(before))
    rc=f(C.addressof(i)+skew,n,C.addressof(o)+skew,out_size,flags)
    assert i.raw==ib and o.raw[:skew]==before[:skew] and o.raw[skew+out_size:]==before[skew+out_size:]
    if rc==ERR:assert o.raw==before;return rc,None
    assert rc==0 and out_size==4*(256+n)
    return rc,struct.unpack('<'+'I'*(256+n),o.raw[skew:skew+out_size])
def cref(f,p,flags):
    i=C.create_string_buffer(p,len(p));o=(C.c_uint32*(256+len(p)))();f(i,len(p),flags,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_bytes());assert not lock['deployment'] and sha(a.compiler.read_bytes())==lock['compiler_sha256']==PIN and sha(a.qemu_i386.read_bytes())==lock['qemu_i386_sha256']
    root=a.original.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    for path,id in lock['linux']['paths'].items():
        d=(root/path).read_bytes();assert sha(d)==id['sha256'] and blob(d)==id['blob']
    pr=lock['provider'];provider=(a.provider_root/pr['path']).read_bytes();assert sha(provider)==pr['sha256'] and blob(provider)==pr['blob']
    body,ctype=extract(root)
    rng=random.Random(0xb3256);patterns={bytes([x]) for x in range(256)}
    for n in range(1,7):patterns.update(bytes(x) for x in itertools.product((0,65,97),repeat=n))
    for n in range(1,5):patterns.update(bytes(x) for x in itertools.product((0xdf,0xbf,0xff,0xf7),repeat=n))
    for n in range(1,65):
        patterns.update((bytes(n),bytes([97])*n,bytes([65,97])* (n//2)+bytes([65])*(n%2),bytes(range(n)),
                         bytes((i*17+n)&255 for i in range(n)),bytes(rng.randrange(256) for _ in range(n))))
    for _ in range(512):patterns.add(bytes(rng.randrange(256) for _ in range(rng.randrange(1,65))))
    rows=[(p,f) for p in sorted(patterns) for f in (0,2)]
    # Complete actual original C reference corpus on both host widths.
    cp=b/'original-table-only.c';cp.write_text(wrapped_code(body,ctype,rows));original=[];profiles={};original_outputs={}
    columns=sum(256+len(p) for p,f in rows)
    for width in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            exe=b/f'orig-{width}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',exe]);hdr=run(['readelf','-Wh',exe]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if width==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([a.qemu_i386.resolve(),exe] if width==32 else [exe]);assert len(raw)==4*columns
            if width in original_outputs:assert raw==original_outputs[width]
            else:original_outputs[width]=raw
            profiles[f'{width}-{label}']=dict(elf_sha256=sha(exe.read_bytes()),output_sha256=sha(raw),numeric_table_rows=len(rows))
    assert original_outputs[32]==original_outputs[64]
    source=SRC.read_bytes();objs=[];libs=[]
    for tag in ('a','b'):
        caller=compile_hia(a.compiler.resolve(),source,b,'caller-'+tag,IMPS);prov=objbuild(a.compiler.resolve(),provider,b,'provider-'+tag);assert sha(prov.read_bytes())==pr['native_object_sha256']
        objs.append((caller,prov));libs.append(linked([caller,prov],b,'linked-'+tag))
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objs)) and (b/'linked-a.so').read_bytes()==(b/'linked-b.so').read_bytes()
    rev=linked(list(reversed(objs[0])),b,'reverse');fs=[get(l) for l in libs+[rev]]
    digest=hashlib.sha256();pos=0;letter_changes=extended=0;lengths=set()
    for i,(p,flag) in enumerate(rows):
        want=model(p,flag);out=struct.unpack_from('<'+'I'*len(want),original_outputs[64],pos);pos+=4*len(want)
        assert out==want and all(native(f,p,flag,i%8)==(0,want) for f in fs);lengths.add(len(p))
        assert all(1<=q<=len(p) for q in want)
        letter_changes+=flag==2 and any(upper(x)!=x for x in p);extended+=flag==2 and any(x>=128 and upper(x)!=x for x in p)
        digest.update(struct.pack('<HB',len(p),flag)+p+struct.pack('<'+'I'*len(want),*want))
    assert pos==4*columns and len(lengths)==64 and extended
    guards=[(b'',0,None),(bytes(65),0,None),(b'a',1,None),(b'a',3,None),(b'a',8,None),(b'a',MAX,None),
      (b'a',0,0),(b'a',0,1027),(b'a',0,1029),(b'ab',2,4*(256+1))]
    for p,f,n in guards:assert all(native(g,p,f,3,n)==(ERR,None) for g in fs)
    miss=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objs[0][0])],capture_output=True);assert miss.returncode and all(s in miss.stderr.decode() for s in IMPS)
    wrong=provider.replace(b'answer:u64 = select(is_lower,upper,value)',b'answer:u64 = select(is_lower,value,value)',1);assert wrong!=provider
    wrongobj=objbuild(a.compiler.resolve(),wrong,b,'wrong-provider');wrongf=get(linked([objs[0][0],wrongobj],b,'wrong-provider'));assert native(wrongf,b'aa',2)!=(0,model(b'aa',2))
    assert native(wrongf,b'aa',0)==(0,model(b'aa',0))
    muts={'bad_shift':(b'v:u64 = int.sub.wrap(il,ii)',b'v:u64 = int.add.wrap(il,ii)',b'abc',0),
          'good_zero':(b'call(out,base,one)',b'call(out,base,n)',b'ab',0),
          'preceding_compare':(b'different_prev:bool = compare.ne(lhs,rhs)',b'different_prev:bool = compare.eq(lhs,rhs)',b'aaaa',0)}
    for label,(old,new,p,flag) in muts.items():
        assert source.count(old)==1;mo=compile_hia(a.compiler.resolve(),source.replace(old,new),b,'mut-'+label,IMPS);f=get(linked([mo,objs[0][1]],b,'mut-'+label));assert native(f,p,flag)!=(0,model(p,flag))
    report=dict(status='PASS',scope='anonymous supplied pattern numeric bad-character/good-suffix tables only, no actual text search/matcher/filter or registry',
        patterns=len(patterns),comparison_cases=len(rows),numeric_table_entries=columns,all_lengths_1_through_64=len(lengths)==64,case_normalized_rows=letter_changes,extended_byte_normalized_rows=extended,
        actual_original_c_profiles=profiles,adapter_refusals_no_write=len(guards),compiled_mutants=list(muts),actual_typed_relocations=2,missing_provider_link_refused=True,compiled_wrong_provider_detected=True,reverse_link_semantics_match=True,
        source_sha256=sha(source),native_object_sha256=sha(objs[0][0].read_bytes()),provider_identities={'ctype':{'source_sha256':sha(provider),'object_sha256':sha(objs[0][1].read_bytes())}},native_cold_objects_identical=True,linked_shared_cold_identical=True,
        source_lock_sha256=sha(LOCK.read_bytes()),original_table_excerpt_sha256=sha(body.encode()),original_ctype_excerpt_sha256=sha(ctype.encode()),compiler_sha256=PIN,qemu_i386_sha256=lock['qemu_i386_sha256'],transcript_sha256=digest.hexdigest(),
        full_upstream_verified=True,actual_matcher_calls=0,actual_textsearch_registry_calls=0,live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
