#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small cross-six-PR ordinary supplied numeric display graph, no system observations."""
import argparse,ctypes as C,hashlib as H,json,random,re,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-six-pr-copied-numeric-display-joint-v1-inputs.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1;U32=(1<<32)-1;ERR=U64-21
Q,I,P,Z=C.c_uint64,C.c_uint32,C.c_void_p,C.c_size_t
TICK_LABEL=b'cpu  \0 \0';LABELS=tuple(x.encode() for x in ('Active:         ','Inactive:       ','LowTotal:       ','LowFree:        ','Slab:           '));SUFFIX=b' kB\n';MEM_LABEL=b''.join(x+b'\0' for x in LABELS)+SUFFIX
ORDER=(0,1,2,5,6,4,3,7,8,9)
def sha(b):return H.sha256(b).hexdigest()
def blob(b):return H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def req(ok,msg):
    if not ok:raise ValueError(msg)
def contracts(raw):
    text=raw.decode();exports=[x.strip() for x in re.search(r'^exports\(([^)]*)\)',text,re.M).group(1).split(',')];d={}
    def split(v):return [x.strip() for x in v.split(',') if x.strip()]
    for q in re.finditer(r'^(fn|import)\s+(\w+)\(([^)]*)\)\s*->\s*\(([^)]*)\)\s*effects\(([^)]*)\)',text,re.M):
        kind,name,p,r,e=q.groups();d[(kind,name)]=([x.split(':')[-1].strip() for x in split(p)],split(r),sorted(split(e)))
    return {n:d[('fn',n)] for n in exports},{n:v for (kind,n),v in d.items() if kind=='import'}
def bind(lib,n,types,restype):
    f=getattr(lib,n);f.argtypes=types;f.restype=restype;return f
def native_buf(lib,name,data,cap,il=None,skew=0):
    off=17+skew;i=C.create_string_buffer(b'\x81'*off+data+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
    f=bind(lib,name,[P,Z,P,Z],Q);ret=f(C.addressof(i)+off,len(data) if il is None else il,C.addressof(o)+off,cap);z=bytes(o)
    req(bytes(i)==i0 and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:],'native canaries')
    if ret==ERR:req(z==o0,'refusal writes');return ret,None
    return ret,z[off:off+cap]
def word_call(lib,name,row,n):
    r,z=native_buf(lib,name,struct.pack('<'+'Q'*len(row),*row),n*8);req(r==0,'numeric adapter result');return struct.unpack('<'+'Q'*n,z)
def lines(values,cap,mem=False):
    out=bytearray(b'\x91'*cap);count=0
    for i,n in enumerate(values):
        d=LABELS[i] if mem else b'cpu  ' if i==0 else b' ';width=8 if mem else 1
        if count+2>=cap or count+len(d)>=cap:count=cap;continue
        out[count:count+len(d)]=d;count+=len(d)
        if count+width>=cap:count=cap;continue
        v=str(n).encode();v=b' '*max(0,width-len(v))+v
        if count+len(v)>cap:count=cap;continue
        out[count:count+len(v)]=v;count+=len(v)
        if mem:
            if count+len(SUFFIX)>=cap:count=cap;continue
            out[count:count+len(SUFFIX)]=SUFFIX;count+=len(SUFFIX)
    if not mem and count<cap:out[count]=10;count+=1
    return count,bytes(out)
def orig_fixture(data):
    def get(pr,p):return data[(pr,p)]
    locks=[(439,'compatibility/native-linux-sched-proc-stat-sum-v1-source-lock.json'),(439,'compatibility/native-linux-sched-proc-stat-ticks-chain-v1-source-lock.json'),(439,'compatibility/native-linux-sched-meminfo-numeric-fields-v1-source-lock.json')]
    for pr,p in locks:
        j=json.loads(get(pr,p));req(j['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original lock')
        for f in j.get('fixtures',[j.get('fixture')]):
            b=get(pr,f['path']);req(sha(b)==f['sha256'] and blob(b)==f['blob'] and len(b)==f['bytes'],'original fixture identity')
    j=json.loads(get(434,'compatibility/native-linux-meminfo-display-values-v1-source-lock.json'))
    for name in ('show_kb.inc','page_shift.inc'):
        b=get(434,'tests/fixtures/linux_meminfo_display_values_v1/'+name);q=j['exact_excerpts'][name];req(sha(b)==q['sha256'] and len(b)==q['bytes'],'show original fixture')
    j=json.loads(get(440,'compatibility/native-linux-blk-diskstat-units-v1-source-lock.json'));f=j['fixture'];disk=get(440,f['path']);req(sha(disk)==f['sha256'] and blob(disk)==f['git_blob_sha1'],'disk original fixture')
    def excerpt(pattern):return re.search(pattern,disk,re.S).group(0)
    div=b'\n'.join(excerpt(rb'static inline u64 '+n+rb'\([^\n]*\)\n\{.*?\n\}') for n in (b'div_u64_rem',b'div_u64'))
    dgroup=excerpt(rb'enum stat_group \{.*?\n\};');expr=re.findall(rb'\(unsigned int\)div_u64\(stat\.nsecs.*?NSEC_PER_MSEC\)',disk,re.S);req(len(expr)==10,'ten disk original expressions')
    c=b'#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n_Static_assert(sizeof(long)==8,"LP64");\n'+excerpt(rb'#define NSEC_PER_MSEC[^\n]*')+b'\n'+div+b'\n'+dgroup+b'\nstruct copied{u64 nsecs[NR_STAT_GROUPS];};\n'
    for j,k in enumerate((0,5)):
        c+=f'void disk{j}(u64 a,u64 b,u64 c,u64 d,u32*out){{struct copied stat={{.nsecs={{a,b,c,d}}}};\n'.encode()
        for i,e in enumerate(expr[k:k+5]):c+=f'out[{i}]='.encode()+e+b';\n'
        c+=b'}\n'
    c+=get(439,'tests/linux_reference/sched_proc_stat_ticks_locked/user-hz.h')+get(439,'tests/linux_reference/sched_proc_stat_ticks_locked/nsec-to-clock.c')+get(439,'tests/linux_reference/sched_proc_stat_sum_locked/stat-enum.h')+b'''
void sum_values(const u64*in,u64*out){
 u64 user=0,nice=0,system=0,idle=0,iowait=0,irq=0,softirq=0,steal=0,guest=0,guest_nice=0;
 for(u64 i=0;i<in[0];i++){const u64 *cpustat=in+1+i*10;
'''+get(439,'tests/linux_reference/sched_proc_stat_sum_locked/accumulate-statements.c')+b'''
 }u64 vals[]={user,nice,system,idle,iowait,irq,softirq,steal,guest,guest_nice};
 for(int j=0;j<10;j++)out[j]=vals[j];
}
enum { LRU_ACTIVE_ANON,LRU_ACTIVE_FILE,LRU_INACTIVE_ANON,LRU_INACTIVE_FILE };
struct seq_file { uint64_t *out;unsigned int index; };
static void seq_put_decimal_ull_width(struct seq_file*m,const char*s,unsigned long long n,unsigned int w){(void)s;(void)w;m->out[m->index++]=n;}
static void seq_write(struct seq_file*m,const char*s,size_t n){(void)m;(void)s;(void)n;}
'''+get(434,'tests/fixtures/linux_meminfo_display_values_v1/page_shift.inc')+get(434,'tests/fixtures/linux_meminfo_display_values_v1/show_kb.inc')+b'''
void mem_values(const u64 *in,u64*out){
 struct seq_file local={.out=out};struct seq_file*m=&local;
 unsigned long pages[]={in[0],in[1],in[2],in[3]};
 unsigned long sreclaimable=in[4],sunreclaim=in[5];
 struct {unsigned long totalram,totalhigh,freeram,freehigh;} i={in[6],in[7],in[8],in[9]};
'''+get(439,'tests/linux_reference/sched_meminfo_numeric_fields_locked/statements.c')+b'''
}
/* Independent full-capacity libc format reference of the already-locked literal/width convention.
 * These wrappers do not represent Linux seq state. */
int full_tick(const u64 *v,char*out){int n=0;
 for(int i=0;i<10;i++)n+=snprintf(out+n,512-n,"%s%llu",i?" ":"cpu  ",(unsigned long long)v[i]);
 return n+snprintf(out+n,512-n,"\\n");}
int full_mem(const u64 *v,char*out){int n=0;
 const char*labels[]={"Active:         ","Inactive:       ","LowTotal:       ","LowFree:        ","Slab:           "};
 for(int i=0;i<5;i++)n+=snprintf(out+n,512-n,"%s%8llu kB\\n",labels[i],(unsigned long long)v[i]);
 return n;}
'''
    return c
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','stage','evidence-stage','build'):p.add_argument('--'+k,required=True,type=Path)
    a=p.parse_args();stage=a.stage.resolve();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();req(sha(comp.read_bytes())==PIN,'compiler')
    m=json.loads(LOCK.read_text());data={};modules=[]
    for r in m['inputs']:
        b=(stage/str(r['pr'])/r['path']).read_bytes();req(len(b)==r['bytes'] and sha(b)==r['sha256'] and blob(b)==r['git_blob'],'fixed source/input identity')
        data[(r['pr'],r['path'])]=b
        if r['kind']=='native_source':
            req(sha(b)==r['source_sha256'],'machine source pin');ex,im=contracts(b);modules.append({**r,'exports':ex,'imports':im,'raw':b})
    req(len(modules)==12 and len({r['object_sha256'] for r in modules})==12 and {r['pr'] for r in modules}=={434,438,439,440,441,442},'six-lane exact object roster')
    recorded={}
    for e in m['recorded_provider_graph_receipts']:
        raw=(a.evidence_stage/str(e['pr'])/e['path']).read_bytes();req(len(raw)==e['bytes'] and sha(raw)==e['sha256'] and blob(raw)==e['git_blob'],'exact existing provider graph receipt')
        j=json.loads(raw)
        if e['pr']==439:
            for name,pin in j['provider_identities'].items():
                req(name not in recorded or recorded[name]==pin,'existing graph shared identity disagreement');recorded[name]=pin
        else:
            r=next(x for x in j['selected_object_roster'] if x['source']=='src/linux_blk_diskstat_units_v1.hepta')
            recorded['linux_blk_diskstat_units_v1']={'source':r['source_sha256'],'object':r['object_sha256']}
    req(recorded=={r['module']:{'source':r['source_sha256'],'object':r['object_sha256']} for r in modules},'all twelve existing actual graph object pins')
    owners={}
    for r in modules:
        for n,abi in r['exports'].items():
            req(n not in owners,'export collision');owners[n]=(r['module'],abi)
    edges=[]
    for r in modules:
        for n,abi in r['imports'].items():
            provider,pabi=owners[n];req(pabi==abi,'typed source import/export');edges.append({'caller':r['module'],'provider':provider,'symbol':n,'parameters':abi[0],'results':abi[1],'effects':abi[2]})
    c=orig_fixture(data);origprofiles={}
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[];libs=[];images=[];actual=[]
        for i in range(2):
            paths={}
            for r in modules:
                name=r['module'];q=b/(str(i)+'-'+name+'.o');q.write_bytes(run([comp],input=r['raw'],env={'PATH':''}));req(sha(q.read_bytes())==r['object_sha256'],'machine object identity '+name)
                req(syms(q,'-g','--defined-only')==set(r['exports']) and syms(q,'-u')==set(r['imports']),'ELF symbol roster')
                rel=run(['readelf','-Wr',q]).decode();counts={n:rel.count(n) for n in r['imports']};req(sum(counts.values())==rel.count('R_X86_64_PLT32'),'actual relocation roster')
                if i==0:actual.append({'module':name,'imports':counts})
                paths[name]=q
            seq=list(paths.values());so=b/('union'+str(i)+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(seq if i==0 else seq[::-1])]);req(syms(so,'-D','--defined-only')==set(owners) and '(NEEDED)' not in run(['readelf','-Wd',so]).decode(),'actual union link')
            sets.append(paths);libs.append(C.CDLL(str(so)));images.append(sha(so.read_bytes()))
        req(all(sets[0][n].read_bytes()==sets[1][n].read_bytes() for n in sets[0]),'cold exact object')
        for p0 in (12,14,16):
            origprofiles[p0]=[]
            for label,flags in (('O0',['-O0']),('O2',['-O2']),('UB',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])):
                path=b/(f'original-{p0}-{label}.c');path.write_bytes(c);so=path.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_PAGE_SHIFT='+str(p0),*flags,'-fPIC','-shared',path,'-o',so]);origprofiles[p0].append(C.CDLL(str(so)))
        def cref(lib,n,row,count,typ=Q):
            i=(Q*len(row))(*row);o=(typ*count)();f=bind(lib,n,[C.POINTER(Q),C.POINTER(typ)],None);f(i,o);return tuple(o)
        def fmt(lib,n,values):
            i=(Q*len(values))(*values);out=C.create_string_buffer(512);f=bind(lib,n,[C.POINTER(Q),P],C.c_int);k=f(i,out);return bytes(out)[:k]
        rng=random.Random(0x641440);dig=H.sha256();calls={'tick':0,'mem':0,'disk':0};cases=0;neg=0;wrapped=0
        for i in range(8):
            values=[tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(i%5)]
            if i==1:values=[(9999999,)*10]*2
            if i==2:values=[(U64,)*10]*4
            row=(len(values),)+tuple(v for z in values+[(0,)*10]*(4-len(values)) for v in z);sums=tuple(sum(row[1+j*10+k] for j in range(row[0]))&U64 for k in ORDER);ticks=tuple(v//10000000 for v in sums);wrapped+=int(any(sum(row[1+j*10+k] for j in range(row[0]))>U64 for k in ORDER))
            profile=(12,14,16)[i%3];mem=tuple(rng.randrange(1<<64) for _ in range(10))+(profile,)
            if i==0:mem=(U64,1,0,U64,U64,1,0,1,1,2,profile)
            aa,af,ia,iff,rec,unrec,tot,hi,fre,hif,_=mem;kv=tuple((x<<(profile-10))&U64 for x in (aa+af,ia+iff,tot-hi,fre-hif,rec+unrec))
            drow=(999999,999999,0,0) if i==0 else tuple(rng.randrange(1<<64) for _ in range(4));dv=tuple((v//1000000)&U32 for v in drow)+((((sum(drow)&U64)//1000000)&U32),)
            for cf in origprofiles[profile]:
                req(cref(cf,'sum_values',row,10)==sums and tuple(bind(cf,'nsec_to_clock_t',[Q],Q)(v) for v in sums)==ticks,'original tick numeric')
                req(cref(cf,'mem_values',mem,5)==kv,'original mem numeric')
                for name in ('disk0','disk1'):
                    out=(I*5)();bind(cf,name,[Q]*4+[C.POINTER(I)],None)(*drow,out);req(tuple(out)==dv,'original disk numeric')
                fulltick=fmt(cf,'full_tick',ticks);fullmem=fmt(cf,'full_mem',kv)
                req(fulltick==lines(ticks,216)[1][:lines(ticks,216)[0]] and fullmem==lines(kv,216,True)[1][:lines(kv,216,True)[0]],'independent C full format')
            for lib in libs:
                req(word_call(lib,'native_linux_sched_proc_stat_sum_lp64_v1',row,10)==sums,'actual supplied raw sum');calls['tick']+=1
                req(tuple(word_call(lib,'native_linux_times_nsec_to_clock_t_v1',(v,),1)[0] for v in sums)==ticks,'actual supplied ticks');calls['tick']+=10
                req(word_call(lib,'native_linux_sched_meminfo_numeric_fields_lp64_v1',mem,5)==kv,'actual supplied mem numeric');calls['mem']+=1
                for cap in (0,8,37,216):
                    for name,val,memory,label in (('native_linux_sched_stat_tick_line_v1',ticks,False,TICK_LABEL),('native_linux_sched_meminfo_decimal_lines_v1',kv,True,MEM_LABEL)):
                        got=native_buf(lib,name,struct.pack('<'+'Q'*len(val),*val)+label,cap,skew=i%8);want=lines(val,cap,memory);req(got==want,'actual bounded format');calls['mem' if memory else 'tick']+=1
                        dig.update(struct.pack('<Q',got[0])+got[1]);cases+=1
                f=bind(lib,'native_linux_blk_diskstat_single_ms_value_v1',[Q],I);g=bind(lib,'native_linux_blk_diskstat_total_ms_value_v1',[Q]*4,I);req(tuple(f(v) for v in drow)+(g(*drow),)==dv,'disk supplied display');calls['disk']+=5
        for lib in libs:
            for name,raw,cap,il in (('native_linux_sched_proc_stat_sum_lp64_v1',struct.pack('<41Q',5,*([0]*40)),80,None),('native_linux_sched_meminfo_numeric_fields_lp64_v1',struct.pack('<11Q',*([0]*10),13),40,None),('native_linux_sched_stat_tick_line_v1',struct.pack('<10Q',*([0]*10))+b'X'+TICK_LABEL[1:],216,None),('native_linux_sched_stat_tick_line_v1',struct.pack('<10Q',*([0]*10))+TICK_LABEL,216,87),('native_linux_sched_meminfo_decimal_lines_v1',struct.pack('<5Q',*([0]*5))+b'X'+MEM_LABEL[1:],216,None),('native_linux_sched_meminfo_decimal_lines_v1',struct.pack('<5Q',*([0]*5))+MEM_LABEL,216,128)):
                req(native_buf(lib,name,raw,cap,il)==(ERR,None),'invalid copied input no-write');neg+=1
        missing=[]
        for module,symbol in (('linux_div_u64_scalar_v1','native_linux_div_u64_scalar_v1'),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_v1'),('linux_meminfo_display_values_v1','native_linux_meminfo_pages_kib_value_v1')):
            q=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[o for name,o in sets[0].items() if name!=module]],capture_output=True);req(q.returncode!=0 and symbol.encode() in q.stderr,'actual missing provider link');missing.append(module)
        dec=next(r for r in modules if r['module']=='linux_num_to_str_v1');needle=b'b_ascii:u64 = const() {"value":48}';req(dec['raw'].count(needle)==1,'wrong decimal mutation anchor')
        bad=b/'bad.o';bad.write_bytes(run([comp],input=dec['raw'].replace(needle,b'b_ascii:u64 = const() {"value":49}'),env={'PATH':''}));req(sha(bad.read_bytes())!=dec['object_sha256'] and syms(bad,'-g','--defined-only')==set(dec['exports']),'wrong same symbol object')
        so=b/'wrong.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[bad if n==dec['module'] else o for n,o in sets[0].items()]]);badlib=C.CDLL(str(so))
        for name,v,lab,memory in [('native_linux_sched_stat_tick_line_v1',(42,)*10,TICK_LABEL,False),('native_linux_sched_meminfo_decimal_lines_v1',(42,)*5,MEM_LABEL,True)]:
            raw=struct.pack('<'+'Q'*len(v),*v)+lab;req(native_buf(badlib,name,raw,216)!=lines(v,216,memory),'wrong provider actual both consumers')
        out={'status':'PASS','scope':'small six-PR ordinary copied numeric display union; host-ordered projection with real typed formatting/math links only','compiler_sha256':PIN,'fixed_heads':m['heads'],'native_objects':len(modules),'exports':len(owners),'typed_edge_count':len(edges),'typed_edges':edges,'existing_graph_receipt_pins':m['recorded_provider_graph_receipts'],'input_manifest_sha256':sha(LOCK.read_bytes()),'actual_relocations_by_module':actual,'native_direct_relocations':sum(sum(x['imports'].values()) for x in actual),'object_identities':[{k:v for k,v in r.items() if k!='raw'} for r in modules],'cold_objects_identical':True,'actual_link_image_sha256':images,'original_exact_excerpts_compiled':True,'original_numeric_c_profiles':['O0','O2','O2-UBSan'],'original_numeric_capsules_sha256':sha(c),'independent_C_full_format_and_Python_bounded_model':True,'small_numeric_rows_per_chain':8,'actual_format_cases':cases,'actual_native_calls':calls,'no_write_negative_calls':neg,'actual_missing_shared_link_refusals':missing,'same_symbol_wrong_decimal_compiled_and_detected_both_consumers':True,'ordered_projection_host_orchestration':True,'wrapped_sum_witness_rows':wrapped,'transcript_sha256':dig.hexdigest(),'live_proc_cpu_clock_or_memory_reads':0,'actual_device_operations':0,'production_integration':False,'global_combined_elf_claim':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k not in ('fixed_heads','object_identities','typed_edges','actual_relocations_by_module')},sort_keys=True))
if __name__=='__main__':main()
