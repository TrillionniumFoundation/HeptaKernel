#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed ordinary one-number narrowing and exact 35 original prefix pair literals."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_scanf_numeric_literal_values_native_v1 as base
import linux_scanf_numeric_literal_stack_alt_v1 as alt
import argparse,hashlib,json,re,random,struct,tempfile,shutil,os
from pathlib import Path
SRC=ROOT/'src/linux_scanf_numeric_narrow_values_v1.hepta'
S='a71644d003d4ce8545aba262a02a738064b8f3a3be9dd24b49652d633859bddd';O='19511e62a413700112270774659850071a370307645b78551d0e0e360d8cd843'
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json'
MODES=dict(u=0,d=1,x=2,o=3,i=4)
QUAL={'hh':('signed char','unsigned char',1),'h':('short','unsigned short',2),'':('int','unsigned int',4),'l':('long','unsigned long',8),'ll':('long long','unsigned long long',8)}
def shapes():
    src=base.KUNIT.read_text();body=src[src.index('static void numbers_prefix_overflow('):];body=body[:body.index('\n}')+2]
    rows=[]
    for line in body.splitlines():
        m=re.search(r'test_number_prefix\(([^,]+),\s*"([^"]+)",\s*"([^"]+)",\s*([^,]+),\s*([^,]+),\s*(\d+),',line)
        if not m:continue
        typ,txt,fmt,x,y,n=m.groups()
        specs=re.findall(r'%(\d*)(hh|ll|h|l|)([udxoi])',fmt);assert len(specs)==2 and specs[0][1]==specs[1][1]
        rows.append(dict(typ=typ,text=txt,format=fmt,first=int(x,0),second=int(y,0),return_count=int(n),specs=specs))
    assert len(rows)==35
    return rows,sha(body.encode())
def cbuild(d,pairs):
    _,_,orig,bodypins=base.cbuild(d)
    p=d/'original.c'
    code='''
#define ONE(T,ST) do { T out=(T)0;rc=fixed_scan(s,fmt,&out,&count);if(rc==1)memcpy(dst,&out,sizeof(out)); } while(0)
uint64_t original_narrow(const char*s,uint64_t mode,uint64_t width,uint64_t qual,unsigned char*dst){
 const char types[]="udxoi";const char*quals[]={"hh","h","","l","ll"};char fmt[20];int rc=0,count=-1;int sign=mode==1||mode==4;
 if(mode>4||width>32767||qual>4)abort();
 if(width)snprintf(fmt,sizeof(fmt),"%%%llu%s%c%%n",(unsigned long long)width,quals[qual],types[mode]);
 else snprintf(fmt,sizeof(fmt),"%%%s%c%%n",quals[qual],types[mode]);
 switch(qual){
 case 0:if(sign)ONE(signed char,1);else ONE(unsigned char,0);break;
 case 1:if(sign)ONE(short,1);else ONE(unsigned short,0);break;
 case 2:if(sign)ONE(int,1);else ONE(unsigned int,0);break;
 case 3:if(sign)ONE(long,1);else ONE(unsigned long,0);break;
 case 4:if(sign)ONE(long long,1);else ONE(unsigned long long,0);break;
 }
 if(rc==0){if(count!=-1)abort();return 0;}if(rc!=1||count<0)abort();return (uint64_t)count+1;
}
uint64_t original_prefix_pair(unsigned i,unsigned char*o1,unsigned char*o2){
 int rc;
 switch(i){
'''
    for i,row in enumerate(pairs):
        (_,q,c),(_,q2,c2)=row['specs'];t1=QUAL[q][0 if c in 'di' else 1];t2=QUAL[q2][0 if c2 in 'di' else 1]
        code+=f'case {i}: {{ {t1} a=({t1})~({row["first"]}); {t2} b=({t2})~({row["second"]}); rc=fixed_scan("{row["text"]}","{row["format"]}",&a,&b); memcpy(o1,&a,sizeof(a));memcpy(o2,&b,sizeof(b));return rc; }}\n'
    code+='default:abort();}\n}\n'
    p.write_text(p.read_text()+code)
    refs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('narrow'+str(len(refs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(base.helpers.CTYPE_BASE/'include'),str(p),str(base.helpers.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.original_narrow;f.argtypes=[P,U,U,U,P];f.restype=U;g=lib.original_prefix_pair;g.argtypes=[C.c_uint,P,P];g.restype=U;refs.append((f,g))
    return refs,sha(p.read_bytes()),orig,bodypins
def hbuild(comp,d,usealt=False,wrong=False):
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']}
    names=('linux_string_write_v1','linux_unaligned_fixed_v1')
    if not usealt:names+=('linux_string_helpers_v1','linux_hex_digit_v1','linux_string_v1','linux_string_cstr_v1','linux_parse_integer_helpers_v1','linux_ctype_v1')
    rows=[dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n in names]
    p,ps,po=(alt.SRC,alt.S,alt.O) if usealt else (base.SRC,base.SOURCE,base.OBJ)
    rows.append(dict(module=p.stem,source=p.read_bytes(),source_sha256=ps,object_sha256=po))
    src=SRC.read_bytes();assert sha(src)==S and sha(native(comp,src))==O
    rows.append(dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O))
    needle=b'call(target,source,pb)';assert src.count(needle)==1
    # Copy deliberately zero bytes (ordinary valid no-access); actual wrong output detected.
    wr=src.replace(needle,b'call(target,source,zero_copy_before)').replace(b'  copy_result:u64 = call',b'  zero_copy_before:u64 = const() {"value":0}\n  copy_result:u64 = call')
    f,g=build_graph(comp,rows,d,27 if usealt else 61,3 if usealt else 20,{SRC.stem:wr} if wrong else None)
    return f['native_linux_scanf_numeric_narrow_values_v1'],g
def config(mode,width,n,reserved=0):
    return struct.pack('<Q',width|(mode<<16)|(n<<24)|(reserved<<32))+b'Z'*8+b'\x73'*3
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    pairs,psha=shapes();stream=hashlib.sha256();nativecalls=ccalls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','a','m'):(d/n).mkdir()
        refs,original,baseorig,pins=cbuild(d/'c',pairs);f,g=hbuild(a.compiler,d/'h');v,vg=hbuild(a.compiler,d/'a',True)
        def checked(fn,text,mode,width,n,initial,idx):
            expect,val=base.model(text,mode,width);want=initial if val is None else val.to_bytes(8,'little')[:n]+initial[n:]
            q=Guard(text,bool(idx&1));x=WriteGuard(initial,not bool(idx&1));sc=config(mode,width,n);s=WriteGuard(sc,bool(idx&1))
            try:
                rc=fn(q.pointer,len(text),x.pointer,len(initial),s.pointer,len(sc));assert rc==expect,(text,mode,width,n,expect,rc)
                x.check(want);s.check(sc if val is None else sc[:8]+val.to_bytes(8,'little')+sc[16:]);return rc,want,val
            finally:q.close();x.close();s.close()
        # Each original exact pair format is represented by exactly two fixed typed calls,
        # with host byte slice after original consumed offset; no HIA format parser.
        for i,r in enumerate(pairs):
            spec0,spec1=r['specs'];size=QUAL[spec0[1]][2];text=r['text'].encode()+b'\0'
            mask=(1<<(8*size))-1
            in0=((~r['first'])&mask).to_bytes(size,'little')+b'X'*3;in1=((~r['second'])&mask).to_bytes(size,'little')+b'Y'*3
            exp=[r['first'] if r['return_count']>=1 else (~r['first'])&mask,r['second'] if r['return_count']>=2 else (~r['second'])&mask]
            out0=(exp[0]&mask).to_bytes(size,'little')+b'X'*3;out1=(exp[1]&mask).to_bytes(size,'little')+b'Y'*3
            for fn in (f,v):
                first,a0,_=checked(fn,text,MODES[spec0[2]],int(spec0[0] or 0),size,in0,i);nativecalls+=1
                count=int(first!=0);a1=in1
                if first:
                    second,a1,_=checked(fn,text[first-1:],MODES[spec1[2]],int(spec1[0] or 0),size,in1,i);nativecalls+=1;count+=int(second!=0)
                assert (count,a0,a1)==(r['return_count'],out0,out1),r
            for _,ref in refs:
                x=WriteGuard(in0,True);y=WriteGuard(in1,False)
                try:assert ref(i,x.pointer,y.pointer)==r['return_count'];x.check(out0);y.check(out1);ccalls+=1
                finally:x.close();y.close()
            stream.update(out0+out1+struct.pack('<Q',r['return_count']))
        paircalls=nativecalls;pairccalls=ccalls
        # Explicit single numeric qualifier shapes, including wrap, saturation and narrow truncation.
        rng=random.Random(24123123);rows=[]
        constants=[b'0xA7',b'-1',b'-0x80',b'18446744073709551616',b'0xffffffffffffffff',b'01777777777777777777777',b'\xa0 -127',b'255',b'256',b'-2147483649',b'\x00rest',b'+1',b'0x']
        for raw in constants:
            for mode in range(5):
                for width in (0,1,2,3,20):rows.append((raw+b'\0',mode,width))
        for i in range(256):rows.append((str(rng.randrange(-(1<<70),1<<70)).encode()+b'\0',rng.randrange(5),rng.randrange(24)))
        for i,(text,mode,width) in enumerate(rows):
            for q,(qual,(_,_,n)) in enumerate(QUAL.items()):
                initial=b'K'*n+b'Q'*3
                x=checked(f,text,mode,width,n,initial,i);y=checked(v,text,mode,width,n,initial,i);assert x==y;nativecalls+=2
                a0=Guard(text,bool(i&1))
                try:
                    for ref,_ in refs:
                        b=WriteGuard(initial,not bool(i&1))
                        try:assert ref(a0.pointer,mode,width,q,b.pointer)==x[0];b.check(x[1]);ccalls+=1
                        finally:b.close()
                finally:a0.close()
                stream.update(struct.pack('<QQQ',mode,width,q)+struct.pack('<Q',x[0])+x[1])
        invalid=0
        for sc,length in [(config(0,0,3),8),(config(5,0,1),8),(config(0,32768,1),8),(config(0,0,8),7),(config(0,0,8,1),8),(b'X'*15,8)]:
            q=Guard(b'255\0',True)
            for fn in (f,v):
                x=WriteGuard(b'N'*length,True);s=WriteGuard(sc,True)
                try:assert fn(q.pointer,4,x.pointer,length,s.pointer,len(sc))==INVALID;x.check(x.data);s.check(sc);invalid+=1
                finally:x.close();s.close()
            q.close()
        wrong,mg=hbuild(a.compiler,d/'m',True,True);q=Guard(b'255\0',True);x=WriteGuard(b'X',True);sc=config(0,0,1);s=WriteGuard(sc,True)
        try:assert wrong(q.pointer,4,x.pointer,1,s.pointer,len(sc))==4;x.check(b'X');s.check(sc[:8]+(255).to_bytes(8,'little')+sc[16:]);assert base.model(q.data,0,0)==(4,255)
        finally:q.close();x.close();s.close()
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<4<<20
    r=dict(status='PASS',scope='fixed ordinary copied one-number projection into supplied 1/2/4/8 bytes; explicit copied scratch configuration/work, original exact C 35 prefix pair literal formats only and fixed single qualifier enum, HIA host composes consumed-index second numeric call. No HIA format string, arbitrary varargs, actual configuration/kernel or production.',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,graphs=[g,vg],original_KUnit_whole_blob=base.KBLOB,original_prefix_body_sha256=psha,original_exact_pair_literals=pairs,original_C_TU_sha256=original,original_base_C_TU_sha256=baseorig,original_exact_body_sha256=pins,original_pair_shapes=len(pairs),native_pair_calls=paircalls,original_pair_C_calls=pairccalls,additional_single_qualifier_rows=len(rows)*5,native_calls=nativecalls,original_C_calls=ccalls,typed_no_write_refusals=invalid,compiled_wrong_zero_copy=mg['linked_sha256'],result_stream_sha256=stream.hexdigest(),temporary_allocated_bytes=peak,original_stack_failures_preserved=True,stock_KUnit='NOT_RUN',actual_kernel='HOLD',production_symbols_replaced=0,initial_mutant_harness_failure='Wrong-zero-copy control still legitimately changed its work scratch; first harness omitted scratch expected check and close asserted. Now every scratch byte compared explicitly, candidate and corpus unchanged.',initial_abi_failure='three buffers plus three scalars exceeded existing callable host ABI, compiler produced empty object. Switched to explicit copied 16-byte configuration/work buffer within prior six physical argument slots, no compiler change.')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(len(pairs),nativecalls,ccalls,invalid,peak)
if __name__=='__main__':main()
