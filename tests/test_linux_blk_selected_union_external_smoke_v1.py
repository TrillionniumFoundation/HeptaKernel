#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct small synthetic arithmetic/byte ABI smoke of every external trial export."""
import argparse,ctypes as C,hashlib as H,json,subprocess as S,tempfile
from pathlib import Path
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';TRIAL='79577131229dad48f81f6a817bb46e08c47129163e0aca34a632b186f02406a4';U64=(1<<64)-1;U32=(1<<32)-1;BAD=1<<63;EINVAL=(-22)&U64
Q,I,SI,SQ,B=C.c_uint64,C.c_uint32,C.c_int32,C.c_int64,C.c_uint8;P,Z=C.c_void_p,C.c_size_t
def sha(b):return H.sha256(b).hexdigest()
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def fn(lib,name,types,ret):
    f=getattr(lib,name);f.argtypes=types;f.restype=ret;return f
def smoke(libs,expected_roster):
    records={};neg={}
    def observe(name,args,types,ret,want):
        for lib in libs:assert fn(lib,name,types,ret)(*args)==want,(name,args,want)
        records.setdefault(name,[]).append({'args':list(args),'expected':want})
    def val(name,args,types,ret,want):observe('native_linux_'+name+'_v1',args,types,ret,want)
    for n in (0,1,3,1<<31,1<<63,U64):
        v=n&U32
        val('fls32',(n,),[Q],Q,v.bit_length());val('fls64',(n,),[Q],Q,n.bit_length());val('ffs32',(n,),[Q],Q,(v&-v).bit_length())
        if n:
            val('fls64_nonzero',(n,),[Q],Q,n.bit_length()-1);val('ffs64_nonzero',(n,),[Q],Q,(n&-n).bit_length()-1)
    # Original nonzero helpers have a domain precondition. Only their qualified native guard is checked at zero.
    for name in ('fls64_nonzero','ffs64_nonzero'):
        k='native_linux_'+name+'_v1'
        for lib in libs:assert fn(lib,k,[Q],Q)(0)==EINVAL
        neg[k]=[{'input_zero_native_guard_only':True,'expected':EINVAL}]
    for n,d in ((0,1),(U64,3),(1<<63,U32),(U64-1,U32-1)):
        q,r=divmod(n,d);val('div_u64_scalar',(n,d),[Q,I],Q,q);val('div_u64_remainder_scalar',(n,d),[Q,I],I,r)
    for n,d in ((0,1),(U64,3),(1<<63,U64),(U64-1,1<<63)):
        q,r=divmod(n,d);val('div64_u64_scalar',(n,d),[Q,Q],Q,q);val('div64_u64_remainder_scalar',(n,d),[Q,Q],Q,r)
    def signed(n,d):
        q=(abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1);return q,n-q*d
    for n,d in ((0,1),(-17,3),(17,-3),(-(1<<63),-3)):
        q,r=signed(n,d);val('div_s64_scalar',(n,d),[SQ,SI],SQ,q);val('div_s64_remainder_scalar',(n,d),[SQ,SI],SI,r)
    for n,d in ((0,1),(-17,3),(17,-3),(-(1<<63),-(1<<62))):
        q,r=signed(n,d);val('div64_s64_scalar',(n,d),[SQ,SQ],SQ,q);val('div64_s64_remainder_scalar',(n,d),[SQ,SQ],SQ,r)
    for n in (1,2,3,1<<31,U32):val('ilog2_u32_fallback',(n,),[I],SI,n.bit_length()-1)
    for n in (1,2,3,1<<63,U64):val('ilog2_u64_fallback',(n,),[Q],SI,n.bit_length()-1)
    for n in (0,1,3,1<<63,U64):
        val('ilog2_literal_value',(n,),[Q],SI,max(0,n.bit_length()-1));val('is_power_of_2',(n,),[Q],B,int(n!=0 and n&(n-1)==0))
        val('order_base_2',(n,),[Q],SI,0 if n<=1 else (n-1).bit_length());val('bits_per',(n,),[Q],SI,max(1,n.bit_length()))
    for n in (1,2,3,1<<31,1<<63):
        val('roundup_pow2_value',(n,),[Q],Q,1<<(n-1).bit_length());val('rounddown_pow2_value',(n,),[Q],Q,1<<(n.bit_length()-1))
    for n in (0,1,3,1<<31,U32):val('max_pow2_factor_u32',(n,),[I],I,n&-n)
    for a,b,c,d in ((0,0,0,1),(7,9,3,5),(U64,U64,0,U64),(U64,U64,U64,1)):
        q=(a*b+c)//d;val('mul_u64_add_u64_div_u64_generic_scalar',(a,b,c,d),[Q]*4,Q,min(q,U64));val('mul_u64_add_u64_div_u64_fit_scalar',(a,b,c,d),[Q]*4,B,int(q<=U64))
        if a*b//d<=U64:val('mul_u64_u64_div_u64_scalar',(a,b,d),[Q]*3,Q,a*b//d)
    for load,exp,active in ((0,1884,1),(2048,2014,1024),(U64,2048,U64),(1<<63,0,U64)):
        val('sched_calc_load_scalar_lp64',(load,exp,active),[Q]*3,Q,((load*exp+active*(2048-exp)+(2047 if active>=load else 0))&U64)//2048)
    # Original Linux ctype masks for explicit synthetic ASCII codepoints only.
    masks={'isalnum':7,'isalpha':3,'iscntrl':8,'isgraph':23,'islower':2,'isprint':151,'ispunct':16,'isspace':32,'isupper':1,'isxdigit':68}
    table={0:8,9:40,32:160,33:16,48:4,55:4,57:4,65:65,70:65,71:1,97:66,102:66,103:2,127:8}
    for raw in (0,9,32,33,48,55,57,65,70,71,97,102,103,127,0x130,0x100000030):
        n=raw&255;mask=table[n];val('ctype_mask',(raw,),[Q],Q,mask)
        for name,k in masks.items():val(name,(raw,),[Q],Q,int(bool(mask&k)))
        val('isascii',(raw,),[Q],Q,int(n<=127));val('toascii',(raw,),[Q],Q,n&127);val('isdigit',(raw,),[Q],Q,int(48<=(raw&U32)<=57));val('isodigit',(raw,),[Q],Q,int(48<=n<=55))
        val('tolower',(raw,),[Q],Q,(n+32 if mask&1 else n)&255);val('toupper',(raw,),[Q],Q,(n-32 if mask&2 else n)&255);val('tolower_fast_byte',(raw,),[Q],Q,n|32)
    for order,width in [('little',16),('little',24),('little',32),('little',64),('big',16),('big',24),('big',32),('big',48),('big',64)]:
        n=('le' if order=='little' else 'be')+str(width);size=width//8;mask=(1<<width)-1
        get='native_linux_get_unaligned_'+n+'_v1';put='native_linux_put_unaligned_'+n+'_v1';checked='native_linux_get_unaligned_'+n+'_checked_v1'
        for i,value in enumerate((0,1,U64,BAD)):
            off=i+1;data=b'\x51'*off+(value&mask).to_bytes(size,order)+b'\xe2'*3;write=(U64-value)&U64;want=(value&mask);after=data[:off]+(write&mask).to_bytes(size,order)+data[off+size:]
            for lib in libs:
                prefix=b'\x71'*7;suffix=b'\x59'*9
                readbuf=C.create_string_buffer(prefix+data+suffix);writebuf=C.create_string_buffer(prefix+data+suffix);before=bytes(readbuf)
                ptr=C.addressof(readbuf)+len(prefix);wptr=C.addressof(writebuf)+len(prefix)
                assert fn(lib,get,[P,Z,Q],Q)(ptr,len(data),off)==want and bytes(readbuf)==before
                assert fn(lib,put,[P,Z,Q,Q],Q)(wptr,len(data),off,write)==0 and bytes(writebuf)==prefix+after+suffix+b'\0'
                if width==64:
                    out=C.create_string_buffer(b'\xa4'*24);assert fn(lib,checked,[P,Z,Q,P,Z],Q)(ptr,len(data),off,C.addressof(out)+4,12)==0
                    assert bytes(out)==b'\xa4'*4+want.to_bytes(8,'little')+b'\xa4'*12+b'\0'
                assert bytes(readbuf)==before
            records.setdefault(get,[]).append({'input_hex':data.hex(),'offset':off,'expected':want})
            records.setdefault(put,[]).append({'input_hex':data.hex(),'offset':off,'value':write,'expected_hex':after.hex()})
            if width==64:records.setdefault(checked,[]).append({'input_hex':data.hex(),'offset':off,'expected':want})
        for lib in libs:
            data=C.create_string_buffer(b'\x83'*24);before=bytes(data);ptr=C.addressof(data)+4
            for extent,offset in ((size-1,0),(size,1)):
                assert fn(lib,get,[P,Z,Q],Q)(ptr,extent,offset)==BAD
                assert fn(lib,put,[P,Z,Q,Q],Q)(ptr,extent,offset,1)==BAD and bytes(data)==before
            if width==64:
                out=C.create_string_buffer(b'\xa4'*16);ob=bytes(out)
                assert fn(lib,checked,[P,Z,Q,P,Z],Q)(ptr,size,0,C.addressof(out)+3,7)==BAD and bytes(out)==ob
                assert fn(lib,checked,[P,Z,Q,P,Z],Q)(ptr,size-1,0,C.addressof(out)+3,8)==BAD and bytes(out)==ob
        neg[get]=[{'extent':size-1,'offset':0},{'extent':size,'offset':1}]
        neg[put]=neg[get]
        if width==64:neg[checked]=[{'short_output':7},{'short_input':size-1}]
    assert set(records)==expected_roster,(set(records)-expected_roster,expected_roster-set(records))
    return records,neg
def main():
    p=argparse.ArgumentParser()
    for a in ('compiler','stage','build'):p.add_argument('--'+a,required=True,type=Path)
    a=p.parse_args();stage=a.stage.resolve();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    raw=(stage/'validation/native-linux-blk-provider-union-v9-v11-plus-v1-20261224/receipt.json').read_bytes();assert sha(raw)==TRIAL;j=json.loads(raw);roster=j['selected_object_roster'];assert len(roster)==57
    exports={n for r in roster for n in r['exports']};external={n for r in roster if r['external'] for n in r['exports']};assert len(external)==64 and len(exports)==125
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);libs=[];images=[];paths=[]
        for i in range(2):
            objects=[]
            for r in roster:
                p=stage/('external/'+Path(r['source']).name if r['external'] else r['source']);src=p.read_bytes();assert sha(src)==r['source_sha256']
                q=b/(str(i)+'-'+r['object_sha256']+'.o');q.write_bytes(run([comp],input=src,env={'PATH':''}));assert sha(q.read_bytes())==r['object_sha256']
                assert syms(q,'-g','--defined-only')==set(r['exports']) and syms(q,'-u')==set(r['imports'])
                rel=run(['readelf','-Wr',q]).decode();assert rel.count('R_X86_64_PLT32')==sum(r['imports'].values())
                objects.append(q)
            so=b/('trial'+str(i)+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objects if i==0 else objects[::-1])])
            assert syms(so,'-D','--defined-only')==exports and '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
            images.append(sha(so.read_bytes()));libs.append(C.CDLL(str(so)));paths.append(objects)
        assert images==j['linked_image_sha256'] and all(x.read_bytes()==y.read_bytes() for x,y in zip(*paths))
        records,neg=smoke(libs,external);positive=sum(len(v) for v in records.values());negative=sum(len(v) for v in neg.values())
        out={'status':'PASS','scope':'direct external exports tiny smoke on exact already-verified ordinary selected trial; no internal historical case replay','compiler_sha256':PIN,'historical_trial_receipt_sha256':TRIAL,'exact_selected_objects':len(roster),'exact_linked_images':images,'historical_image_sha_exact_both_orders':True,'external_exports_directly_smoked':len(records),'external_positive_rows':positive,'actual_positive_native_calls':positive*2,'external_negative_guard_rows':negative,'actual_negative_native_calls':negative*2,'every_external_export_directly_smoked':True,'original_undefined_division_and_shift_domains_not_called':True,'ctype_ascii_sample_only':True,'synthetic_buffer_only':True,'no_real_scheduler_or_resource_operations':True,'original_full_corpus_replayed':False,'production_integration':False,'full_linux':'HOLD','external_rows':records,'external_guard_rows':neg}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k not in ('external_rows','external_guard_rows')},sort_keys=True))
if __name__=='__main__':main()
