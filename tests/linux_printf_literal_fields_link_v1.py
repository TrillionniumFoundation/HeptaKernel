#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test-only native provider composition with explicit supplied value arrays, no varargs."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,C,P,U,MASK,Guard,INVALID
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_printf_format_decode_values_native_v1 as decode
import linux_printf_convert_num_spec_native_v1 as narrow
import linux_printf_number_values_native_v1 as number
import linux_printf_string_values_native_v1 as string
import linux_printf_kunit_field_shape_v1 as shapes
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
NAMES=('linux_printf_format_decode_values_v1','linux_string_cstr_v1','linux_ctype_v1','linux_unaligned_fixed_v1','linux_printf_spec_values_v1','linux_printf_skip_atoi_values_v1','linux_printf_convert_num_spec_v1','linux_printf_number_values_v1','linux_printf_string_widen_link_v2','linux_printf_widen_values_v1','linux_string_move_v1','linux_string_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')
def graph(comp,d,wrong=False):
    inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];rows=[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    src=rows[0]['source'];needle=b'sixteen:u64 = const() {"value":16}';assert src.count(needle)==1
    return build_graph(comp,rows,d,64,19,{NAMES[0]:src.replace(needle,b'sixteen:u64 = const() {"value":8}')} if wrong else None)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    expected,excerpt=shapes.original(a.linux)
    args={'test_number':[
        [0x1234abcd],[0x1234abcd],[0,1,12,123,1234,-123,-1234],
        [0,1,257,128,-1],[0,1,257,128,-1],[1037,5282,-11627],[0,0,0,0,0,0]],
        'test_string':[
        [b'',b'123'],[b'ABCD',b'abcdef',3,b'123456'],[b'1',b'2',3,b'3',3,b'4',-3,b'5'],
        [b'123456'],[b'123456'],[-5,b'123456'],[b'123456'],[b'a',b'b',0,b'c'],[b'a',b'b',0,b'c']]}
    rng=random.Random(24122634);digest=hashlib.sha256();counts=dict(tokens=0,fields=0,narrow=0,wide=0,string=0,stars=0,original_literal_cases=0,additional_cases=0,refusals=0)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);dirs=[d/x for x in ('cdecode','cnarrow','cnumber','cstring','hia','wrong')]
        for x in dirs:x.mkdir()
        cd,cdr,cdsha=decode.cbuild(dirs[0],decode.original());cn,cnr,cnsha=narrow.cbuild(dirs[1],narrow.original());cnum,cnumr,cnumsha=number.cbuild(dirs[2]);cs,csr,cssha=string.cbuild(dirs[3]);f,g=graph(comp,dirs[4])
        def run_case(fmt,values,funcs=f,compare=True):
            data=fmt.encode()+b'\0';inp=Guard(data,True);x=ss=spec=0;out=bytearray();values=iter(values)
            try:
                while x<len(data)-1:
                    desc=WriteGuard(b'\xa5'*24,True)
                    try:
                        rc=funcs['native_linux_printf_format_decode_values_v1'](desc.pointer,24,inp.pointer,len(data),x|(ss<<32),spec)
                        assert rc==0
                        token,newspec=struct.unpack('<QQ',C.string_at(desc.pointer,16));desc.check(struct.pack('<QQ',token,newspec)+b'\xa5'*8)
                        if compare:
                            assert (token,newspec)==decode.model(data,x,ss,spec)
                            for ref in cd:
                                r=(U*2)();ref(r,inp.pointer,x,ss,spec);assert tuple(r)==(token,newspec)
                            counts['tokens']+=1
                    finally:desc.close()
                    nx=token&0xffffffff;state=(token>>32)&255;size=token>>40;assert nx>x
                    if state==0:out+=data[x:nx]
                    elif state in (2,3):
                        value=next(values);assert isinstance(value,int);op='field_width' if state==2 else 'precision'
                        flags,base,precision,width=decode.fields(newspec)
                        spec_expect=decode.pack(flags,base,precision,max(-8388607,min(8388607,value))) if state==2 else decode.pack(flags,base,max(0,min(32767,value)),width)
                        newspec=funcs['native_linux_printf_set_'+op+'_v1'](newspec,value&MASK);assert newspec==spec_expect
                        if compare:counts['stars']+=1
                    elif state in (1,5):
                        value=next(values);dest=WriteGuard(b'\x95'*256,True);sbuf=None
                        try:
                            flags,base,precision,width=decode.fields(newspec)
                            if state==1:
                                assert type(value)==int and size in (1,2,4,8)
                                if size<=4:
                                    conv=narrow.model(value,size,flags);rc=funcs['native_linux_printf_narrow_number_values_v1'](dest.pointer,256,value&MASK,size,newspec);refs=[lambda p,r=r:r[1](p,256,value&MASK,size,newspec) for r in cn];key='narrow'
                                else:
                                    conv=value&MASK;rc=funcs['native_linux_printf_number_values_v1'](dest.pointer,256,conv,newspec);refs=[lambda p,r=r:r(p,256,conv,newspec) for r in cnum];key='wide'
                                want=number.model(conv,flags,base,precision,width)
                            else:
                                assert isinstance(value,bytes);raw=value+b'\0';sbuf=Guard(raw,True);rc=funcs['native_linux_printf_string_nocheck_values_v1'](dest.pointer,256,sbuf.pointer,len(raw),newspec);want=string.model(raw,flags,precision,width);refs=[lambda p,r=r:r(p,256,sbuf.pointer,newspec) for r in cs];key='string'
                            assert rc==len(want)<=256;whole=want+b'\x95'*(256-len(want));dest.check(whole);out+=want
                            if compare:
                                for ref in refs:
                                    z=WriteGuard(b'\x95'*256,True)
                                    try:assert ref(z.pointer)==rc;z.check(whole)
                                    finally:z.close()
                                counts[key]+=1;counts['fields']+=1
                        finally:
                            if sbuf is not None:sbuf.close()
                            dest.close()
                    else:
                        assert state==7;out+=b'%'
                    x=nx;ss=state|(size<<8);spec=newspec
                assert next(values,None) is None
            finally:inp.close()
            return bytes(out)
        for name,rows in expected.items():
            for i,(want,fmt) in enumerate(rows):
                got=run_case(fmt,args[name][i]);assert got==want,(name,fmt,got,want);counts['original_literal_cases']+=1;digest.update(fmt.encode()+b'\0'+got+b'\0')
        for i in range(1024):
            flags=rng.choice(['','-','+',' ','#','0','#0','-#']);w=rng.choice(['','1','7','32','*']);p=rng.choice(['','.','.0','.5','.17','.*']);args2=[]
            if w=='*':args2.append(rng.choice([-32,-1,0,1,32]))
            if p=='.*':args2.append(rng.choice([-7,0,3,17]))
            if i%2:
                q=rng.choice(['','h','hh','H','l','ll','L','z','t']);typ=rng.choice('diuoxX');args2.append(rng.getrandbits(64))
            else:
                q='';typ='s';args2.append(rng.randbytes(i%16).replace(b'\0',b'X'))
            fmt='a%'+flags+w+p+q+typ+'b%%c';got=run_case(fmt,args2);counts['additional_cases']+=1;digest.update(fmt.encode()+b'\0'+got+b'\0')
        for bad in (b'%p\0',b'%n\0',b'%*p\0',b'%.*p\0',b'%q\0'):
            inp=Guard(bad,True);dest=WriteGuard(b'\x95'*24,True)
            try:assert f['native_linux_printf_format_decode_values_v1'](dest.pointer,24,inp.pointer,len(bad),0,0)==INVALID;dest.check(dest.data);counts['refusals']+=1
            finally:inp.close();dest.close()
        mf,mg=graph(comp,dirs[5],True);actual=run_case('%#12x',[0x1234abcd],mf,False);good=run_case('%#12x',[0x1234abcd]);assert actual!=good;assert actual==b' 02215125715' and good==b'  0x1234abcd';assert mg['modules'][1:]==g['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<3*(1<<20)
    report=dict(status='PASS',scope='test-only composition of actual ordinary typed descriptor, explicit scalar star continuation and fixed numeric/string helpers using anonymous guarded buffers; explicit value arrays, no varargs, real logs, pointer, kernel, generic dispatcher or production change',linux_revision=shapes.REV,original_KUnit_source_blob=shapes.KUNIT_BLOB,original_KUnit_source_sha256=shapes.KUNIT_SHA,original_KUnit_excerpt_sha256=sha(excerpt.encode()),compiler_sha256=COMPILER_SHA,graph=g,counts=counts,positive_mutant_reference_cases=1,original_C_comparisons=3*(counts['tokens']+counts['fields']),original_C_builds=dict(decode=cdr,narrow=cnr,number=cnumr,string=csr),original_TU_sha256=dict(decode=cdsha,narrow=cnsha,number=cnumsha,string=cssha),compiled_wrong_decode_base_negative=dict(graph_sha256=mg['linked_sha256'],actual_hex_bytes=actual.hex(),expected_hex_bytes=good.hex()),result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,native_sources_added=0,native_sources_changed=0,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
