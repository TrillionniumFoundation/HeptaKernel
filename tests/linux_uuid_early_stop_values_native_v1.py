#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied text UUID/GUID parse validation only; no generation."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_uuid_parse_native_v1 as core
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,random,shutil,os,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_uuid_early_stop_values_v1.hepta';KUNIT_BLOB='2ef64fbe67d6f9de5762ac8d625332957cc9f1ee';KUNIT_SHA='cd25ba01e64e02690b1a1ec2777b7704b96ab65d3995ef3725160c94e64691c1';EINVAL=(-22)&MASK
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/uuid_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode();a=t.index('struct test_uuid_data {');b=t.index('/*\n * RFC 4122',a);ex=t[a:b];valid=[]
    for value,gle,ube in re.findall(r'\.uuid = "([^"]+)",\s*\.le = GUID_INIT\((.*?)\),\s*\.be = UUID_INIT\((.*?)\)',ex):
        le=[int(x.strip(),16) for x in gle.split(',')];be=[int(x.strip(),16) for x in ube.split(',')];assert le==be and len(le)==11
        expected_le=struct.pack('<IHH',*le[:3])+bytes(le[3:]);expected_be=struct.pack('>IHH',*be[:3])+bytes(be[3:]);assert bytes.fromhex(value.replace('-',''))==expected_be
        valid.append((value.encode()+b'\0',expected_le,expected_be))
    a=ex.index('static const char * const test_uuid_wrong_data[]');b=ex.index('};',a);invalid=[x.encode()+b'\0' for x in re.findall(r'^\s*"([^"]+)",',ex[a:b],re.M)];assert len(valid)==len(invalid)==3
    cases=re.findall(r'KUNIT_CASE\((uuid_test_\w+)\)',t);assert len(cases)==8
    return valid,invalid,ex,cases
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_uuid_parse_ctype_link_v2','linux_ctype_v1','linux_hex_digit_v1')]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'branch e_full accepted() invalid()';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,25,6,{SRC.stem:src.replace(needle,b'branch e_full invalid() accepted()')} if wrong else None)
    new=[f['native_linux_uuid_is_valid_early_stop_v1'],f['native_linux_uuid_parse_early_stop_v1'],f['native_linux_guid_parse_early_stop_v1']]
    old=[f['native_linux_uuid_is_valid_v1'],f['native_linux_uuid_parse_v1'],f['native_linux_guid_parse_v1']]
    return new,old,g
def model(data):
    for i,x in enumerate(data[:36]):
        if i in (8,13,18,23):
            if x!=45:return 0
        elif x not in b'0123456789abcdefABCDEF':return 0
    return 1 if len(data)>=36 else INVALID
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    valid,invalid,ex,cases=original(a.linux);counts=dict(kunit_parse_shape=0,kunit_old_checked_gap=0,additional_valid=0,additional_old_checked_gap=0,adapter_invalid=0);stream=hashlib.sha256();witness={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=core.cbuild(c);f,old,g=hbuild(comp,h)
        def row(data,op,capacity=16,shape=False,expected=None,w=None):
            v=model(data);want=v if op==0 else (INVALID if v==INVALID or v==1 and capacity<16 else 0 if v==1 else EINVAL);init=b'\x91'*capacity
            if want==0 and v==1:
                n=bytes.fromhex(data[:36].decode().replace('-',''));be=n if op==1 else n[:4][::-1]+n[4:6][::-1]+n[6:8][::-1]+n[8:];out=be+init[16:]
            else:out=init
            if expected is not None:assert out==expected
            prev=want if len(data)>=36 and (op==0 or capacity>=16) else INVALID
            a0=Guard(data,True);b=WriteGuard(init,True);ob=WriteGuard(init,True);pi=a0.pointer if data else a0.base
            try:
                args=(pi,len(data)) if op==0 else (pi,len(data),b.pointer if capacity else b.base,capacity)
                oa=(pi,len(data)) if op==0 else (pi,len(data),ob.pointer if capacity else ob.base,capacity)
                got=f[op](*args);before=old[op](*oa);assert got==want and before==prev,(op,data,capacity,got,want,before,prev);b.check(out);ob.check(init if prev==INVALID else out)
                if want==INVALID:counts['adapter_invalid']+=1;return
                original=[]
                for ref in refs:
                    if op==0:original.append(int(ref[0](pi)))
                    else:
                        z=WriteGuard(init,True)
                        try:original.append(ref[op](pi,z.pointer if capacity else z.base)&MASK);z.check(out)
                        finally:z.close()
                assert original==[want]*3
                counts['kunit_parse_shape' if shape else 'additional_valid']+=1
                if prev==INVALID:counts['kunit_old_checked_gap' if shape else 'additional_old_checked_gap']+=1
                if w:witness[w]=dict(data_hex=data.hex(),actual_view=len(data),output_view=capacity,original_C=original,old_checked=before,new=got,output_hex=out.hex())
                stream.update(struct.pack('<QQQ',op,got,before)+out)
            finally:a0.close();b.close();ob.close()
        for data,le,be in valid:row(data,1,16,True,be);row(data,2,16,True,le);row(data,0)
        for i,data in enumerate(invalid):
            row(data,1,16,True,w='upstream_short_uuid' if i==2 else None);row(data,2,16,True,w='upstream_short_guid' if i==2 else None);row(data,0)
        assert counts['kunit_parse_shape']==12 and counts['kunit_old_checked_gap']==2
        template=valid[0][0][:36]
        for i in range(36):
            for x in (0,1,45,48,65,70,71,97,102,103,255):
                data=template[:i]+bytes([x])
                for op in (0,1,2):row(data,op);row(data,op,0)
        for op in (0,1,2):
            row(b'',op);row(b'\0',op,0,w='invalid_nul_no_output_'+str(op));row(template,op);row(template,op,15)
        m=d/'wrong';m.mkdir();mf,_,mr=hbuild(comp,m,True);a0=Guard(b'a',True)
        try:assert f[0](a0.pointer,1)==INVALID and mf[0](a0.pointer,1)==1
        finally:a0.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    total=counts['kunit_parse_shape']+counts['additional_valid'];report=dict(status='PASS',scope='ordinary caller-owned UUID/GUID parse/validation only; original four parse KUnit shapes, four random generation cases HOLD/not run; no stock KUnit',linux_revision=REV,original_source_sha256=core.ORIGINAL_SHA,original_git_blob=core.ORIGINAL_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_git_blob=KUNIT_BLOB,original_kunit_excerpt_sha256=sha(ex.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_builds=creport,graph=g,counts=counts,valid_rows=total,original_C_comparisons=3*total,witness=witness,result_stream_sha256=stream.hexdigest(),compiled_wrong_prefix_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,old_abi_unchanged=True,upstream_parse_cases=cases[:4],upstream_random_generation_cases_HOLD=cases[4:],original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,total,witness,allocated)
if __name__=='__main__':main()
