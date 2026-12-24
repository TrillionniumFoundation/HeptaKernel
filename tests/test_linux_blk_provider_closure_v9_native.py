#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary native ELF closure, including exact external canonical math providers."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_blk_geometry_values_v1_native as geo
import test_linux_blk_request_values_v1_native as req
import test_linux_blk_unit_values_v1_native as unit
import test_linux_blk_zone_values_v1_native as zone
import test_linux_blk_metadata_values_v1_native as metadata
import test_linux_blk_stack_values_v1_native as stack
import test_linux_blk_validate_unit_v1_native as validateunit
import test_linux_blk_stat_values_v1_native as stat
import test_linux_blk_iocost_values_v1_native as iocost
import test_linux_blk_iocoefs_values_v1_native as iocoefs
import test_linux_blk_throttle_values_v1_native as throttle
import test_linux_blk_pmbr_values_v1_native as pmbr
import test_linux_blk_byte_allowance_v1_native as byteallow
import test_linux_blk_ioperiod_v1_native as ioperiod
import test_linux_blk_wb_depth_chain_v1_native as wb
import test_linux_blk_iolatency_observations_v1_native as iolatobs
import test_linux_blk_iolatency_stat_v1_native as iolatstat
import subprocess
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-provider-closure-v9.json'
def sha(raw):return H.sha256(raw).hexdigest()
def check(ok,why):
    if not ok:raise ValueError(why)
def source_bytes(entry,external):
    return (external[entry['external_provider']] if 'external_provider' in entry else ROOT/entry['source']).read_bytes()
def build(compiler,entry,b,external):
    src=source_bytes(entry,external)
    check(sha(src)==entry['source_sha256'],'source identity')
    path=b/(entry['object_id']+'.o')
    path.write_bytes(geo.run([str(compiler)],input=src,env={'PATH':''}))
    return path
def symbols(path,options):
    return [s.split()[-1] for s in geo.run(['nm',*options,path]).decode().splitlines() if s.strip()]
def validate(entries,paths):
    check(set(paths)=={e['object_id'] for e in entries},'object roster')
    export_owners={}
    for e in entries:
        for sym in e['exports']:
            check(sym not in export_owners,'duplicate export')
            export_owners[sym]=e['object_id']
    for e in entries:
        path=paths[e['object_id']]
        check(sha(path.read_bytes())==e['object_sha256'],'object identity')
        check(set(symbols(path,['-g','--defined-only']))==set(e['exports']),'export identity')
        check(set(symbols(path,['-u']))==set(e['imports']),'import identity')
        rel=geo.run(['readelf','-Wr',path]).decode()
        for sym,count in e['imports'].items():
            check(sym in export_owners and rel.count(sym)==count,'provider relocation identity')
        check(rel.count('R_X86_64_PLT32')==sum(e['imports'].values()),'relocation count/type')
    return export_owners
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path)
    p.add_argument('--build',required=True,type=Path)
    p.add_argument('--div-u64-provider',required=True,type=Path)
    p.add_argument('--div64-u64-provider',required=True,type=Path)
    p.add_argument('--wide-provider',required=True,type=Path)
    a=p.parse_args()
    external={'div_u64':a.div_u64_provider,'div64_u64':a.div64_u64_provider,'wide':a.wide_provider}
    compiler=a.compiler.resolve();lock=json.loads(LOCK.read_text());entries=lock['entries']
    check(sha(compiler.read_bytes())==lock['compiler_sha256']==geo.PIN,'compiler identity')
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        b=Path(tmp)
        paths={e['object_id']:build(compiler,e,b,external) for e in entries}
        exports=validate(entries,paths)
        controls=[]
        def refused(label,d):
            try:validate(entries,d)
            except ValueError:controls.append(label)
            else:raise AssertionError(label)
        providers=[e for e in entries if not e['imports']]
        callers=[e for e in entries if e['imports']]
        for e in providers:
            key=e['object_id'];d=dict(paths);del d[key];refused('missing:'+key,d)
            other=next(x for x in providers if x!=e);d=dict(paths);d[key]=paths[other['object_id']]
            refused('wrong_object:'+key,d)
        mutations=[
          ('native_linux_blk_boundary_left_scalar_v1','boundary',b'left:u64 = int.sub.wrap(cb,rem)',b'left:u64 = int.sub.wrap(rem,cb)'),
          ('native_linux_blk_guaranteed_bytes_scalar_v1','capacity',b'page:u64 = const() {"value":4096}',b'page:u64 = const() {"value":2048}'),
          ('native_linux_blk_zone_no_scalar_v1','zone',b'narrow:u64 = bit.and(wide,mask)',b'narrow:u64 = bit.or(wide,mask)'),
          ('native_linux_blk_metadata_intervals_scalar_v1','metadata',b'v:u64 = int.shr.checked(cs,shift)',b'v:u64 = int.shl.checked(cs,shift)'),
          ('linux_blk_stack_scalar_providers_v1','stack_boundary',b'r:u64 = call(cc,cb) {"function":"provider_divides"}',b'r:u64 = const() {"value":0}'),
          ('linux_blk_stack_scalar_providers_v1','stack_factor',b'result:u64 = bit.and(cv,neg)',b'result:u64 = bit.or(cv,neg)'),
          ('linux_div_u64_scalar_v1','math_div_u64',b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)'),
          ('linux_math64_div_scalar_v1','math_div64_u64',b'q:u64 = int.div.checked(n,d)',b'q:u64 = int.add.wrap(n,d)'),
          ('linux_wide_mul_div_scalar_v1','wide_math',b'q:u64 = call(a,b,zero,d) {\"function\":\"native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1\"}',b'q:u64 = call(a,a,zero,d) {\"function\":\"native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1\"}')]
        mutations.append(('native_linux_blk_depth_scalar_v1','depth_scalar',b'compare.le(gf,gd)',b'compare.lt(gd,gf)'))
        for key,label,old,new in mutations:
            e=next(x for x in providers if x['object_id']==key)
            src=source_bytes(e,external);assert src.count(old)>=1
            mut=b/(label+'-bad.o');mut.write_bytes(geo.run([str(compiler)],input=src.replace(old,new,1),env={'PATH':''}))
            check(set(symbols(mut,['-g','--defined-only']))==set(e['exports']),'mutation symbol roster')
            d=dict(paths);d[key]=mut;refused('same_exports_wrong_object:'+label,d)
        # One provider with one of its two exports missing must not pass.
        e=next(x for x in providers if x['object_id']=='linux_blk_stack_scalar_providers_v1')
        src=source_bytes(e,external)
        src=src.replace(b'exports(native_linux_blk_boundaries_compatible_scalar_v1,native_linux_blk_pow2_factor_scalar_v1)',b'exports(native_linux_blk_boundaries_compatible_scalar_v1)')
        missing=b/'partial-provider.o';missing.write_bytes(geo.run([str(compiler)],input=src,env={'PATH':''}))
        assert set(symbols(missing,['-g','--defined-only']))=={'native_linux_blk_boundaries_compatible_scalar_v1'}
        d=dict(paths);d[e['object_id']]=missing;refused('partial_multi_export_provider',d)
        first=callers[0];raw=paths[first['object_id']].read_bytes()
        corrupt=b/'changed-caller.o';corrupt.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        d=dict(paths);d[first['object_id']]=corrupt;refused('modified_caller',d)
        validate(entries,paths)
        objs=[paths[e['object_id']] for e in entries];libs=[]
        missing_link=[]
        for key,sym in [('linux_blk_stack_scalar_providers_v1','native_linux_blk_boundaries_compatible_scalar_v1'),('native_linux_blk_guaranteed_bytes_scalar_v1','native_linux_blk_guaranteed_bytes_scalar_v1'),('linux_math64_div_scalar_v1','native_linux_div64_u64_scalar_v1'),('linux_div_u64_scalar_v1','native_linux_div_u64_scalar_v1'),('linux_wide_mul_div_scalar_v1','native_linux_mul_u64_u64_div_u64_scalar_v1'),('native_linux_blk_depth_scalar_v1','native_linux_blk_depth_scalar_v1')]:
            users=[e['object_id'] for e in callers if sym in e['imports']]
            assert len(users)>=(1 if key in ('linux_wide_mul_div_scalar_v1','native_linux_blk_depth_scalar_v1') else 2)
            seq=[p for k,p in paths.items() if k!=key]
            r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/(key+'-missing.so'),*seq],capture_output=True)
            assert r.returncode!=0 and sym.encode() in r.stderr
            missing_link.append({'provider':key,'consumers':users,'link_refused':True})
        for name,seq in [('all.so',objs),('reverse.so',list(reversed(objs)))]:
            lib=b/name
            geo.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,*seq])
            check('(NEEDED)' not in geo.run(['readelf','-Wd',lib]).decode(),'unexpected dependencies')
            check(set(symbols(lib,['-D','--defined-only']))==set(exports),'linked roster')
            libs.append(lib)
        funcs=[]
        for libpath in libs:
            lib=C.CDLL(str(libpath));fset={}
            for entry in callers:
                sym=entry['exports'][0];fn=getattr(lib,sym)
                fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64;fset[sym]=fn
            funcs.append(fset)
        rng=random.Random(0xC105ED3);d=H.sha256();calls=0
        for k in range(5000):
            l=1<<rng.randrange(9,13);p=1<<rng.randrange(l.bit_length()-1,17)
            sector=rng.randrange(1<<64);hw=rng.randrange(1,1<<20);seg=rng.randrange(1,65536)
            # Valid numeric head stack, then feed resulting fields to unit
            # sizing and request maximum calculation; host test only.
            stackrow=(0,64,((1<<32)-1),0,0,0,hw*512,l,65536,32768,1)
            st=stack.model(*stackrow);assert st!=(0,0,0,0)
            ub=(seg,l,hw,*st)
            um=unit.model(*ub);assert um is not None
            vr=(*ub,64,1);validated=validateunit.model(*vr);assert validated==um[1:]
            rz=(sector,p,l,rng.choice([0,1,9,134217729,134217737]),hw,hw//2,validated[0],64,validated[3])
            zr=(sector,64,rng.randrange(1<<64),63,19,rng.randrange(1<<32),rng.randrange(2))
            mr=(req.model(*rz)[1],rng.randrange(9,41),rng.randrange(256),rng.randrange(2))
            statsrow=(2,k,1,8,1,9,99,0,10,2,12,0)
            iocrow=(req.model(*rz)[1],k,k+1)
            coefrow=(k+1,2,3,k+2,4,5,rng.randrange(1<<16),rng.randrange(1<<32))
            for mod,name,row in ((stat,'native_linux_blk_stat_direct_values_v1',statsrow),(iocost,'native_linux_blk_iocost_direct_values_v1',iocrow),(iocoefs,'native_linux_blk_iocoefs_direct_values_v1',coefrow),(stack,'native_linux_blk_stack_direct_values_v1',stackrow),(unit,'native_linux_blk_unit_direct_values_v1',ub),(validateunit,'native_linux_blk_validate_unit_v1',vr),(req,'native_linux_blk_request_direct_values_v1',rz),(zone,'native_linux_blk_zone_direct_values_v1',zr),(metadata,'native_linux_blk_metadata_direct_values_v1',mr)):
                result=mod.model(*row)
                for fset in funcs:
                    assert mod.call(fset[name],row,skew=k%8)==(0,result)
                    calls+=1
                d.update(struct.pack('<'+'Q'*(len(row)+len(result)),*row,*result))
            h=rng.choice(throttle.HZ)
            tr=(rng.randrange(1<<32),rng.randrange(1<<64),h,0,512,k,8)
            br=(rng.randrange(1,1<<64),rng.randrange(1,1<<64),h)
            lor=(rng.randrange(2),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(2))
            lsr=(rng.randrange(4),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<64))
            wr=(rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(-31,32)&((1<<32)-1),rng.randrange(1<<64))
            ipr=(rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<64))
            pr=(rng.randrange(1<<54),l,1,pmbr.record((0xee,0,0,0),(1,0,0,0),0xaa55))
            for mod,name,row in ((throttle,'native_linux_blk_throttle_values_v1',tr),(byteallow,'native_linux_blk_byte_allowance_v1',br),(pmbr,'native_linux_blk_pmbr_values_v1',pr),(ioperiod,'native_linux_blk_ioperiod_v1',ipr),(wb,'native_linux_blk_wb_depth_chain_v1',wr),(iolatobs,'native_linux_blk_iolatency_observations_v1',lor),(iolatstat,'native_linux_blk_iolatency_stat_v1',lsr)):
                result=mod.model(*row)
                expected=result
                for fset in funcs:
                    assert mod.call(fset[name],row,skew=k%8)==(0,expected),(name,row)
                    calls+=1
                # Byte snapshot is kept distinct from numeric fields.
                for val in (*row,*(result if isinstance(result,tuple) else (result,))):
                    d.update(val if isinstance(val,bytes) else struct.pack('<Q',val))
        receipt={'status':'PASS','scope':'exact ordinary HIA cross-lane provider closure with linked copied-scalar replay',
          'compiler_sha256':geo.PIN,'lock_sha256':sha(LOCK.read_bytes()),
          'qualified_objects':len(entries),'qualified_exports':len(exports),
          'qualified_direct_relocations':sum(sum(e['imports'].values()) for e in entries),
          'prelink_negative_controls':controls,'provider_missing_link_controls':missing_link,'linked_native_calls':calls,'chain_rows':5000,
          'forward_link_sha256':sha(libs[0].read_bytes()),'reverse_link_sha256':sha(libs[1].read_bytes()),
          'transcript_sha256':d.hexdigest(),'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
