#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary native object provider closure for four pure HIA callers."""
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

ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-provider-closure-v2.json'
def sha(raw):return H.sha256(raw).hexdigest()
def check(condition,description):
    if not condition:raise ValueError(description)

def build(compiler,entry,b):
    name=entry['source'];source=(ROOT/name).read_bytes()
    check(sha(source)==entry['source_sha256'],'source identity')
    path=b/(entry['symbol']+'.o')
    path.write_bytes(geo.run([str(compiler)],input=source,env={'PATH':''}))
    return path
def validate(entries,paths):
    check(set(paths)=={e['symbol'] for e in entries},'missing or extra object')
    for e in entries:
        path=paths[e['symbol']]
        check(sha(path.read_bytes())==e['object_sha256'],'object identity')
        defined=geo.run(['nm','-g','--defined-only',path]).decode().splitlines()
        check(len(defined)==1 and defined[0].split()[-1]==e['symbol'],'export identity')
        undef=geo.run(['nm','-u',path]).decode().strip().splitlines()
        rel=geo.run(['readelf','-Wr',path]).decode()
        if 'provider' in e:
            check(undef==['U '+e['provider']],'import identity')
            check(rel.count(e['provider'])==e['relocation_count'],'relocation identity')
            check(rel.count('R_X86_64_PLT32')==e['relocation_count'],'relocation kind')
        else:check(not undef,'provider unexpected undefined')
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path)
    p.add_argument('--build',required=True,type=Path)
    args=p.parse_args();compiler=args.compiler.resolve()
    lock=json.loads(LOCK.read_text());entries=lock['entries']
    check(sha(compiler.read_bytes())==lock['compiler_sha256']==geo.PIN,'compiler identity')
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as tmp:
        b=Path(tmp)
        paths={e['symbol']:build(compiler,e,b) for e in entries}
        validate(entries,paths)
        controls=[]
        def refused(label,mm):
            try:validate(entries,mm)
            except ValueError:controls.append(label)
            else:raise AssertionError(label)
        providers=[e for e in entries if 'provider' not in e]
        callers=[e for e in entries if 'provider' in e]
        for e in providers:
            d=dict(paths);del d[e['symbol']]
            refused('missing:'+e['symbol'],d)
        for e in providers:
            d=dict(paths);other=next(x for x in providers if x!=e);d[e['symbol']]=paths[other['symbol']]
            refused('wrong_provider:'+e['symbol'],d)
        # Compile three same-export, type-compatible wrong-semantic providers:
        # ordinary compiler/link is not a semantic identity verifier.
        mutations=[
            ('native_linux_blk_boundary_left_scalar_v1',b'left:u64 = int.sub.wrap(cb,rem)',b'left:u64 = int.sub.wrap(rem,cb)'),
            ('native_linux_blk_guaranteed_bytes_scalar_v1',b'page:u64 = const() {"value":4096}',b'page:u64 = const() {"value":2048}'),
            ('native_linux_blk_zone_no_scalar_v1',b'narrow:u64 = bit.and(wide,mask)',b'narrow:u64 = bit.or(wide,mask)'),
            ('native_linux_blk_metadata_intervals_scalar_v1',b'v:u64 = int.shr.checked(cs,shift)',b'v:u64 = int.shl.checked(cs,shift)')]
        for sym,old,new in mutations:
            e=next(x for x in providers if x['symbol']==sym)
            source=(ROOT/e['source']).read_bytes();assert source.count(old)==1
            mut=b/(sym+'-bad.o');mut.write_bytes(geo.run([str(compiler)],input=source.replace(old,new),env={'PATH':''}))
            assert geo.run(['nm','-g','--defined-only',mut]).decode().split()[-1]==sym
            d=dict(paths);d[sym]=mut;refused('same_symbol_wrong_object:'+sym,d)
        # Check intact callers too, not only their provider objects.
        d=dict(paths);first=callers[0];raw=paths[first['symbol']].read_bytes()
        corrupt=b/'changed-caller.o';corrupt.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        d[first['symbol']]=corrupt;refused('modified_caller',d)
        # All objects exactly identified before any ordinary link.
        validate(entries,paths)
        objs=[paths[e['symbol']] for e in entries]
        libs=[]
        for name,seq in [('all.so',objs),('reverse.so',list(reversed(objs)))]:
            lib=b/name
            geo.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',lib,*seq])
            check('(NEEDED)' not in geo.run(['readelf','-Wd',lib]).decode(),'unexpected dependencies')
            symbols=geo.run(['nm','-D','--defined-only',lib]).decode().splitlines()
            check({x.split()[-1] for x in symbols}==set(paths),'linked symbol roster')
            libs.append(lib)
        funcs=[]
        for libpath in libs:
            lib=C.CDLL(str(libpath))
            m={}
            for e in callers:
                fn=getattr(lib,e['symbol']);fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
                m[e['symbol']]=fn
            funcs.append(m)
        rng=random.Random(0xC105ED);d=H.sha256();count=0
        for k in range(5000):
            l=1<<rng.randrange(9,13);p=1<<rng.randrange(l.bit_length()-1,17)
            sector=rng.randrange(1<<64);hw=rng.randrange(1,1<<20);seg=rng.randrange(1,65536)
            ub=(seg,l,hw,hw*512,l,65536,32768)
            um=unit.model(*ub);assert um is not None
            rz=(sector,p,l,rng.choice([0,1,9,134217729,134217737]),hw,hw//2,um[1],32,um[4])
            zr=(sector,32,rng.randrange(1<<64),31,19,rng.randrange(1<<32),rng.randrange(2))
            mr=(req.model(*rz)[1],rng.randrange(9,41),rng.randrange(256),rng.randrange(2))
            for mod,fnname,row in ((metadata,'native_linux_blk_metadata_direct_values_v1',mr),(unit,'native_linux_blk_unit_direct_values_v1',ub),(req,'native_linux_blk_request_direct_values_v1',rz),(zone,'native_linux_blk_zone_direct_values_v1',zr)):
                result=mod.model(*row)
                for fset in funcs:
                    assert mod.call(fset[fnname],row,skew=k%8)==(0,result)
                    count+=1
                d.update(struct.pack('<'+'Q'*(len(row)+len(result)),*row,*result))
        receipt={'status':'PASS','scope':'exact ordinary HIA caller/provider object closure with linked copied-scalar replay',
          'compiler_sha256':geo.PIN,'lock_sha256':sha(LOCK.read_bytes()),
          'qualified_objects':len(entries),'qualified_direct_relocations':sum(x.get('relocation_count',0) for x in entries),
          'prelink_negative_controls':controls,'linked_native_calls':count,'chain_rows':5000,
          'forward_link_sha256':sha(libs[0].read_bytes()),'reverse_link_sha256':sha(libs[1].read_bytes()),
          'transcript_sha256':d.hexdigest(),'live_block_devices_accessed':0,'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
