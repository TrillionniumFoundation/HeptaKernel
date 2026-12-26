#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link all five scalar HIA objects and test a host-orchestrated dataflow."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_blk_geometry_values_v1_native as geo
import test_linux_blk_alignment_values_v1_native as align
import test_linux_blk_request_values_v1_native as req
import test_linux_blk_limits_values_v1_native as limits
import test_linux_blk_unit_values_v1_native as units

MODULES=(geo,align,req,limits,units)
NAMES=('geometry','alignment','request','limits','unit')
SYMS=('native_linux_blk_geometry_values_v1','native_linux_blk_alignment_values_v1',
      'native_linux_blk_request_values_v1','native_linux_blk_limits_values_v1',
      'native_linux_blk_unit_values_v1')
ROOT=Path(__file__).resolve().parents[1]
ERR=(1<<64)-22
MASK=(1<<32)-1
def sha(raw):return H.sha256(raw).hexdigest()

def build_all(compiler,build,original):
    objects=[];originals=[];symbol_names=[]
    for name,module in zip(NAMES,MODULES):
        b=build/name;b.mkdir()
        src=module.SRC.read_bytes()
        original_arg=original
        if module is geo:original_arg=original/'blkdev.h'
        if module is align:original_arg=original/'blk-settings.c'
        exact=module.validate(original_arg)
        originals.append(tuple(module.oracle(b,exact,opt) for opt in ('O0','O2')))
        obj0=b/'cold0.o';obj1=b/'cold1.o'
        for obj in (obj0,obj1):
            obj.write_bytes(module.run([str(compiler)],input=src,env={'PATH':''}))
            assert not module.run(['nm','-u',obj]).strip()
            symbols=module.run(['nm','-g','--defined-only',obj]).decode().splitlines()
            assert len(symbols)==1
            if obj==obj0:symbol_names.append(symbols[0].split()[-1])
        assert obj0.read_bytes()==obj1.read_bytes()
        objects.append(obj0)
    assert tuple(symbol_names)==SYMS
    libpath=build/'all-linked.so';reverse=build/'all-reverse.so'
    for out,objs in ((libpath,objects),(reverse,list(reversed(objects)))):
        geo.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',out,*objs])
        assert '(NEEDED)' not in geo.run(['readelf','-Wd',out]).decode()
        symbols=geo.run(['nm','-D','--defined-only',out]).decode().splitlines()
        assert set(x.split()[-1] for x in symbols)==set(SYMS)
    def functions(path):
        lib=C.CDLL(str(path))
        funcs=[]
        for sym in SYMS:
            fn=getattr(lib,sym);fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
            funcs.append(fn)
        return funcs
    return originals,[functions(libpath),functions(reverse)],objects

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',required=True,type=Path)
    p.add_argument('--build',required=True,type=Path)
    p.add_argument('--original',required=True,type=Path)
    args=p.parse_args()
    compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==geo.PIN
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as tmp:
        build=Path(tmp)
        cs,linked,objects=build_all(compiler,build,args.original.resolve())
        rng=random.Random(0xB10C11);digest=H.sha256()
        testrows=0;calls=0;no_write=0;crosschecks=0
        def evaluate(index,row,skew):
            nonlocal calls
            module=MODULES[index]
            result=module.model(*row)
            assert result is not None
            for orig in cs[index]:assert module.cref(orig,row)==result,(index,row)
            for f in linked:
                assert module.call(f[index],row,skew=skew)==(0,result),(index,row)
                calls+=1
            digest.update(struct.pack('<'+'Q'*(len(row)+len(result)),*row,*result))
            return result
        # Host-orchestrated copied-scalar test dataflow: round limits,
        # derive unit sizes and regular/discard alignment, consume the
        # rounded/derived numerical limits in request and geometry entries.
        # This is not the full upstream request path or an I/O submission.
        for k in range(10000):
            l=1<<rng.randrange(9,13);p=1<<rng.randrange(l.bit_length()-1,17)
            sector=rng.randrange(1<<64);sector_count=rng.randrange(8,1<<20)
            chunk=rng.choice([1,3,8,127,4096,rng.randrange(1,1<<20)])
            boundary=chunk*rng.randrange(1,8) if k%4 else 0
            nmax,rounded,compatible=evaluate(3,(sector_count,l,chunk,boundary),k%8)
            assert compatible==1 and rounded<=nmax
            seg=rng.randrange(1,65536)
            hwmax=rounded*512
            guarantee,atomicmax,unitmin,unitmax,ab=evaluate(4,(seg,l,rounded,hwmax,l,65536,boundary*512),k%8)
            assert atomicmax==rounded and ab==boundary
            regular,discard=evaluate(1,(sector,p,p,l%p,rounded,p,l%p),k%8)
            assert regular<p and discard<p
            opf=rng.choice([0,1,9,134217729,134217737])
            sel,maximum=evaluate(2,(sector,p,l,opf,rounded,rounded//2,atomicmax,chunk,ab),k%8)
            if sel:
                left,maxbytes=evaluate(0,(sector,sel,rounded),k%8)
                assert maximum<=left
                assert maxbytes==min(rounded,4194303)*512
                crosschecks+=1
            testrows+=1
        # All exports independently reject shape or out-of-range record,
        # and refusal doesn't poison the other linked exports.
        bad=[(0,0,1),(0,0,0,0,0,0,0),(0,512,0,0,0,0,0,0,0),(1,0,0,0),(0,512,8,4096,512,512,0)]
        sizes=[(24,16),(56,16),(72,16),(32,24),(56,40)]
        for i,(row,(il,ol)) in enumerate(zip(bad,sizes)):
            for funcs in linked:
                assert MODULES[i].call(funcs[i],row,il,ol,skew=i)==(ERR,None)
                assert MODULES[i].call(funcs[i],row,il-1,ol,skew=i)==(ERR,None)
                no_write+=2
        receipt={'status':'PASS','scope':'five ordinary HIA ELF scalar exports linked together, host-orchestrated copied values',
          'chain_rows':testrows,'actual_linked_native_calls':calls,'cross_boundary_numeric_checks':crosschecks,
          'linked_reverse_order_replay':True,'no_write_refusals':no_write,
          'compiler_sha256':geo.PIN,'object_sha256':{name:sha(obj.read_bytes()) for name,obj in zip(NAMES,objects)},
          'all_linked_sha256':sha((build/'all-linked.so').read_bytes()),
          'reverse_linked_sha256':sha((build/'all-reverse.so').read_bytes()),
          'transcript_sha256':digest.hexdigest(),'live_block_devices_accessed':0,'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
