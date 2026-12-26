#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small frozen historical copied-value smoke rows on combined ordinary ELF."""
import ctypes as C,hashlib as H,struct,random
from test_linux_blk_provider_closure_v9_native import req,unit,zone,metadata,stack,validateunit,stat,iocost,iocoefs,throttle,pmbr,byteallow,ioperiod,wb,iolatobs,iolatstat
from test_linux_blk_provider_extension_v10_native import crc,avg,atomic,allowance,words
from test_linux_blk_provider_extension_v11_native import ABI,utf,ldm,eod,display,counts,vtoc,diskstat
U32,U64=(1<<32)-1,(1<<64)-1
B=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];Q=C.c_uint64;I=C.c_uint32
def bind(lib,name,args=B,ret=Q):
    f=getattr(lib,name);f.argtypes=args;f.restype=ret;return f
def smoke9(libs,entries):
    names=[e['exports'][0] for e in entries if e['imports']]
    funcs=[{name:bind(lib,name) for name in names} for lib in libs]
    rng=random.Random(0xC105ED3);d=H.sha256();calls=0
    for k in range(8):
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
    return names,calls,d.hexdigest()

def smoke10(libs):
    pairs=[(crc,'native_linux_blk_efi_crc_v1'),(avg,'native_linux_blk_iolatency_average_v1'),(atomic,'native_linux_blk_atomic_geometry_direct_v1'),(allowance,'native_linux_blk_byte_allowance_direct_v1'),(zone,'native_linux_blk_zone_math_direct_values_v1'),(words,'native_linux_blk_amiga_checksum_direct_v1')]
    funcs=[[bind(lib,name) for _,name in pairs] for lib in libs]
    rng=random.Random(0xC10E10);digest=H.sha256();calls=0;rows=8
    for i in range(rows):
        cr=(rng.randrange(1<<32),rng.randbytes(i%67))
        ar=(i%2,(i%8)*avg.BUCKET,rng.randrange(1<<64),rng.randrange(1<<64))
        at=(rng.randrange(257,1<<32),*(rng.randrange(1<<32) for _ in range(4)))
        ba=(rng.randrange(1,1<<rng.randrange(1,65)),rng.randrange(1,1<<rng.randrange(1,65)),rng.choice(allowance.HZ))
        zr=(rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),i%2)
        wr=rng.randbytes((i%128)*4)
        for ix,((m,name),row) in enumerate(zip(pairs,(cr,ar,at,ba,zr,wr))):
            expected=m.model(row) if m is words else m.model(*row)
            assert expected is not None
            for fs in funcs:
                assert m.call(fs[ix],row,skew=i%8)==(0,expected),(name,row)
                calls+=1
            for value in (row if isinstance(row,tuple) else (row,)) + (expected if isinstance(expected,tuple) else (expected,)):
                digest.update(struct.pack('<Q',len(value))+value if isinstance(value,bytes) else struct.pack('<Q',value))
    # Arbitrary non-profile HZ from initial smoke is intentionally refused,
    # not silently sent into a model that assumes physical config.
    invalid_hz=(10295575701565071817,17479345013083993632,11387107431162477938)
    assert all(allowance.call(fs[3],invalid_hz)==(allowance.ERR,None) for fs in funcs)
    return [name for _,name in pairs],calls,digest.hexdigest()

def smoke11(libs):
    funcs=[[bind(lib,name,args,ret) for name,args,ret in ABI] for lib in libs]
    rng=random.Random(0xE11);rows=8;calls=0;digest=H.sha256()
    for i in range(rows):
        uc=rng.randbytes(2*(i%65));w=i%256;lr=bytes([w])+rng.randbytes(w if 1<=w<=8 else 0)
        vr=(rng.randrange(1<<16),rng.randrange(1<<16),rng.randrange(256),rng.randrange(256),rng.randrange(256));cc,hh,bb,heads,sectors=vr
        a1=rng.randrange(1<<64);a2=rng.randrange(1<<64);a3=rng.randrange(1<<64);a4=rng.randrange(1<<64);c1,c2,c3,c4=(rng.randrange(1<<32) for _ in range(4));page=(12,14,16)[i%3]
        vg=vtoc.model(*vr);buffers=[(utf.call,uc,utf.model(uc)),(ldm.call,lr,ldm.model(lr)),(vtoc.call,vr,vg)]
        for j,(call,row,expected) in enumerate(buffers):
            for fs in funcs:assert call(fs[j],row,skew=i%8)==(0,expected);calls+=1
            for v in ((row,) if isinstance(row,bytes) else row)+((expected,) if isinstance(expected,bytes) else expected):digest.update(struct.pack('<Q',len(v))+v if isinstance(v,bytes) else struct.pack('<Q',v))
        ed=(a1,a2,c1);total=(a1,a2,a3,a4);dmodel=diskstat.model(total)
        cases=[(ed,eod.model(*ed)),((a1,),display.rate(a1)),((c1,),display.ppm(c1)),((c1,c2),counts.model(c1,c2)),((c1,c2,c3,c4),(c1+c2+c3+c4)&U32),((a1,),a1//1000),((a2,),a2//1000),((a3,),a3//1000000),((cc,hh,heads,sectors),vg[0]),((cc,hh,bb,heads,sectors),vg[1]),((c1,),c1*512),((c2,),c2//2),((a1,page),(a1*2**(page-10))&U64),((a4,),dmodel[3]),(total,dmodel[4])]
        for j,(args,expected) in enumerate(cases,3):
            for fs in funcs:assert fs[j](*args)==expected,(ABI[j][0],args);calls+=1
            digest.update(struct.pack('<'+'Q'*(len(args)+1),*args,expected))
    return [name for name,_,_ in ABI],calls,digest.hexdigest()

def smoke_scalar(libs):
    cases=[];rng=random.Random(0x911)
    for i in range(8):
        n=rng.randrange(1<<64);u=rng.randrange(1<<32);b=i+1;seg=i*41;p=512*(i+1);cap=min(seg,256)
        dep,flag=wb.depth_model(19,i,i%4)
        for name,args,types,ret,expected in (
          ('native_linux_blk_boundary_left_scalar_v1',(n,b),[Q,Q],Q,b-n%b),
          ('native_linux_blk_guaranteed_bytes_scalar_v1',(seg,p),[Q,Q],Q,(min(cap,2)*p+max(0,cap-2)*4096)&U32),
          ('native_linux_blk_zone_no_scalar_v1',(n,b,1),[Q]*3,Q,(n>>(b.bit_length()-1))&U32),
          ('native_linux_blk_zone_no_math_scalar_v1',(n,b,1),[Q]*3,Q,(n>>(b.bit_length()-1))&U32),
          ('native_linux_blk_metadata_intervals_scalar_v1',(u,i+9),[Q,Q],Q,u>>i),
          ('native_linux_blk_boundaries_compatible_scalar_v1',(b,b*3),[Q,Q],Q,1),
          ('native_linux_blk_pow2_factor_scalar_v1',(u,),[Q],Q,u&-u),
          ('native_linux_blk_depth_scalar_v1',(19,i,i%4),[I]*3,Q,dep|(flag<<32)),
          ('native_linux_blk_crc32_le_byte_scalar_v1',(u,i),[I,C.c_uint8],I,crc.raw_reference(u,bytes([i])))):
            cases.append((name,args,types,ret,expected))
    d=H.sha256()
    for name,args,types,ret,expected in cases:
        for lib in libs:assert bind(lib,name,types,ret)(*args)==expected,(name,args)
        d.update(name.encode()+struct.pack('<'+'Q'*(len(args)+1),*args,expected))
    return sorted({c[0] for c in cases}),len(cases)*len(libs),d.hexdigest()
