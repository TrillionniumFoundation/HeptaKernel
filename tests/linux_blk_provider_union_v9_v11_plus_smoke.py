#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small smoke for already qualified copied statistics and plain unit math."""
import ctypes as C,hashlib as H,random,struct
import linux_blk_provider_union_v9_v11_smoke as old
import test_linux_blk_histogram_rank_values_v1_native as hist
import test_linux_blk_zone_offset_v1_native as mask
import test_linux_blk_sector_page_values_v1_native as page
from test_linux_blk_provider_closure_v9_native import stat,iolatstat,zone
Q,I=old.Q,old.I;U32,U64=(1<<32)-1,(1<<64)-1
def smoke_plus(libs):
    rng=random.Random(0x911107);digest=H.sha256();names=set();calls=0;refusals=0
    for i in range(8):
        n=rng.randrange(1<<64);n=U64-i if i%2 else n;size=(1<<i)*512;secbytes=U32-i*17;count=U32 if i%3==0 else i+1;sc=1+i
        hr=tuple(rng.randrange(1<<32) for _ in range(8))+(i*13,);zr=(n,1<<i,U64,64,17,secbytes,1);mr=(n,1<<i,1024,1)
        sr=(i%3,n,1,8,count,9,99,0,10,sc,n,0);lr=(i%4,n,1,8,count,9,99,0,10,sc,n)
        for mod,name,row,expected in (
          (hist,'native_linux_blk_histogram_rank_values_v1',hr,hist.model(hr)),
          (zone,'native_linux_blk_zone_unit_direct_values_v1',zr,zone.model(*zr)),
          (mask,'native_linux_blk_zone_mask_direct_v1',mr,mask.model(*mr)),
          (stat,'native_linux_blk_stat_access_shared_values_v1',sr,stat.model(*sr)),
          (iolatstat,'native_linux_blk_iolatency_access_shared_values_v1',lr,iolatstat.model(*lr))):
            names.add(name)
            for lib in libs:
                f=old.bind(lib,name);assert mod.call(f,row,skew=i%8)==(0,expected),(name,row)
                calls+=1
            digest.update(name.encode()+struct.pack('<'+'Q'*(len(row)+len(expected)),*row,*expected))
        total=(count+sc)&U32;mean=((n*count+n)&U64)//total if total>count else n;profile=(12,14,16)[i%3];m=(size-1)&U64;offset=n&m
        for name,args,types,ret,expected in (
          ('native_linux_blk_bytes_to_sectors_u32_v1',(secbytes,),[I],I,secbytes//512),
          ('native_linux_blk_sector_end_u64_v1',(n,secbytes),[Q,I],Q,(n+secbytes//512)&U64),
          ('native_linux_blk_zone_start_mask_value_v1',(n,size),[Q,I],Q,n&~m),
          ('native_linux_blk_zone_offset_mask_value_v1',(n,size),[Q,I],Q,offset),
          ('native_linux_blk_zone_aligned_mask_value_v1',(n,size),[Q,I],Q,int(offset==0)),
          ('native_linux_blk_stat_mean_scalar_v1',(n,n,count,total),[Q,Q,I,I],Q,mean),
          ('native_linux_blk_sector_page_count_value_v1',(n,profile),[Q,I],I,page.model(n,profile))):
            names.add(name)
            for lib in libs:assert old.bind(lib,name,types,ret)(*args)==expected,(name,args);calls+=1
            digest.update(name.encode()+struct.pack('<'+'Q'*(len(args)+1),*args,expected))
    for lib in libs:
        assert hist.call(old.bind(lib,'native_linux_blk_histogram_rank_values_v1'),hr,il=35)==(hist.ERR,None)
        assert mask.call(old.bind(lib,'native_linux_blk_zone_mask_direct_v1'),mr,il=31)==(mask.ERR,None)
        assert stat.call(old.bind(lib,'native_linux_blk_stat_access_shared_values_v1'),sr,il=95)==(stat.ERR,None)
        assert iolatstat.call(old.bind(lib,'native_linux_blk_iolatency_access_shared_values_v1'),lr,il=87)==(iolatstat.ERR,None)
        assert old.bind(lib,'native_linux_blk_sector_page_count_value_v1',[Q,I],I)(n,17)==U32
        refusals+=5
    return sorted(names),calls,digest.hexdigest(),refusals
