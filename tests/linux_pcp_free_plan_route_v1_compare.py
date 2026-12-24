#!/usr/bin/env python3
"""Actual copied original free-decision tail; no page manipulation."""
import argparse,ctypes as C,hashlib,json,struct
from pathlib import Path
import linux_nr_pcp_high_proposal_v1_compare as high
import linux_nr_pcp_free_v1_compare as free
MASK=high.MASK
EX="native_linux_pcp_free_plan_route_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def oracle(path,scale):
    l=C.CDLL(str(path.resolve()));s=l.original_scale;s.restype=C.c_uint64;assert s()==scale
    f=l.original_route;f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def model(raw,nolock,mode):
    if len(raw)!=88 or nolock>1 or mode>3 or struct.unpack_from("<Q",raw)[0]!=0:return False,MASK,"shape-domain"
    if nolock:return True,(0,0,0,1)[mode],"nolock"
    valid,h,branch=high.model(raw)
    if not valid:return False,MASK,"high-"+branch
    rows=struct.unpack("<11Q",raw);count,batch,bits,freehigh,scale=rows[6],rows[4],rows[5],rows[7],rows[10]
    if count<h:return True,(1,0,h,1)[mode],"below-threshold"
    fvalid,amount,fbranch=free.model((count,batch,h,bits,freehigh,scale))
    if not fvalid:return False,MASK,"free-"+fbranch
    return True,(2,amount,h,1)[mode],"plan"
def cases():
    seen=0
    for raw in high.cases():
        if len(raw)!=88 or struct.unpack_from("<Q",raw)[0]!=0:continue
        for mode in range(4):yield raw,0,mode
        if seen%5==0:
            for mode in range(4):yield raw,1,mode
        seen+=1
    # Reach the real runtime reversed-clamp branch through the original
    # caller: fixed high=15, batch=10, count=15, free_count=7. The
    # original returns upper=5; swapping clamp precedence returns 10.
    for mode in range(4):yield high.pack(0,15,15,15,10,7,15,0,0,0,5),0,mode
    for raw in (struct.pack("<11Q",0,*([MASK]*10)),struct.pack("<11Q",0,0,0,0,MASK,65535,MASK,1,1,1,255)):
        for mode in range(4):yield raw,1,mode
    raw=high.pack(0,50,0,100,5,0,20,0,0,0,5)
    for nolock,mode in ((2,0),(MASK,0),(0,4),(1,MASK)):yield raw,nolock,mode
    for m in (1,2,MASK):
        row=bytearray(raw);struct.pack_into("<Q",row,0,m);yield bytes(row),0,0;yield bytes(row),1,0
    for n in (0,1,87,89,4096):yield b"\x00"*n,0,0
def main():
    p=argparse.ArgumentParser()
    for n in ("native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];profiles=[0]*7;total=skipped=0;branches={};d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw,nolock,mode in cases():
            valid,want,branch=model(raw,nolock,mode);buf=C.create_string_buffer(raw);got=f(buf,len(raw),nolock,mode);assert got==want and buf.raw[:len(raw)]==raw,(raw.hex(),nolock,mode,want,got)
            if valid:
                scale=struct.unpack_from("<Q",raw,80)[0]
                if nolock and not high.model(raw)[0]:skipped+=1
                idx=scale if scale<=6 else 0;assert cs[idx](buf,len(raw),nolock,mode)==want;profiles[idx]+=1
            branches[branch]=branches.get(branch,0)+1;total+=1;record=struct.pack("<4Q",len(raw),want,nolock,mode)+raw;file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_c_calls_by_scale=profiles,adapter_refusals=total-sum(profiles),actual_nolock_short_circuit_invalid_high_domain=skipped,branch_counts=branches,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
