#!/usr/bin/env python3
"""Packed scalar v2 versus unchanged original readbuf and original UBSan C."""
import argparse,ctypes as C,hashlib,json,random,statistics,struct,time
from pathlib import Path
import linux_nr_pcp_high_proposal_v1_compare as old
MASK=old.MASK
EX="native_linux_nr_pcp_high_packed_v2"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_uint64]*4;f.restype=C.c_uint64;return f
def pack(raw):
    if len(raw)!=88:return None
    mode,oldh,lo,hi,batch,fre,count,f,re,b,sc=struct.unpack("<11Q",raw)
    if mode>3 or max(oldh,lo,hi,batch,count)>0xffffffff or fre>65535 or max(f,re,b)>1 or sc>7:return None
    return (oldh|(lo<<32),hi|(batch<<32),count|(fre<<32),mode|(f<<2)|(re<<3)|(b<<4)|(sc<<5))
def unpack(row):
    a,b,c,d=row
    if c>>48 or d>>8:return None
    m=0xffffffff
    return old.pack(d&3,a&m,a>>32,b&m,b>>32,(c>>32)&65535,c&m,(d>>2)&1,(d>>3)&1,(d>>4)&1,(d>>5)&7)
def model(row):
    raw=unpack(row)
    return MASK if raw is None else old.model(raw)[1]
def cases():
    for raw in old.cases():
        row=pack(raw)
        if row is not None:yield row
    seeds=[(0,50,10,100,20,0,75,0,1,0,5),(1,15,15,15,10,7,15,0,0,0,5),(2,0,0,0,0,0,0,1,1,1,0)]
    for args in seeds:
        row=pack(old.pack(*args));assert row is not None
        for i in (48,49,63):yield row[0],row[1],row[2]|1<<i,row[3]
        for i in (8,9,63):yield row[0],row[1],row[2],row[3]|1<<i
    rng=random.Random(20261224)
    for _ in range(12000):
        row=(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64));yield row
def main():
    p=argparse.ArgumentParser()
    for n in ("native","old","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();f=native(a.native);prior=old.native(a.old);cs=[old.oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)]
    oldtotal=unrep=0;prior_common=0;validc=0;newtotal=reserved=0;d=hashlib.sha256()
    for raw in old.cases():
        oldtotal+=1
        row=pack(raw)
        if row is None:
            buf=C.create_string_buffer(raw);assert prior(buf,len(raw))==old.model(raw)[1]==MASK;unrep+=1
    valid_pairs=[]
    with a.corpus.open("wb") as file:
        for row in cases():
            raw=unpack(row);want=model(row);got=f(*row);assert got==want,(row,want,got)
            if raw is not None:
                buf=C.create_string_buffer(raw);assert prior(buf,len(raw))==want;prior_common+=1
                if old.model(raw)[0]:
                    scale=struct.unpack_from("<Q",raw,80)[0];assert cs[scale](buf,len(raw))==want;validc+=1
                    valid_pairs.append((row,buf,want))
            else:reserved+=1
            newtotal+=1;record=struct.pack("<5Q",*row,want);file.write(record);d.update(record)
    times={"old_readbuf":[],"packed":[]};expected=sum(x[2] for x in valid_pairs)
    for i in range(6):
        for label in (("old_readbuf","packed") if i%2==0 else ("packed","old_readbuf")):
            t=time.perf_counter_ns()
            if label=="packed":total=sum(f(*row) for row,buf,want in valid_pairs)
            else:total=sum(prior(buf,88) for row,buf,want in valid_pairs)
            times[label].append((time.perf_counter_ns()-t)/1e6);assert total==expected
    a.output.write_text(json.dumps(dict(old_full_corpus_rows=oldtotal,old_only_unrepresentable_actual_refusals=unrep,actual_new_packed_calls=newtotal,actual_old_new_common=prior_common,actual_original_c_calls=validc,actual_reserved_adapter_refusals=reserved,sha256=d.hexdigest(),timing=dict(prepacked_rows=len(valid_pairs),ab_ba_ms=times,median_ms={k:statistics.median(v) for k,v in times.items()},scope="host direct prepacked inputs; packing costs excluded; not kernel throughput")),sort_keys=True)+"\n")
if __name__=="__main__":main()
