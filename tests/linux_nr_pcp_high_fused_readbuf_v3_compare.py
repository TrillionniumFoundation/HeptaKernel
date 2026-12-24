#!/usr/bin/env python3
"""Compare old readbuf, typed packed adapter, fused readbuf and original C."""
import argparse,ctypes as C,hashlib,json,statistics,struct,time
from pathlib import Path
import linux_nr_pcp_high_proposal_v1_compare as old
EX_FUSED="native_linux_nr_pcp_high_fused_readbuf_v3"
EX_ADAPTER="native_linux_nr_pcp_high_packed_adapter_v2"
def bind(path,name):
    f=getattr(C.CDLL(str(path.resolve())),name);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser()
    for n in ("old","adapter","fused","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();fs={"old":old.native(a.old),"adapter":bind(a.adapter,EX_ADAPTER),"fused":bind(a.fused,EX_FUSED)}
    cs=[old.oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];total=original=refused=0;d=hashlib.sha256();valid_rows=[]
    with a.corpus.open("wb") as file:
        for raw in old.cases():
            valid,want,_=old.model(raw);buf=C.create_string_buffer(raw)
            for f in fs.values():assert f(buf,len(raw))==want and buf.raw[:len(raw)]==raw,(raw.hex(),want)
            if valid:
                scale=struct.unpack_from("<Q",raw,80)[0];assert cs[scale](buf,len(raw))==want;original+=1;valid_rows.append((buf,want))
            else:refused+=1
            total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    expected=sum(k[1] for k in valid_rows);timing={}
    for candidate in ("adapter","fused"):
        times={"old":[],candidate:[]}
        for i in range(6):
            for tag in (("old",candidate) if i%2==0 else (candidate,"old")):
                f=fs[tag];t=time.perf_counter_ns();s=sum(f(buf,88) for buf,want in valid_rows);times[tag].append((time.perf_counter_ns()-t)/1e6);assert s==expected
        timing[candidate]=dict(same_input_rows=len(valid_rows),ab_ba_ms=times,median_ms={k:statistics.median(v) for k,v in times.items()},scope="same readbuf host calls including native packing; not kernel throughput")
    a.output.write_text(json.dumps(dict(actual_calls_per_native_arm=total,actual_original_c_calls=original,adapter_refusals=refused,sha256=d.hexdigest(),timing=timing),sort_keys=True)+"\n")
if __name__=="__main__":main()
