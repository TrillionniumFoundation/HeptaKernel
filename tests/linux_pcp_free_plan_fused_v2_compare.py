#!/usr/bin/env python3
"""Original copied PCP free-plan route versus fused count proposal."""
import argparse,ctypes as C,hashlib,json,statistics,struct,time
from pathlib import Path
import linux_pcp_free_plan_route_v1_compare as old
EX="native_linux_pcp_free_plan_fused_v2"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser()
    for n in ("old","native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();fs={"old":old.native(a.old),"fused":native(a.native)};cs=[old.oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)]
    total=original=refused=0;d=hashlib.sha256();valid_rows=[]
    with a.corpus.open("wb") as file:
        for raw,nolock,mode in old.cases():
            valid,want,_=old.model(raw,nolock,mode);buf=C.create_string_buffer(raw)
            for f in fs.values():assert f(buf,len(raw),nolock,mode)==want and buf.raw[:len(raw)]==raw,(raw.hex(),nolock,mode,want)
            if valid:
                scale=struct.unpack_from("<Q",raw,80)[0];idx=scale if scale<=6 else 0;assert cs[idx](buf,len(raw),nolock,mode)==want;original+=1;valid_rows.append((buf,nolock,mode,want))
            else:refused+=1
            total+=1;record=struct.pack("<4Q",len(raw),want,nolock,mode)+raw;file.write(record);d.update(record)
    expected=sum(k[3] for k in valid_rows);times={"old":[],"fused":[]}
    for i in range(6):
        for tag in (("old","fused") if i%2==0 else ("fused","old")):
            f=fs[tag];t=time.perf_counter_ns();s=sum(f(buf,88,nolock,mode) for buf,nolock,mode,want in valid_rows);times[tag].append((time.perf_counter_ns()-t)/1e6);assert s==expected
    a.output.write_text(json.dumps(dict(actual_calls_per_native_arm=total,actual_original_c_calls=original,adapter_refusals=refused,sha256=d.hexdigest(),timing=dict(same_input_rows=len(valid_rows),ab_ba_ms=times,median_ms={k:statistics.median(v) for k,v in times.items()},scope="same readbuf host calls; not kernel throughput")),sort_keys=True)+"\n")
if __name__=="__main__":main()
