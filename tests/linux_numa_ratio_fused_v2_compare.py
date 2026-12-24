#!/usr/bin/env python3
"""Original typed NUMA ratio route and fused copied scalar route."""
import argparse,ctypes as C,hashlib,json,statistics,struct,time
from pathlib import Path
import linux_numa_ratio_proposal_v1_compare as old
EX="native_linux_numa_ratio_fused_v2"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser()
    for n in ("old","native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in (2,3,5,6):p.add_argument("--zone-"+str(i),type=Path,required=True)
    a=p.parse_args();fs={"old":old.native(a.old),"fused":native(a.native)};cs={i:old.oracle(getattr(a,"zone_"+str(i)),i) for i in (2,3,5,6)}
    total=refused=0;profiles={i:0 for i in cs};d=hashlib.sha256();valid_rows=[]
    with a.corpus.open("wb") as file:
        for raw in old.cases():
            valid,want=old.model(raw);buf=C.create_string_buffer(raw)
            for f in fs.values():assert f(buf,len(raw))==want and buf.raw[:len(raw)]==raw
            if valid:
                typ=struct.unpack_from("<Q",raw,8)[0];assert cs[typ](buf,len(raw))==want;profiles[typ]+=1;valid_rows.append((buf,len(raw),want))
            else:refused+=1
            total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    expected=sum(k[2] for k in valid_rows);times={"old":[],"fused":[]}
    for i in range(6):
        for tag in (("old","fused") if i%2==0 else ("fused","old")):
            f=fs[tag];t=time.perf_counter_ns();s=sum(f(buf,n) for buf,n,want in valid_rows);times[tag].append((time.perf_counter_ns()-t)/1e6);assert s==expected
    a.output.write_text(json.dumps(dict(actual_calls_per_native_arm=total,actual_original_c_by_profile=profiles,adapter_refusals=refused,sha256=d.hexdigest(),timing=dict(same_input_rows=len(valid_rows),ab_ba_ms=times,median_ms={k:statistics.median(v) for k,v in times.items()},scope="same readbuf host calls; not kernel throughput")),sort_keys=True)+"\n")
if __name__=="__main__":main()
