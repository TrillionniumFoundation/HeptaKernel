#!/usr/bin/env python3
"""Copied signed32 original temperature unit arithmetic."""
import argparse,ctypes as C,hashlib,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import random
MASK=(1<<64)-1;MIN=-(1<<31);MAX=(1<<31)-1
SLUG=["mk_to_mc","mc_to_mk","k_to_mc","mc_to_k","dk_to_c","c_to_dk","dk_to_mc_offset","dk_to_mc","mc_to_dk","k_to_c","c_to_k"]
NAMES=["native_linux_temp_"+n+"_ilp32_v1" for n in SLUG]
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n in NAMES:
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    return fs

def signed(x):return x if x<(1<<63) else x-(1<<64)
def checked(x):
    if not MIN<=x<=MAX:raise OverflowError
    return x
def round_c(x,d):
    n=checked(x+d//2 if x>0 else x-d//2)
    return n//d if n>=0 else -((-n)//d)
def model(row):
    op,t,o=row;t=signed(t);o=signed(o)
    try:
        t=checked(t)
        if op==0:v=checked(t-273150)
        elif op==1:v=checked(t+273150)
        elif op==2:v=checked(checked(t*1000)-273150)
        elif op==3:v=round_c(checked(t+273150),1000)
        elif op==4:v=round_c(checked(checked(t*100)-273150),1000)
        elif op==5:v=round_c(checked(checked(t*1000)+273150),100)
        elif op==6:v=checked(checked(t*100)-checked(o))
        elif op==7:v=checked(checked(t*100)-273150)
        elif op==8:v=round_c(checked(t+273150),100)
        elif op==9:v=checked(t-273)
        elif op==10:v=checked(t+273)
        else:return False,0
        return True,v&MASK
    except OverflowError:return False,0
def cases():
    edge={MIN,MAX,0,1,-1,-273150,273150,-273,273,MIN-1,MAX+1,-2**63,2**63-1}
    for base in (MIN,MAX,MIN+273150,MAX-273150,MIN+273,MAX-273,MIN+273650,MAX-273650,MIN+273200,MAX-273200):
        for scale in (1,100,1000):
            for d in range(-3,4):edge.add(base//scale+d)
    for v in range(-1000,1001,37):edge.add(v)
    for op in range(11):
        for t in sorted(edge):
            for o in ((MIN,MAX,MIN-1,MAX+1,-273150,-1,0,1,273150) if op==6 else (0,)):
                yield op,t&MASK,o&MASK
    rng=random.Random(20261224)
    for op in range(11):
        for i in range(600):
            t=rng.randrange(MIN,MAX+1) if i%2 else rng.randrange(-10**7,10**7)
            o=rng.randrange(MIN,MAX+1) if i%2 else rng.randrange(-10**7,10**7)
            yield op,t&MASK,o&MASK
    for _ in range(400):
        t=rng.randrange(-21474836,21474837);p=t*100
        for o in (p-MIN-1,p-MIN,p-MIN+1,p-MAX-1,p-MAX,p-MAX+1):
            if MIN<=o<=MAX:yield 6,t&MASK,o&MASK
def lit(x):return "(-2147483647L-1L)" if x==MIN else str(x)+"L"
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);ok=bad=0;byop={i:[0,0] for i in range(11)};h=hashlib.sha256()
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for row in cases():
            op,t,o=row;valid,want=model(row);assert (n[op](t,o,0),n[op](t,o,1))==(int(valid),want),(row,valid,want)
            if valid:
                oo=signed(o) if op==6 else 0
                rows.write(f"{{{op},{lit(signed(t))},{lit(oo)},{lit(signed(want))}}},\n");ok+=1
            else:bad+=1
            byop[op][0 if valid else 1]+=1
            raw=struct.pack("<5Q",op,t,o,int(valid),want);out.write(raw);h.update(raw)
    for f in n:
        for mode in (2,MASK):assert f(0,0,mode)==0
    a.output.write_text(json.dumps(dict(actual_native_calls=2*(ok+bad)+22,native_guarded_rows=ok+bad,original_defined_rows=ok,adapter_refusals=bad,invalid_mode_calls=22,by_op_defined_undefined=byop,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
