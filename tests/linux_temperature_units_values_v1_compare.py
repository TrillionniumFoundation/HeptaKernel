#!/usr/bin/env python3
"""Ordinary temperature units, copied signed LP64 values only."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
VALID="native_linux_temperature_valid_v1";VALUE="native_linux_temperature_value_v1";MASK=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n in (VALID,VALUE):
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint,C.c_int64,C.c_int64];f.restype=C.c_int64;return f
def signed(x):return x if x<=MAX else x-(1<<64)
def checked(x):
    if not MIN<=x<=MAX:raise OverflowError
    return x
def round_c(x,d):
    n=checked(x+d//2 if x>0 else x-d//2)
    return n//d if n>=0 else -( (-n)//d )
def model(row):
    op,t,o=row;t=signed(t);o=signed(o)
    try:
        if op==0:v=checked(t-273150)
        elif op==1:v=checked(t+273150)
        elif op==2:v=checked(checked(t*1000)-273150)
        elif op==3:v=round_c(checked(t+273150),1000)
        elif op==4:v=round_c(checked(checked(t*100)-273150),1000)
        elif op==5:v=round_c(checked(checked(t*1000)+273150),100)
        elif op==6:v=checked(checked(t*100)-o)
        elif op==7:v=checked(checked(t*100)-273150)
        elif op==8:v=round_c(checked(t+273150),100)
        elif op==9:v=checked(t-273)
        elif op==10:v=checked(t+273)
        else:return False,0
        return True,v&MASK
    except OverflowError:return False,0
def cases():
    values={MIN,MAX,0,1,-1,-273150,273150,-273,273}
    for base in (MIN,MAX,MIN+273150,MAX-273150,MIN+273,MAX-273,MIN+273150+500,MAX-273150-500,MAX-273150-50):
        for scale in (1,100,1000):
            for d in range(-3,4):
                v=base//scale+d
                if MIN<=v<=MAX:values.add(v)
    for v in range(-1000,1001,17):values.add(v)
    for op in range(11):
        for t in sorted(values):
            if op==6:
                for o in (MIN,MAX,-273150,-1,0,1,273150):yield op,t&MASK,o&MASK
            else:yield op,t&MASK,0
    for op in (11,12,MASK):yield op,0,0
    rng=random.Random(20261224)
    for op in range(11):
        for i in range(2500):
            t=rng.randrange(MIN,MAX+1) if i%2 else rng.randrange(-10**9,10**9)
            o=rng.randrange(MIN,MAX+1) if i%2 else rng.randrange(-10**9,10**9)
            yield op,t&MASK,o&MASK
    for _ in range(3000):
        t=rng.randrange(MIN//100+1,MAX//100+1);p=t*100
        for o in (p-MIN-1,p-MIN,p-MIN+1,p-MAX-1,p-MAX,p-MAX+1):
            if MIN<=o<=MAX:yield 6,t&MASK,o&MASK
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);count=orig=refusal=0;byop={i:[0,0] for i in range(11)};h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            valid,want=model(row);v=n[0](*row);got=n[1](*row);assert v==int(valid) and got==want,(row,v,got,valid,want)
            op,t,o=row
            if valid:assert c(op,signed(t),signed(o))&MASK==want;orig+=1
            else:refusal+=1
            if op<11:byop[op][0 if valid else 1]+=1
            count+=1;b=struct.pack("<5Q",*row,int(valid),want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=2*count,actual_native_rows=count,actual_original_calls=orig,adapter_refusal_rows=refusal,by_op_defined_undefined=byop,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
