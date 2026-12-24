#!/usr/bin/env python3
"""Pure signed day ordinal to copied date field; independent civil calendar model."""
import argparse,ctypes as C,hashlib,json,random,struct,datetime
from pathlib import Path
NAME="native_linux_calendar_day_copied_value_v1"
MASK=(1<<64)-1;LIMIT=106751991167300
def native(path):
    lib=C.CDLL(str(path));f=getattr(lib,NAME);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;return f
def signed(raw):return raw if raw<1<<63 else raw-(1<<64)
def leap(y):return y%4==0 and (y%100!=0 or y%400==0)
def civil(d):
    # March-based Gregorian cycle deconstruction using exact Euclidean division,
    # independent from the original affine multiply/shift algorithm.
    z=d+719468;era,doe=divmod(z,146097)
    yoe=(doe-doe//1460+doe//36524-doe//146096)//365
    y=yoe+era*400
    marchday=doe-(365*yoe+yoe//4-yoe//100)
    mp=(5*marchday+2)//153
    md=marchday-(153*mp+2)//5+1
    m=mp+3 if mp<10 else mp-9;y+=m<=2
    lengths=(31,28+leap(y),31,30,31,30,31,31,30,31,30,31)
    yd=sum(lengths[:m-1])+md-1
    return (y-1900,m-1,md,yd)
def model(raw,mode):
    d=signed(raw)
    if abs(d)>LIMIT or mode>4:return 0
    if mode==0:return 1
    return civil(d)[mode-1]&MASK
def cases():
    rng=random.Random(20261224)
    e={0,1,-1,LIMIT,-LIMIT,LIMIT-1,-LIMIT+1,719468,-719468}
    e|=set(range(-366,367));e|={x+k for x in range(-100*146097,100*146097,146097) for k in (-1,0,1,365,366,1460,1461,36524,36525,146096)}
    for y in (1,4,100,400,1582,1600,1700,1800,1900,1969,1970,1999,2000,2001,2100,2400,9999):
        for m in range(1,13):
            d=(datetime.date(y,m,1)-datetime.date(1970,1,1)).days;e|={d-1,d,d+1}
    e|={rng.randint(-LIMIT,LIMIT) for _ in range(1200)}
    for d in sorted(e):
        for mode in range(5):yield d&MASK,mode
    for d in (LIMIT+1,-LIMIT-1,1<<63,(1<<63)-1):
        for mode in range(5):yield d&MASK,mode
    for mode in (5,6,MASK):
        for d in (0,1,-1,LIMIT,-LIMIT):yield d&MASK,mode
def main():
    p=argparse.ArgumentParser()
    for opt in ("native","original","output","corpus"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();f=native(a.native);lib=C.CDLL(str(a.original));c=lib.original_day;c.argtypes=[C.c_uint64]*2;c.restype=C.c_uint64
    total=orig=valid=bad=stdlib=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for raw,mode in cases():
            want=model(raw,mode);got=f(raw,mode);assert got==want,(raw,mode,want,got)
            d=signed(raw);total+=1
            if abs(d)>LIMIT or mode>4:bad+=1
            elif mode==0:valid+=1
            else:
                assert c(raw,mode)==want,(raw,mode,want,c(raw,mode));orig+=1
                if -719162<=d<=2932896:
                    x=datetime.date(1970,1,1)+datetime.timedelta(days=d);p=(x.year-1900,x.month-1,x.day,(x-datetime.date(x.year,1,1)).days)
                    assert p[mode-1]&MASK==want;stdlib+=1
            b=struct.pack("<3Q",raw,mode,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,original_c_calls=orig,validity_only=valid,adapter_refusals=bad,stdlib_date_checks=stdlib,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
