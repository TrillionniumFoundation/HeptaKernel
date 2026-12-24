#!/usr/bin/env python3
"""Copied complete calendar fields, original C and distinct date/subday providers."""
import argparse,ctypes as C,hashlib,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_calendar_day_values_v1_compare as date
import linux_calendar_subday_values_v1_compare as sub
MASK=(1<<64)-1;NAME="native_linux_calendar_copied_route_v1"
def bind(lib,name,n):
    f=getattr(lib,name);f.argtypes=[C.c_uint64]*n;f.restype=C.c_uint64;return f
def native(path):
    lib=C.CDLL(str(path));return bind(lib,NAME,3)
def model(r,o,m):
    if m>8:return 0
    if m==0:return 1
    if m>=5:return sub.model(r,o,m-3)
    d=sub.sign(sub.model(r,o,1),64)
    return date.civil(d)[m-1]&MASK
def cases():
    for r,o,m in sub.cases():
        if m==0:
            for i in range(9):yield r,o,i
    for m in (9,10,MASK):
        for r,o in ((0,0),(MASK,MASK),(1<<63,1<<31)):yield r,o,m
def main():
    p=argparse.ArgumentParser()
    for opt in ("native","original","output","corpus"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();lib=C.CDLL(str(a.native));f=bind(lib,NAME,3);day1=bind(lib,date.NAME,2);day2=bind(lib,"native_linux_calendar_day_copied_value_v2",2);sd=bind(lib,sub.NAME,3);c=bind(C.CDLL(str(a.original)),"original_calendar",3)
    total=orig=valid=bad=overlap=wide=components=0;h=hashlib.sha256()
    assert day2((-106751991192156)&MASK,0)==1 and day2(106751991192155,0)==1
    assert day2((-106751991192157)&MASK,0)==0 and day2(106751991192156,0)==0
    with a.corpus.open("wb") as out:
        for r,o,m in cases():
            want=model(r,o,m);got=f(r,o,m);assert got==want,(r,o,m,want,got)
            total+=1
            if m>8:bad+=1
            elif m==0:valid+=1
            else:
                assert c(r,o,m)==want,(r,o,m,want,c(r,o,m));orig+=1
                if m<=4:
                    d=sd(r,o,1);assert d==sub.model(r,o,1);assert day2(d,m)==want;components+=2
                    if abs(sub.sign(d,64))<=date.LIMIT:assert day1(d,m)==want;overlap+=1
                    else:assert day1(d,0)==0;wide+=1
                else:assert sd(r,o,m-3)==want;components+=1
            b=struct.pack("<4Q",r,o,m,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_route_calls=total,original_c_calls=orig,validity_only=valid,adapter_refusals=bad,component_value_calls=components,old_date_overlap_calls=overlap,expanded_date_field_calls=wide,new_date_bound_checks=4,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
