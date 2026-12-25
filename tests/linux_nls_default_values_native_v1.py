#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary fixed default NLS table values, not load/register/callback APIs."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_utf_scalar_native_v1 as scalar
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,re,json,struct,hashlib,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_nls_default_values_v1.hepta"
EINVAL=(-22)&MASK;ENAMETOOLONG=(-36)&MASK
OPS=("uni2char","char2uni","tolower","toupper","strnicmp","nullsize")
def cbuild(d):
    raw=locked(scalar.BASE/"fs/nls/nls_base.c",*scalar.LOCK["fs/nls/nls_base.c"]);head=locked(scalar.BASE/"include/linux/nls.h",*scalar.LOCK["include/linux/nls.h"])
    body=raw[raw.index("static const wchar_t charset2uni[256]"):raw.index("/* Returns a simple default translation table */")]
    st=re.search(r"^struct nls_table \{.*?\};",head,re.M|re.S).group()
    inline=head[head.index("static inline unsigned char nls_tolower("):head.index("#define MODULE_ALIAS_NLS(")]
    c=d/"original.c";c.write_text('''#include <stdint.h>
#include <errno.h>
_Static_assert(EINVAL==22 && ENAMETOOLONG==36,"x86 errno");
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+st+"\n"+body+"\n"+inline+'''
int wrapped_uni2char(wchar_t u,unsigned char *out,int n){return default_table.uni2char(u,out,n);}
int wrapped_char2uni(const unsigned char *s,int n,wchar_t *out){return default_table.char2uni(s,n,out);}
unsigned char wrapped_tolower(unsigned char c){return nls_tolower(&default_table,c);}
unsigned char wrapped_toupper(unsigned char c){return nls_toupper(&default_table,c);}
int wrapped_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&default_table,a,b,n);}
int wrapped_nullsize(void){return nls_nullsize(&default_table);}
''')
    refs=[];reports=[]
    for opt in ("-O0","-O2","-O3"):
        so=d/(opt[2:]+".so");run("cc","-shared","-fPIC",opt,str(c),"-o",str(so));lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"wrapped_"+op);f.argtypes=[C.c_uint16,P,C.c_int] if op=="uni2char" else [P,C.c_int,P] if op=="char2uni" else [C.c_ubyte] if op in ("tolower","toupper") else [P,P,C.c_int] if op=="strnicmp" else []
            f.restype=C.c_ubyte if op in ("tolower","toupper") else C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,sha256=sha(so.read_bytes())))
    # Independent source-table enumeration validates the optimized identity
    # and ASCII range formulas across entire original default table.
    table={}
    for n in ("charset2uni","page00","charset2lower","charset2upper"):
        m=re.search(r"\b"+n+r"\[256\]\s*=\s*\{(.*?)\};",raw,re.S).group(1);m=re.sub(r"/\*.*?\*/","",m,flags=re.S);table[n]=[int(x,16) for x in re.findall(r"0x[0-9a-fA-F]+",m)]
        assert len(table[n])==256
    assert table["charset2uni"]==table["page00"]==list(range(256))
    assert table["charset2lower"]==list(bytes(range(256)).lower()) and table["charset2upper"]==list(bytes(range(256)).upper())
    return refs,reports,sha(c.read_bytes()),{n:sha(bytes(v)) for n,v in table.items()}
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();pin=json.loads((ROOT/"compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json").read_text())["native_modules"][0]
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=unaligned.SRC.read_bytes())]
    needle=b'first:u64 = const() {"value":65}';assert src.count(needle)==1
    f,r=build_graph(comp,rows,d,26,1,{SRC.stem:src.replace(needle,b'first:u64 = const() {"value":66}')} if wrong else None)
    return {op:f["native_linux_nls_default_"+op+"_v1"] for op in OPS},r
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    counts={op:0 for op in OPS};stream=hashlib.sha256();nulwrite=0;noaccess=0;invalid=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha,tablehashes=cbuild(cd);f,hreport=hbuild(comp,gd)
        def note(op,rc,data=b""):
            counts[op]+=1;stream.update(op.encode()+b"\0"+struct.pack("<Q",rc&MASK)+data)
        def unirow(code,bound):
            nonlocal noaccess
            u=code&0xffff;n=C.c_int(bound&0xffffffff).value;rc=ENAMETOOLONG if n<=0 else 1 if 1<=u<=255 else EINVAL
            b=WriteGuard(b"\x91"*2,True);ptr=b.pointer if rc==1 else b.base
            try:
                got=f["uni2char"](ptr,2,code&MASK,bound&MASK);assert got==rc
                expected=bytes([u])+b"\x91" if rc==1 else b.data;b.check(expected)
                for r in refs:
                    z=WriteGuard(b"\x91"*2,True)
                    try:assert (r["uni2char"](u,z.pointer if rc==1 else z.base,n)&MASK)==rc;z.check(expected)
                    finally:z.close()
                note("uni2char",got,expected);noaccess+=rc!=1
            finally:b.close()
        for u in range(65536):unirow(u,1)
        for u in (0,1,255,256,0xffff,0x100000001,0xffffffffffffffff):
            for bound in (-2147483648,-1,0,1,2,0x100000000):unirow(u,bound)
        for x in range(256):
            for bound in (-2147483648,-1,0,1,2,0x100000000):
                g=Guard(bytes([x]),True);b=WriteGuard(b"\x91"*4,True)
                try:
                    want=1 if x else EINVAL;got=f["char2uni"](g.pointer,1,b.pointer,4,bound&MASK);assert got==want;expected=struct.pack("<H",x)+b"\x91"*2;b.check(expected)
                    for r in refs:
                        z=WriteGuard(b"\x91"*4,True)
                        try:assert (r["char2uni"](g.pointer,C.c_int(bound&0xffffffff).value,z.pointer)&MASK)==want;z.check(expected)
                        finally:z.close()
                    note("char2uni",got,expected);nulwrite+=x==0
                finally:g.close();b.close()
            for raw in (x,x|0xff00,x|0xffffffffffffff00):
                for op,model in (("tolower",bytes([x]).lower()[0]),("toupper",bytes([x]).upper()[0])):
                    got=f[op](raw);assert got==model and all(r[op](x)==model for r in refs);note(op,got)
        def cmprow(a,b,n):
            nonlocal noaccess
            wanted=any(bytes([x]).lower()!=bytes([y]).lower() for x,y in zip(a[:n],b[:n]));g=Guard(a,True);h=Guard(b,True)
            try:
                gp=g.pointer if n else g.base;hp=h.pointer if n else h.base
                got=f["strnicmp"](gp,len(a),hp,len(b),n);assert got==wanted
                for r in refs:assert r["strnicmp"](gp,hp,n)==wanted
                note("strnicmp",got);noaccess+=not n
            finally:g.close();h.close()
        for x in range(256):
            for y in range(256):cmprow(bytes([x]),bytes([y]),1)
        rng=random.Random(24122502)
        for i in range(2000):
            n=rng.randrange(65);a=rng.randbytes(n);b=a.upper() if i%2 else rng.randbytes(n);cmprow(a,b,n)
        cmprow(b"\0A",b"\0a",2);cmprow(b"\0A",b"\0z",2);cmprow(b"A",b"z",65536);cmprow(b"",b"",0)
        got=f["nullsize"]();assert got==1 and all(r["nullsize"]()==1 for r in refs);note("nullsize",got)
        dead=Guard(b"",True);b=WriteGuard(b"\x91"*2,True);g=Guard(b"A",True)
        try:
            assert f["uni2char"](dead.base,0,1,1)==INVALID;invalid+=1
            assert f["char2uni"](dead.base,0,b.pointer,2,0)==INVALID;b.check(b.data);invalid+=1
            assert f["char2uni"](g.pointer,1,b.pointer,1,0)==INVALID;b.check(b.data);invalid+=1
            assert f["strnicmp"](dead.base,0,dead.base,0,MASK)==INVALID;invalid+=1
            assert f["strnicmp"](g.pointer,1,g.pointer,1,2)==INVALID;invalid+=1
        finally:dead.close();b.close();g.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,True);g=Guard(b"A",True);h=Guard(b"a",True)
        try:assert mf["tolower"](65)==65 and mf["strnicmp"](g.pointer,1,h.pointer,1,1)==1
        finally:g.close();h.close()
        assert hreport["modules"][1]["object_sha256"]==mreport["modules"][1]["object_sha256"]
    report={"status":"PASS","scope":"ordinary fixed default NLS byte table; no actual registry/filesystem or arbitrary callback/table","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"original_fixed_table_sha256":tablehashes,"valid_rows_by_profile":counts,"original_c_comparisons":3*sum(counts.values()),"original_zero_char_written_before_EINVAL":nulwrite,"original_noaccess_rows":noaccess,"adapter_no_write_or_invalid_bound_refusals":invalid,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_ascii_lower_negative":{"linked_sha256":mreport["linked_sha256"],"shared_provider_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows_by_profile","original_c_comparisons","original_zero_char_written_before_EINVAL","original_noaccess_rows")}))
if __name__=="__main__":main()
