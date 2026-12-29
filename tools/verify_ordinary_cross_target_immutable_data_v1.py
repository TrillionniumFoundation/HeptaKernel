#!/usr/bin/env python3
"""Real foreign C / assembler ET_REL objects, not HIA data emission."""
import argparse,hashlib,json,random,shutil,struct,subprocess
from pathlib import Path
QEMU_PIN="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
ROOT_PATTERNS=["5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1",
 "3d6876a0146de8576eb2395a858de1213d1b92c65b779df3a331cfd5a4584546",
 "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880",
 "10b7e11f9231ba6bdc9178dec1583a58aee60b3adcd8ebd44117fecf3d412d5f"]
SYM="__ordinary_rodata"
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(p):return {"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size}
def run(args):
    a=[str(x) for x in args];r=subprocess.run(a,capture_output=True)
    if r.returncode:raise RuntimeError((a,r.returncode,r.stderr.decode(errors="replace")))
    return r.stdout
def cstr(b,n):return b[n:b.index(0,n)].decode("ascii")
def inspect(p,expected,word):
    b=p.read_bytes();assert b[:4]==b"\x7fELF" and b[4]==(1 if word==32 else 2) and b[5]==1
    fmt="<HHIIIIIHHHHHH" if word==32 else "<HHIQQQIHHHHHH"
    e=struct.unpack_from(fmt,b,16)
    typ,mach,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstr=e
    assert typ==1 and mach==(3 if word==32 else 62) and version==1 and entry==0 and phnum==0
    assert ehsize==(52 if word==32 else 64) and shentsize==(40 if word==32 else 64)
    sfmt="<IIIIIIIIII" if word==32 else "<IIQQQQIIQQ"
    sections=[struct.unpack_from(sfmt,b,shoff+i*shentsize) for i in range(shnum)]
    def body(s):return b[s[4]:s[4]+s[5]]
    shstrtab=body(sections[shstr]); names=[cstr(shstrtab,s[0]) for s in sections]
    rindex=names.index(".rodata");rodata=sections[rindex]
    assert rodata[1]==1 and rodata[2]==2 and rodata[8]==16 and body(rodata)==expected
    candidates=[s for s in sections if s[1]==2];assert len(candidates)==1
    sy=candidates[0];assert sy[9]==(16 if word==32 else 24)
    strtab=body(sections[sy[6]]);symbols=[]
    for i in range(0,sy[5],sy[9]):
        if word==32:
            name,value,size,info,other,ndx=struct.unpack_from("<IIIBBH",body(sy),i)
        else:
            name,info,other,ndx,value,size=struct.unpack_from("<IBBHQQ",body(sy),i)
        if cstr(strtab,name)==SYM: symbols.append((value,size,info,other,ndx))
    assert symbols==[(0,256,0x11,0,rindex)]
    return {"elf_class":word,"machine":mach,"byte_order":"little","object_type":"ET_REL",
      "elf_header_bytes":ehsize,"section_header_bytes":shentsize,"symbol_entry_bytes":sy[9],
      "section_index":rindex,"section_flags":rodata[2],"section_alignment":rodata[8],
      "section_size":rodata[5],"symbol":{"name":SYM,"binding":"GLOBAL","type":"OBJECT","visibility":"DEFAULT","offset":0,"size":256},
      "data_sha256":sha(body(rodata)),"sections":names,"object":ident(p)}
def tool_id(name):
    p=Path(shutil.which(name)).resolve()
    return {"basename":p.name,**ident(p),"version":run([p,"--version"]).decode().splitlines()[0]}
def write_template(path,template,data):
    path.write_text(template.replace("@BYTES@",",".join(str(x) for x in data)))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--fixtures",type=Path,required=True);ap.add_argument("--build",type=Path,required=True)
    ap.add_argument("--qemu-i386",type=Path,required=True);args=ap.parse_args()
    d=args.build.resolve();d.mkdir(parents=True,exist_ok=True);f=args.fixtures.resolve();qemu=args.qemu_i386.resolve()
    assert sha(qemu.read_bytes())==QEMU_PIN
    rng=random.Random(20261224);patterns=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
    assert [sha(x) for x in patterns]==ROOT_PATTERNS
    templates={n:(f/n).read_text() for n in ("provider.c.in","provider.S.in","consumer.c.in")}
    flags=["-ffreestanding","-fno-pic","-fno-pie","-fno-stack-protector","-fno-asynchronous-unwind-tables"]
    start=d/"start32.o";run(["cc","-m32","-c",f/"start32.S","-o",start])
    out=[];checks=[];wrong=[];cross=[]
    for i,data in enumerate(patterns):
        items={}
        for word in [32,64]:
            for kind in ["c","S"]:
                s=d/f"data_{i}_{word}.{kind}";write_template(s,templates[f"provider.{kind}.in"],data)
                objects=[]
                for repeat in [0,1]:
                    o=d/f"data_{i}_{word}_{kind}_{repeat}.o";run(["cc",f"-m{word}","-O2",*flags,"-c",s,"-o",o])
                    m=inspect(o,data,word);objects.append((o,m))
                assert objects[0][1]==objects[1][1]
                items[(word,kind)]=objects[0][0]
                out.append({"pattern":i,"producer":"C" if kind=="c" else "GNU_ASM","cold_objects_equal":True,**objects[0][1]})
        s=d/f"consumer_{i}.c";write_template(s,templates["consumer.c.in"],data)
        for opt in ["O0","O2"]:
            co=d/f"consumer_{i}_{opt}.o";run(["cc","-m32","-"+opt,*flags,"-c",s,"-o",co])
            for kind in ["c","S"]:
                exe=d/f"linked_{i}_{opt}_{kind}";run(["ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,start,co,items[(32,kind)]])
                r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==0 and not r.stdout and not r.stderr
                checks.append({"pattern":i,"optimization":opt,"provider":kind,"bytes_compared":256,"exit":0,"entry_elf":ident(exe)})
            if opt=="O2":
                bad=bytearray(data);bad[137]^=1
                src=d/f"bad_{i}.c";write_template(src,templates["provider.c.in"],bad)
                o=d/f"bad_{i}.o";run(["cc","-m32","-O2",*flags,"-c",src,"-o",o]);inspect(o,bytes(bad),32)
                exe=d/f"bad_{i}_linked";run(["ld","-m","elf_i386","-z","noexecstack","-e","_start","-o",exe,start,co,o])
                r=subprocess.run([str(qemu),str(exe)],capture_output=True);assert r.returncode==2
                wrong.append({"pattern":i,"mutated_byte":137,"actual_exit":2})
                for target,other in [(32,64),(64,32)]:
                    reject=d/f"reject_{i}_{target}.o"
                    r=subprocess.run(["ld","-m","elf_i386" if target==32 else "elf_x86_64","-r","-o",str(reject),str(items[(other,"c")])],capture_output=True)
                    assert r.returncode!=0 and not reject.exists() and b"incompatible" in r.stderr
                    cross.append({"pattern":i,"target_class":target,"input_object_class":other,"exit":r.returncode,"no_output":True})
    print(json.dumps({"schema":"ordinary-cross-target-immutable-data-v1","status":"PASS_FOREIGN_I386_X86_64_NEUTRAL_DATA_OBJECT_REQUIREMENTS_ONLY",
        "scope":"Foreign C and GNU assembler neutral immutable objects only. i386 user-mode numeric C consumer. No HIA object emission, real original Linux symbol/toolchain replacement, or kernel path.",
        "same_root_neutral_pattern_sha256":ROOT_PATTERNS,"compiler":tool_id("cc"),"linker":tool_id("ld"),
        "qemu_i386":ident(qemu),"fixtures":{x.name:ident(x) for x in sorted(f.iterdir())},
        "objects":out,"actual_cold_object_compiles":2*len(out),
        "i386_actual_qemu_consumer_runs":checks,"i386_actual_bytes_compared":sum(x["bytes_compared"] for x in checks),
        "i386_mutated_wrong_data_refusals":wrong,"cross_class_wrong_input_link_refusals":cross,
        "actual_hia_emissions":0,"actual_original_symbol_replacements":0,"actual_linux_replacements":0,
        "actual_compiler_replacements":0},indent=2,sort_keys=True))
if __name__=="__main__":main()
