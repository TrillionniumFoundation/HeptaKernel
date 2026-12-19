from pathlib import Path
import hashlib,json,os,re,stat,struct
def read(path,size,sha,blob):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        assert stat.S_ISREG(a.st_mode) and a.st_size==size
        raw=b""
        while len(raw)<=size:
            block=os.read(fd,min(65536,size+1-len(raw)))
            if not block:break
            raw+=block
        b=os.fstat(fd)
        assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
        ident={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
        assert ident=={"bytes":size,"sha256":sha,"git_blob":blob}
        return raw,ident
    finally:os.close(fd)
obj,oid=read("/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/output-1",73120,"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469","ee8035b0ebab314f02a2bfa7f262f80721dd24bd")
dis,did=read("/tmp/heptakernel-8180-ready-static-data-k-02/data-01/disassembly.stdout",656037,"d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4","7ff647b8a6260fb63f47725ada246aca29d72e99")
src,sid=read("/tmp/heptakernel-8180-next-nine-compile-01/pairs/stack_bounded_dispatch/input.hepta",85613,"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5","d4de068775008199b30699cd89f756220d5b8f6a")
assert obj[:7]==b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH",obj,16)==(1,62)
shoff=struct.unpack_from("<Q",obj,40)[0]
shentsize,shnum,shstr=struct.unpack_from("<HHH",obj,58)
assert shentsize==64 and shnum==7 and shstr<shnum and shoff+shnum*64==len(obj)
sections=[struct.unpack_from("<IIQQQQIIQQ",obj,shoff+i*64) for i in range(shnum)]
namesec=sections[shstr]; names=obj[namesec[4]:namesec[4]+namesec[5]]
named=[]
for i,s in enumerate(sections):
    end=names.find(b"\0",s[0]); assert end>=s[0]
    name=names[s[0]:end].decode("ascii")
    named.append((name,s))
textrows=[s for name,s in named if name==".text"]
assert len(textrows)==1
s=textrows[0]
assert s[1]==1 and s[2]==6 and s[4]==64 and s[5]==72470
text=obj[s[4]:s[4]+s[5]]
chunk=text[70373:72371]
assert len(chunk)==1998 and hashlib.sha1(b"blob 1998\0"+chunk).hexdigest()=="9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"
rows=[]
for line in dis.decode("ascii").splitlines():
    m=re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)$",line)
    if not m:continue
    at=int(m[1],16)
    if 70373<=at<72371:
        raw=bytes.fromhex(m[2]);assert text[at:at+len(raw)]==raw
        rows.append({"text_offset":at,"raw_hex":raw.hex(),"bytes":len(raw),"disassembly":m[3],"original_line":line})
assert len(rows)==328 and rows[0]["text_offset"]==70373
cursor=70373
for row in rows:
    assert row["text_offset"]==cursor
    cursor+=row["bytes"]
assert cursor==72371
source=src.decode("ascii")
pairs={}
for name in ("f38","f39"):
    start=source.index("fn "+name+"(")
    end=source.index("\nend\n",start)+5
    pairs[name]=source[start:end]
hist={}
for row in rows:
    key=row["disassembly"].split()[0]
    hist[key]=hist.get(key,0)+1
result={"inputs":{"object":oid,"disassembly":did,"source":sid},"section":{"file_offset":64,"bytes":72470,"sha256":hashlib.sha256(text).hexdigest()},"range":{"text_start":70373,"text_end":72371,"function_boundary":71924,"bytes":1998,"sha256":hashlib.sha256(chunk).hexdigest(),"git_blob":"9dd92c21f4cf0c11ec2b83274b4789dd39b533d6","raw_hex":chunk.hex()},"rows":rows,"mnemonics":hist,"HIA_functions":pairs,"scope":"Whole data reads and raw-byte/text inventory only; no instruction decoder, CPU emulator, model, compiler or target executed."}
print(json.dumps(result,sort_keys=True))
