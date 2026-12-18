import io, json, struct, hashlib, stat, zipfile
from pathlib import Path, PurePosixPath
PATH = Path("/tmp/heptakernel-8180-boot101-elf32-data-review-01/original-artifact.zip")
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(ok,message):
    if not ok: raise ValueError(message)
raw=PATH.read_bytes()
need(ident(raw)=={"bytes":6052767,"sha256":"6ce31dd16521dbee493201c53a98a40221391105ca3de599b076f546d0b4f1bc","git_blob":"e9f5684f6b5dc3147995ccf4bdc47f6d86e3a163"},"whole original ZIP")
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    rows=[]; files={}
    for member in z.infolist():
        name=member.filename
        need(not member.is_dir(),"regular files only")
        p=PurePosixPath(name)
        need(not p.is_absolute() and all(x not in ("",".","..") for x in p.parts) and str(p)==name and "\\" not in name,"canonical member")
        need(name not in files and not (member.flag_bits&1),"unique unencrypted member")
        mode=member.external_attr>>16
        need(not stat.S_ISLNK(mode),"no symlink")
        data=z.read(member)
        need(len(data)==member.file_size,"full CRC checked member")
        files[name]=data; rows.append({"path":name,"mode":mode,"compressed_bytes":member.compress_size,"crc32":member.CRC,**ident(data)})
    selected={}
    for suffix in ("run/products/guest.elf","run/products/guest32.elf"):
        names=[name for name in files if name.endswith(suffix)]
        need(len(names)==1,"one complete image")
        selected[suffix]=(names[0],files[names[0]])
def symbols(raw):
    need(raw[:4]==b"\x7fELF" and raw[5:7]==b"\x01\x01","little endian ELF")
    bits=raw[4]
    if bits==2:
        header=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
        offset,stride,count=header[6],header[11],header[12]
        need(stride==64,"ELF64 section stride")
        sections=[struct.unpack_from("<IIQQQQIIQQ",raw,offset+i*stride) for i in range(count)]
        symbol_stride=24
    elif bits==1:
        header=struct.unpack_from("<16sHHIIIIIHHHHHH",raw)
        offset,stride,count=header[6],header[11],header[12]
        need(stride==40,"ELF32 section stride")
        sections=[struct.unpack_from("<10I",raw,offset+i*stride) for i in range(count)]
        symbol_stride=16
    else: raise ValueError("ELF class")
    need(offset+stride*count<=len(raw),"complete section table")
    tables=[s for s in sections if s[1]==2]
    need(len(tables)==1,"one full SYMTAB")
    table=tables[0]
    need(table[9]==symbol_stride and table[5]%symbol_stride==0 and table[6]<len(sections),"symtab shape")
    strings=sections[table[6]]
    need(strings[1]==3 and strings[4]+strings[5]<=len(raw),"string table")
    names=raw[strings[4]:strings[4]+strings[5]]
    need(table[4]+table[5]<=len(raw),"whole symbol table")
    result={}
    for at in range(table[4],table[4]+table[5],symbol_stride):
        if bits==2:
            name,info,other,section,value,size=struct.unpack_from("<IBBHQQ",raw,at)
        else:
            name,value,size,info,other,section=struct.unpack_from("<IIIBBH",raw,at)
        need(name<len(names),"symbol string offset")
        end=names.find(b"\0",name);need(end>=name,"symbol terminator")
        label=names[name:end].decode("ascii")
        if label:
            need(label not in result,"no duplicate named symbol")
            result[label]={"name":label,"info":info,"other":other,"section":section,"value":value,"size":size}
    return result
a_name,a_raw=selected["run/products/guest.elf"];b_name,b_raw=selected["run/products/guest32.elf"]
a,b=symbols(a_raw),symbols(b_raw)
need(set(a)==set(b),"whole named symbol set")
diff=[{"name":name,"ELF64":a[name],"ELF32":b[name]} for name in sorted(a) if a[name]!=b[name]]
need(len(a)==611 and len(diff)==1 and diff[0]["name"]=="HIGH_ALIAS","exact original difference set")
need(a["HIGH_ALIAS"]=={"name":"HIGH_ALIAS","info":0,"other":0,"section":65521,"value":0xffff800000000000,"size":0},"original source-fixed absolute")
need(b["HIGH_ALIAS"]==dict(a["HIGH_ALIAS"],value=0),"ELF32 exact low32 constant")
review=Path("/tmp/heptakernel-8180-boot101-elf32-data-review-01/review-03/report.json").read_bytes()
report={"schema":"heptakernel.boot101-elf32-independent-saved-symbol-review.v1","status":"SAVED_COMPLETE_SYMBOL_DIFFERENCE_CONFIRMED",
        "artifact":ident(raw),"member_count":len(rows),"member_payload_bytes":sum(x["bytes"] for x in rows),
        "members":rows,"image64":{"path":a_name,**ident(a_raw)},"image32":{"path":b_name,**ident(b_raw)},
        "named_symbols":len(a),"whole_named_symbol_sets_equal":True,"differences":diff,
        "all_other_symbol_fields_equal":True,"saved_runtime_regression":ident(review),
        "subject_commands":0,"candidate_functions_called":0}
print(json.dumps({"independent":report,"saved_runtime_report":review.decode()},separators=(",",":")))
