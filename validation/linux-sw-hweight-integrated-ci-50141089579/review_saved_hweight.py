#!/usr/bin/env python3
"""Independent read-only qualification of one saved hweight CI artifact.

No source compiler, HIA interpreter, solver, restored binary, native program,
or archived Python module is executed. AST is used only for literal source
identity tables from the separately pinned reviewed collector.
"""
import ast
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import stat
import struct
import sys
import tarfile
import zipfile

resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_FSIZE, (134217728, 134217728))
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
os.umask(0o077)
ROOT = Path(__file__).resolve().parent
PREFIX = "__w/_temp/heptakernel-sw-hweight-integrated-validation/"
RUN = "/" + PREFIX + "run"
REPO = "/__w/HeptaKernel/HeptaKernel"
OUT = ROOT / sys.argv[1]
assert re.fullmatch(r"data-validation-[0-9]+", OUT.name)
OUT.mkdir(mode=0o700)
phase = "original_ZIP"

def need(value, message):
    if not value:
        raise ValueError(message)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def pure(value):
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def safe(name):
    p = PurePosixPath(name)
    need(bool(name) and name != "." and p.as_posix() == name and
         not p.is_absolute() and ".." not in p.parts and
         "\\" not in name and "\0" not in name, "unsafe archive path")
    return p

def save(name, raw):
    p = OUT / safe(name)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with p.open("xb") as stream:
        stream.write(raw)
    p.chmod(0o600)
    need(p.read_bytes() == raw, "inert whole-byte saved data")
    return ident(raw)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def unpack(packed, manifest, max_count=96):
    need(ident(packed) == manifest["archive"], "whole gzip matches its original manifest")
    expected = manifest["members"]
    need(len(expected) <= max_count, "per-layer member bound")
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as stream:
        plain = stream.read(134217729)
        need(len(plain) <= 134217728 and stream.read(1) == b"", "complete gzip CRC/ISIZE and size")
    result, rows, end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as archive:
        for item in archive:
            safe(item.name)
            need(item.isreg() and not item.issym() and not item.islnk() and
                 not item.pax_headers and item.name in expected and item.name not in result,
                 "unique exact regular USTAR member")
            need(plain[item.offset+257:item.offset+263] == b"ustar\0", "original USTAR header")
            need(item.size <= 67108864 and item.mode == expected[item.name]["mode"],
                 "original member bound and mode")
            with archive.extractfile(item) as stream:
                raw = stream.read(67108865)
                need(len(raw) == item.size and not stream.read(1), "whole TAR member")
            need(ident(raw) == pure(expected[item.name]), "full TAR member identity")
            result[item.name] = raw
            rows[item.name] = {**ident(raw), "mode": item.mode}
            end = max(end, item.offset_data + ((item.size+511)//512)*512)
    need(rows == expected and len(plain)%512 == 0 and len(plain)-end >= 1024
         and not any(plain[end:]), "all original members and full USTAR trailer")
    return result, rows

def verify_elf(raw, metadata):
    need(raw[:16] == b"\x7fELF\x02\x01\x01" + b"\0"*9, "ELF64 little endian System V")
    header = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    typ, machine, version, entry, phoff, shoff, flags, ehsize, phentsz, phnum, shentsz, shnum, shstr = header
    need((typ,machine,version,entry,phoff,flags,ehsize,phentsz,phnum,shentsz,shnum,shstr)
         == (1,62,1,0,0,0,64,0,0,64,8,4), "canonical original ELF header")
    need(shoff == len(raw)-512, "complete section-header tail")
    sections = [struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*64) for i in range(shnum)]
    def block(section):
        start,size=section[4],section[5]
        need(start <= len(raw) and size <= len(raw)-start, "section complete within object")
        return raw[start:start+size]
    names=block(sections[shstr])
    def cstr(data,off):
        need(off<len(data) and b"\0" in data[off:], "complete ELF string")
        return data[off:data.index(b"\0",off)].decode("ascii")
    named={cstr(names,s[0]):s for s in sections}
    need(len(named)==shnum and set(named)=={"",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"},
         "canonical exact section set")
    need(named[".rela.text"][5]==0 and all(s[1]!=9 for s in sections), "no external relocation entries")
    need(named[".note.GNU-stack"][2]==0 and named[".note.GNU-stack"][5]==0,
         "non-executable GNU stack")
    need(block(named[".hia.abi"])==metadata, "complete frozen1312 metadata bytes")
    text=block(named[".text"])
    need(named[".text"][4]==64, "original text placement")
    strings=block(named[".strtab"]); symbols=block(named[".symtab"])
    need(len(symbols)%24==0, "whole ELF symbol table")
    exports={}
    for off in range(0,len(symbols),24):
        name,info,other,index,value,size=struct.unpack_from("<IBBHQQ",symbols,off)
        if info>>4:
            n=cstr(strings,name)
            need(info==18 and other==0 and index==1 and n not in exports and value+size<=len(text),
                 "defined complete global function only")
            exports[n]={"offset":value,"bytes":size}
    expected={"__sw_hweight8":{"offset":2337,"bytes":53},
              "__sw_hweight16":{"offset":2390,"bytes":53},
              "__sw_hweight32":{"offset":2443,"bytes":53},
              "__sw_hweight64":{"offset":2496,"bytes":49}}
    need(exports==expected, "four exact native exported wrappers")
    order=["__sw_hweight8","__sw_hweight16","__sw_hweight32","__sw_hweight64"]
    sym_at=(64+len(text)+7)&~7
    strings_exact=b"\0"+b"".join(n.encode()+b"\0" for n in order)
    names_exact=b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
    str_at=sym_at+144; names_at=str_at+len(strings_exact); meta_at=(names_at+len(names_exact)+7)&~7
    expected_sections=[(0,)*10,(1,1,6,0,64,len(text),0,0,16,0),
        (7,2,0,0,sym_at,144,3,2,8,24),(15,3,0,0,str_at,len(strings_exact),0,0,1,0),
        (23,3,0,0,names_at,len(names_exact),0,0,1,0),(33,1,0,0,names_at+len(names_exact),0,0,0,1,0),
        (49,4,0,0,meta_at,0,2,1,8,24),(60,1,0,0,meta_at,1312,0,0,8,0)]
    need(sections==expected_sections and shoff==meta_at+1312 and names==names_exact and strings==strings_exact,
         "all canonical section fields and string tables")
    need(raw[64+len(text):sym_at]==bytes(sym_at-64-len(text)) and
         raw[names_at+len(names_exact):meta_at]==bytes(meta_at-names_at-len(names_exact)),"all original zero padding")
    need(symbols[:48]==bytes(24)+struct.pack("<IBBHQQ",0,3,0,1,0,0),"canonical null and local section symbols")
    offset=1
    for i,name in enumerate(order):
        need(symbols[48+24*i:72+24*i]==struct.pack("<IBBHQQ",offset,18,0,1,exports[name]["offset"],exports[name]["bytes"]),
             "complete canonical exported symbol")
        offset+=len(name)+1
    return {"object":ident(raw),"text":ident(text),"metadata":ident(metadata),"exports":exports,
            "external_relocation_entries":0,"native_subject_executed_by_reader":False}

def native_expected_checksum():
    mask=(1<<64)-1
    digest=1469598103934665603
    count32=count64=0
    def record(value):
        nonlocal digest
        digest=((digest^value)*1099511628211)&mask
    def c32(word):
        nonlocal count32
        word &= 0xffffffff
        result=(word&255).bit_count() | ((word&65535).bit_count()<<8) | (word.bit_count()<<16)
        record(word);record(result);count32+=1
    def c64(word):
        nonlocal count64
        need(0<=word<=mask,"independent uint64 case")
        record(word);record(word.bit_count());count64+=1
    for low in range(65536):
        for upper in (0,0xffff0000,0xaaaa0000,0x55550000,0x80000000,0x12340000):
            c32(low|upper)
        c64((low<<48)|(low<<16)|0x0000ffff00000000)
    for bit in range(64):
        word=1<<bit
        c64(word);c64(mask^word);c32(word);c32(mask^word)
    for word in (0,mask,1,2,3,0xffffffff,0xffffffff00000000,0x100000000,
                 0x8000000000000000,0x7fffffffffffffff,0xaaaaaaaaaaaaaaaa,0x5555555555555555,
                 0x0101010101010101,0x8080808080808080,0x0f0f0f0f0f0f0f0f,0xf0f0f0f0f0f0f0f0):
        c64(word);c32(word);c32(word>>32)
    word=0x8180d1087e74c93b
    for _ in range(100000):
        word^=(word<<13)&mask
        word^=word>>7
        word^=(word<<17)&mask
        c64(word);c32(word);c32(word>>32)
    return {"cases32":count32,"cases64":count64,"hia_calls":3*count32+count64,
            "reference_calls":4*(3*count32+count64),"checksum_hex":format(digest,"016x")}

def solver_data(raw, source):
    tokens=re.findall(r'"[^"\r\n]*"|[()]|[^\s()"]+',raw.decode("ascii"))
    need("".join(tokens).replace(" ","")==re.sub(r"\s+","",raw.decode("ascii")),
         "complete solver token coverage")
    need(len(tokens)<4096,"bounded response tokens")
    pos=0
    def sexpr(depth=0):
        nonlocal pos
        need(depth<=32 and pos<len(tokens),"bounded complete S expression")
        t=tokens[pos];pos+=1
        if t=="(":
            x=[]
            while pos<len(tokens) and tokens[pos]!=")":
                x.append(sexpr(depth+1))
            need(pos<len(tokens),"closed list")
            pos+=1;return x
        need(t!=")","unexpected closing token")
        return t[1:-1] if t.startswith('"') else t
    values=[]
    while pos<len(tokens):values.append(sexpr())
    names=re.findall(r'^\(echo "([^"]+)"\)$',source.decode("ascii"),re.M)
    wanted=["P8_bit_sum","P8_result_bound","P16_bit_sum","P16_result_bound",
            "P32_bit_sum","P32_result_bound","P64_bit_sum","P64_result_bound",
            "P8_high_bits_independent","P16_high_bits_independent","P32_fast_multiplier",
            "P64_fast_multiplier","P64_split_fast","P64_split_slow",
            "N8_wrong_result_mask","N16_wrong_result_mask","N64_wrong_truncation","N32_wrong_multiplier"]
    need(names==wanted,"exact18 original query order")
    witnesses=[
      [("x32",255),("(hia8 x32)",8),("(bvand (hia8 x32) (_ bv7 32))",0),("(bits8 x32)",8)],
      [("x32",65535),("(hia16 x32)",16),("(bvand (hia16 x32) (_ bv15 32))",0),("(bits16 x32)",16)],
      [("x64",4294967296),("((_ zero_extend 32) (hia32 ((_ extract 31 0) x64)))",0),("(bits64 x64)",1)],
      [("x32",2147483648),("(wrong32_multiplier x32)",0),("(bits32 x32)",1)]]
    def canonical(x):return x if isinstance(x,str) else "("+ " ".join(canonical(a) for a in x)+")"
    cursor=0;rows=[]
    for i,name in enumerate(wanted):
        answer="unsat" if i<14 else "sat"
        need(values[cursor:cursor+2]==[name,answer],"strict actual named SMT result")
        cursor+=2;row={"query":name,"result":answer}
        if i>=14:
            pairs_=values[cursor];cursor+=1
            need(len(pairs_)==len(witnesses[i-14]),"all fixed witness terms")
            width=64 if i==16 else 32
            observed=[]
            for pair,(term,expected) in zip(pairs_,witnesses[i-14]):
                need(len(pair)==2 and canonical(pair[0])==term,"exact negative term")
                val=pair[1]
                need(isinstance(val,str) and re.fullmatch("#x[0-9a-f]{"+str(width//4)+"}",val),
                     "original fixed hexadecimal bitvector width")
                need(int(val[2:],16)==expected,"exact wrong-function witness")
                observed.append({"term":term,"width":width,"value_hex":val[2:]})
            row["values"]=observed
        rows.append(row)
    need(cursor==len(values),"no unknown error or extra output")
    return rows

def main():
    global phase
    archive_raw=(ROOT/"original-artifact.zip").read_bytes()
    need(ident(archive_raw)["bytes"]==32487351 and ident(archive_raw)["sha256"]==
         "0780799ccb78ff640b5c230839858ea383c3e7e20b9be6fc05c7aeb8e5eb3f86","official exact originalZIP")
    zipped,modes,crcs={},{},{}
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as z:
        need(len(z.infolist())==243,"exact physical ZIP count")
        for info in z.infolist():
            safe(info.filename)
            need(info.filename.startswith(PREFIX) and info.filename not in zipped and not info.is_dir(),
                 "unique regular original ZIP path")
            mode=info.external_attr>>16
            need(not(info.flag_bits&1) and stat.S_IFMT(mode) in (0,stat.S_IFREG)
                 and info.file_size<=67108864,"unencrypted regular boundedZIP")
            raw=z.read(info)
            need(len(raw)==info.file_size,"whole ZIP CRC and length")
            name=info.filename[len(PREFIX):]
            zipped[name]=raw;modes[name]=stat.S_IMODE(mode);crcs[name]=format(info.CRC,"08x")
    need(len(zipped)==243 and sum(map(len,zipped.values()))==55950738,"actual physicalpayload")
    phase="all9_gzip_TAR_layers_and223_original_members"
    outer=parse(zipped["archive-manifest.json"])
    need(ident(zipped["evidence.tar.gz"])["git_blob"]=="e83dda609d247756c1e2851382954a376df1d64d"
         and ident(zipped["archive-manifest.json"])["git_blob"]=="df6ea7f813b657dd619e6da1c2da9ed95d9992b5",
         "original advertised outer identities")
    packets,outer_rows=unpack(zipped["evidence.tar.gz"],outer)
    need(len(packets)==18,"exact18 outer members")
    for name,raw in packets.items():
        need(raw==zipped["packet/"+name] and modes["packet/"+name]==outer_rows[name]["mode"],
             "outer original ZIP/TAR bytes and modes")
    expected_zip={"archive-manifest.json","evidence.tar.gz"}|{"packet/"+name for name in packets}
    raw_files={};raw_rows={};layers={}
    counts={"inputs":76,"setup":7,"toolchains":49,"objects":42,"environment":4,
            "native":25,"observations":2,"streams":16}
    for group,count in counts.items():
        manifest=parse(packets[group+"/archive-manifest.json"])
        files,rows=unpack(packets[group+"/evidence.tar.gz"],manifest)
        need(len(files)==count,"exact group count")
        for name,raw in files.items():
            key=group+"/"+name
            need(raw==zipped["run/"+key] and modes["run/"+key]==rows[name]["mode"],
                 "whole nested original ZIP/TAR bytes and modes")
            raw_files[key]=raw;raw_rows[key]=rows[name];expected_zip.add("run/"+key)
        layers[group]={"archive":ident(packets[group+"/evidence.tar.gz"]),
                       "manifest":ident(packets[group+"/archive-manifest.json"]),
                       "member_count":count,"payload_bytes":sum(map(len,files.values()))}
    for name in ("report.json","invocations.jsonl"):
        need(packets[name]==zipped["run/"+name] and modes["run/"+name]==outer_rows[name]["mode"],
             "whole original root receipt copy")
        raw_files[name]=packets[name];raw_rows[name]=outer_rows[name];expected_zip.add("run/"+name)
    need(set(zipped)==expected_zip and len(raw_files)==223,"no missing or extra original bytes")
    report=parse(raw_files["report.json"])
    need(report["schema"]=="heptakernel.linux-sw-hweight-integrated-validation-ci.v1" and
         report["status"]=="ORIGINAL_COMPILE_SMT_NATIVE_RESULTS_PREPARED" and
         report["source_commit"]=="caf49417137f9c5559d61d73c8bb74071ea59304" and
         report["CI_run_id"]=="50141089579","original run context")
    need(report["original_artifacts_excluding_parent"]=={k:v for k,v in raw_rows.items() if k!="report.json"},
         "all222 original parent identity/mode bindings")
    phase="all76_reviewed_source_inputs"
    reviewed=(ROOT/"reviewed_collector.py.txt").read_bytes()
    need(ident(reviewed)["git_blob"]=="315f03a21e195a37068e34c516ddaf922032ee82","reviewed collector")
    constants={}
    for node in ast.parse(reviewed).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            try: constants[node.targets[0].id]=ast.literal_eval(node.value)
            except (ValueError,TypeError): pass
    fixed={**constants["FIXED_INPUTS"],**constants["SMT_REVISION_INPUTS"],
           constants["SMT_EQUIVALENCE_REVIEW"]:constants["SMT_EQUIVALENCE_REVIEW_ID"]}
    need(len(fixed)==74,"original67 and7 reviewed revisioninputs")
    source_ids={}
    for name,row in fixed.items():
        actual=ident(raw_files["inputs/"+name]);need(actual==row,"full frozen source "+name)
        source_ids[name]=actual
    for name,sha in [("tools/check_linux_sw_hweight_integrated_ci.py","315f03a21e195a37068e34c516ddaf922032ee82"),
                     (".github/workflows/linux-sw-hweight-integrated.yml","cb3f1342a0cd0be95388dd0508bb49f4ed661d44")]:
        source_ids[name]=ident(raw_files["inputs/"+name])
        need(source_ids[name]["git_blob"]==sha,"frozen own source")
    need(source_ids==report["source_inputs"] and len(source_ids)==76 and
         sum(r["bytes"] for r in source_ids.values())==9730837,"all76 complete original source bytes")
    need(raw_files["inputs/"+constants["ENTRY"]]==reviewed,"whole actual collector unchanged")
    need(raw_files["inputs/"+constants["NUMERIC_READER"]]==(ROOT/"reviewed_numeric_reader.py.txt").read_bytes()
         and ident(raw_files["inputs/"+constants["NUMERIC_READER"]])["git_blob"]==
         "ed725a92b7a06b2044d7220bea002b8a728953d2","original strict numericreader unchanged")
    phase="eight_original_commands_and16_ledger_rows"
    labels=["z3-version","gcc-version","gcc-target","SMT","restore","objects","native-build","native-ABI"]
    ledger=[parse(line) for line in raw_files["invocations.jsonl"].splitlines()]
    need(len(ledger)==16 and len(report["invocations"])==8,"eight original start result pairs")
    commands={}
    for i,label in enumerate(labels):
        start,result=ledger[2*i:2*i+2]
        command={k:v for k,v in start.items() if k not in ("event","process_start_not_yet_observed")}
        need(start["event"]=="start" and result["event"]=="result" and command==result["command"] and
             {k:v for k,v in result.items() if k!="event"}==report["invocations"][i],
             "original complete ledger/report equality")
        need(command["label"]==label and command["ordinal"]==i and
             result["spawn_attempts"]==result["process_starts"]==1 and result["exit_code"]==0 and
             result["cleanup_errors"]==[] and 0<=result["elapsed_seconds"]<=command["timeout_seconds"],
             "single actual successful originalprocess")
        need(command["effective_timeout_seconds"]<=command["timeout_seconds"] and
             command["per_file_bytes"]==67108864 and command["start_new_session"] is True,
             "original subprocesslimits")
        for stream in ("stdout","stderr"):
            need(result[stream]==ident(raw_files["streams/"+label+"."+stream]),"whole originalstream")
        need(command["environment"]=={"LANG":"C","LC_ALL":"C","PATH":"/usr/bin:/bin",
                                    "TMPDIR":RUN+"/scratch","TZ":"UTC"},"original explicit environment")
        commands[label]=result
    measured=parse(raw_files["environment/measured-toolchain.json"])
    expected_argv={
      "z3-version":["/usr/bin/z3","-version"],
      "gcc-version":["/usr/bin/x86_64-linux-gnu-gcc-14","--version"],
      "gcc-target":["/usr/bin/x86_64-linux-gnu-gcc-14","-dumpmachine"],
      "SMT":["/usr/bin/z3","-smt2",RUN+"/inputs/"+constants["SMT_EXECUTION_PATH"]],
      "restore":["/usr/bin/python3","-I","-S","-B",RUN+"/inputs/"+constants["RESTORER"],
                 "--repo",REPO,"--output",RUN+"/toolchains"],
      "objects":["/usr/bin/python3","-I","-S","-B",RUN+"/inputs/"+constants["BOUND_OBSERVER"],
                 "--repo",REPO,"--restored",RUN+"/toolchains","--prerequisites",
                 RUN+"/inputs/"+constants["QUALIFICATIONS"],"--output",RUN+"/objects"],
      "native-build":["/usr/bin/x86_64-linux-gnu-gcc-14",*constants["C_FLAGS"],"-I",
                     RUN+"/native/src/reference/include",RUN+"/native/src/harness.c",
                     *[RUN+"/native/src/reference/"+n+".c" for n in
                       ("linux_slow64","linux_fast64","linux_slow32","linux_fast32")],
                     RUN+"/objects/ordinary/original.o","-o",RUN+"/native/products/hweight-abi"],
      "native-ABI":[RUN+"/native/products/hweight-abi"]}
    for label,argv in expected_argv.items():
        c=commands[label]["command"]
        need(c["argv"]==argv,"exact original argv "+label)
        need(c["cwd"]==(RUN+"/native/products" if label in ("native-build","native-ABI") else REPO),
             "exact original cwd")
        timeout=10 if label in labels[:3] else 120 if label in labels[6:] else 600
        memory=1073741824 if label=="SMT" else 268435456 if label=="native-ABI" else 2147483648
        need(c["timeout_seconds"]==timeout and c["address_space_bytes"]==memory,"exact originalprocesscaps")
    phase="SMT14_UNSAT4_SAT_original_witnesses"
    smt=raw_files["streams/SMT.stdout"]
    need(raw_files["streams/SMT.stderr"]==b"","empty originalSMTstderr")
    solver=solver_data(smt,raw_files["inputs/"+constants["SMT_EXECUTION_PATH"]])
    solver_report=parse(raw_files["observations/SMT-results.json"])
    need(solver_report["queries"]==solver and solver_report["stdout"]==ident(smt) and
         solver_report["unsat"]==14 and solver_report["negative_controls_sat"]==4 and
         solver_report["query_count"]==18,"independent complete solverprotocol")
    need(b"P64_bit_sum\nunknown\n" in raw_files["inputs/"+constants["SMT_ORIGINAL_FAILURE_STDOUT"]],
         "original failed solver input remains unchanged")
    phase="original58c_complete_objects_and_toolchain"
    objects=parse(raw_files["objects/report.json"]);profile=objects["profiles"]["ordinary"]
    original=raw_files["objects/ordinary/original.o"]
    need(objects["status"]=="PASS" and objects["actual_original_compiler_calls"]==2 and
         len(objects["commands"])==2,"original two compile calls")
    need(profile["original_compiler"]==ident(raw_files["objects/ordinary/inputs/original-compiler"])
         and profile["original_compiler"]["git_blob"]=="56a78bd57f33313b8ecbec3a87cf10794940956f",
         "original unchanged58c compiler binary")
    for i,command in enumerate(objects["commands"],1):
        label="ordinary-compile-"+str(i)
        need(command["label"]==label and command["argv"]==[RUN+"/objects/ordinary/inputs/original-compiler"]
             and command["cwd"]==RUN+"/objects/ordinary" and
             command["environment"]=={"LC_ALL":"C","PATH":""} and command["timeout_seconds"]==120 and
             command["started"] is True and command["exit_code"]==0 and 0<=command["seconds"]<=120 and
             command["stdin"]==source_ids[constants["SOURCE_PATH"]],"each exact original compiler command")
        need(raw_files["objects/ordinary/"+label+".stdout"]==original and
             raw_files["objects/ordinary/"+label+".stderr"]==b"","complete equal two originalobjects")
        for stream in ("stdout","stderr"):
            need(command[stream]==ident(raw_files["objects/ordinary/"+label+"."+stream]),"compilerstream identity")
    need(len(profile["original_toolchain_files"])==43,"all43 preserved originaltoolchainfiles")
    for name,row in profile["original_toolchain_files"].items():
        need(ident(raw_files["toolchains/ordinary/"+name])==row,"complete originaltoolchain byteidentity")
    metadata=bytes.fromhex(raw_files["inputs/"+constants["METADATA_HEX_PATH"]].decode().strip())
    need(len(metadata)==1312,"original complete metadata length")
    elf=verify_elf(original,metadata)
    need(elf["object"]==profile["object"]==report["original_compile"]["object"] and
         elf["text"]==profile["canonical_layout"]["text"] and
         elf["metadata"]==profile["canonical_layout"]["metadata"],"object receipts match raw canonical ELF")
    for report_name,field,prefix in [("objects/report.json","artifacts","objects/"),
                                    ("objects/report.json","saved_input_copies","objects/"),
                                    ("toolchains/report.json","artifacts","toolchains/")]:
        for name,row in parse(raw_files[report_name])[field].items():
            need(raw_rows[prefix+name]==row,"complete original intermediateidentity/mode")
    phase="native_C_inputs_outputs_and_independent_case_checksum"
    build=report["native_C_build"]
    need(build["command"]=={k:v for k,v in commands["native-build"].items() if k!="event"} and
         build["original_HIA_object"]==ident(original),"actual GCC consumes exact originalHIAobject")
    need(len(build["C_source_inputs"])==9 and len(build["products"])==16,"allCinputs/products")
    for name,row in build["C_source_inputs"].items():
        need(ident(raw_files["native/"+name])==row and
             raw_files["native/"+name]==raw_files["inputs/tests/linux_sw_hweight_native/"+name[4:]],
             "all9 frozen originalnativeC inputs")
    for name,row in build["products"].items():
        need(raw_rows["native/products/"+name]==row,"all16 complete original GCC intermediates")
    target=ident(raw_files["native/products/hweight-abi"])
    need(pure(commands["native-ABI"]["command"]["executable"])==target,"actual nativeprocess binary")
    native=parse(raw_files["streams/native-ABI.stdout"])
    expected_fields={"schema","status","data_model","cases32","cases64","hia_calls","reference_calls",
                     "negative_controls_detected","checksum_hex","ILP32_native_ABI_qualified","kernel_runtime_qualified"}
    need(set(native)==expected_fields and native["status"]=="NATIVE_ABI_PASS" and
         native["data_model"]=="LP64" and native["schema"]=="heptakernel.linux-sw-hweight-native-abi.v1" and
         native["ILP32_native_ABI_qualified"] is False and native["kernel_runtime_qualified"] is False and
         native["negative_controls_detected"]==4 and raw_files["streams/native-ABI.stderr"]==b"",
         "exact complete original native receipt")
    independent=native_expected_checksum()
    for key,value in independent.items():
        need(native[key]==value and type(native[key]) is type(value),"independent full input/output checksum "+key)
    need(independent["cases32"]==593376 and independent["cases64"]==165680 and
         independent["hia_calls"]==1945808 and independent["reference_calls"]==7783232,
         "independent complete nativecasecount")
    need(native==report["native_C_ABI"]["original_receipt"] and
         parse(raw_files["observations/native-results.json"])["original_receipt"]==native,
         "same unmodified original nativereceipt")
    phase="complete_environment_and_budgets"
    before=raw_files["environment/before.json"];after=raw_files["environment/after.json"]
    need(before==after and ident(before)==report["whole_environment_before"]==report["whole_environment_after"],
         "entire original before after environmentbyteequality")
    need(measured["whole_environment_before"]==ident(before) and
         measured["original_dpkg_status"]==ident(raw_files["environment/dpkg-status.raw"]) and
         report["measured_toolchain"]==ident(raw_files["environment/measured-toolchain.json"]),
         "original measured environment receipts")
    setup_bytes=sum(len(raw) for name,raw in raw_files.items() if name.startswith("setup/"))
    need(setup_bytes==35481 and sum(map(len,zipped.values()))+setup_bytes==55986219 and
         55986219<=134217728,"all originalphysical bytes plus externalsetup within unchangedcap")
    need(report["official_CI_success_observed"] is False and report["remote_artifact_custody_verified"] is False and
         report["runtime_replacement_qualified"] is False,"original parent scope and FALSE fields preserved")
    phase="save_inert_original_data"
    # Preserve the complete outer archive: all eight full group archives and
    # both original root receipts are inside it. Save selected raw diagnostics
    # separately for review. Nothing saved here is made executable.
    selected=["report.json","invocations.jsonl","objects/report.json","toolchains/report.json",
              "observations/SMT-results.json","observations/native-results.json",
              "environment/measured-toolchain.json","objects/ordinary/original.o"]
    selected.extend("streams/"+label+"."+stream for label in labels for stream in ("stdout","stderr"))
    selected.extend("objects/ordinary/ordinary-compile-"+str(i)+"."+s for i in (1,2) for s in ("stdout","stderr"))
    publication=[]
    for name in selected:
        publication.append({"path":"original/run/"+name,**save("original/run/"+name,raw_files[name])})
    publication.append({"path":"original/archive-manifest.json",
                        **save("original/archive-manifest.json",zipped["archive-manifest.json"])})
    publication.append({"path":"original/evidence.tar.gz",**save("original/evidence.tar.gz",zipped["evidence.tar.gz"])})
    result={
      "schema":"heptakernel.linux-sw-hweight-independent-saved-data-observation.v1",
      "status":"SAVED_DATA_QUALIFICATION_PASS",
      "original_ZIP":ident(archive_raw),"ZIP_regular_files":243,
      "all_original_ZIP_CRCs_verified":True,"ZIP_member_CRCs":crcs,
      "all9_complete_gzip_CRC_ISIZE_and_USTAR_trailers_verified":True,
      "all223_original_raw_member_identities_and_modes_verified":True,
      "outer_archive":ident(zipped["evidence.tar.gz"]),"outer_members":18,"nested_layers":layers,
      "all76_frozen_source_identities":source_ids,"source_bytes":9730837,
      "all_original_raw_files":raw_rows,"original_parent":ident(raw_files["report.json"]),
      "actual_direct_processes":8,"actual_original58c_compile_calls":2,
      "ledger":ident(raw_files["invocations.jsonl"]),"SMT_rows":solver,
      "SMT_elapsed_seconds":commands["SMT"]["elapsed_seconds"],
      "original_object":elf,"original43_toolchain_files_verified":True,
      "native_original_receipt":native,"independent_integer_bit_count_checksum":independent,
      "native_elapsed_seconds":commands["native-ABI"]["elapsed_seconds"],
      "complete_before_after_environment":ident(before),"environment_bytes_equal":True,
      "all_original_physical_bytes":55950738,"external_setup_bytes":35481,
      "global_original_charged_bytes":55986219,"unchanged_global_cap":134217728,
      "original_parent_FALSE_fields_preserved":True,"new_subject_or_archived_code_executions":0,
      "full_Linux_acceptance":"HOLD","live_kernel_runtime_qualified":False,
      "universal_native_compiler_correctness_proven":False,"ILP32_native_ABI_qualified":False}
    observation=save("data-observation.json",json_bytes(result))
    publication.append({"path":"data-observation.json",**observation})
    save("publication-index.json",json_bytes(publication))
    print(json.dumps({"status":result["status"],"observation":observation,"original_object":elf["object"],
                      "independent_checksum":independent,"new_subject_executions":0}))

try:
    main()
except Exception as error:
    failure={"status":"INDEPENDENT_DATA_REVIEW_FAILED","phase":phase,
             "error_type":type(error).__name__,"message":str(error),"new_subject_executions":0}
    save("failure.json",json_bytes(failure))
    print(json.dumps(failure));raise SystemExit(1)

