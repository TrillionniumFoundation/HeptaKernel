#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fresh local find-bit public/packed observation; preserve every original result."""
from pathlib import Path, PurePosixPath
import ast, base64, gzip, hashlib, io, json, os, platform, re, resource
import signal, stat, struct, subprocess, sys, tarfile, termios, time, traceback

ROOT = Path("/tmp/heptakernel-8180-find-bit-public-packed-local-01")
MAX_ALL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
MIB = 1024 * 1024
COMPILER = {"bytes":810457,"sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f"}
PROVIDER = {"bytes":6608,"sha256":"6f34813e65f7002f91fd87c899dd52721cd36c22776e31e8b8188c98b08315de","git_blob":"ff34ebe1b23e01ae9e699aa2371f497449efd5f3"}
PINS = {
    "source/public.hepta": {
        "bytes": 1355,
        "sha256": "08bbf47eea88f7d2510bf5fd76af047c14fdf3b6d5985d31eab2fbe6d84080ae",
        "git_blob": "f57b667cca2a529da3c00f8a4a6fce01197a7248"
    },
    "source/packed.hepta": {
        "bytes": 7356,
        "sha256": "10c515b14c2cc75e44a475dc6abeddcacf37889eb473f462fb2cebe3e33b3936",
        "git_blob": "53f1988270f4d2599bb0ca2bd001e1da22d66ed9"
    },
    "source/boundary.c": {
        "bytes": 4991,
        "sha256": "a759cacb3c8c12425e205d2affcc55c333731b9a4c828c77e58dcee5b13f2106",
        "git_blob": "77dcf3ea65671820c06a5a9ae1ed611496336607"
    },
    "source/public-abi.json": {
        "bytes": 5652,
        "sha256": "1e0ccf019d1639654d5763dc22b47837d09ac6a4de6e55d82a67b72459eaf20e",
        "git_blob": "b812429849b76b1850feb46462f6af7c089ecdd2"
    },
    "source/packed-abi.json": {
        "bytes": 6602,
        "sha256": "ef175bec9b8e8d680eabc102dc2f1908f1cfd6e8391c8186177dcfd3e77c870d",
        "git_blob": "0faa18feb80da7f5944130d93697f233e7dfb533"
    },
    "source/boundary-plan.json": {
        "bytes": 8494,
        "sha256": "863a7a86f1cb075dce1581b96287870b3b466f15eb2f276895edbdc0d26d948a",
        "git_blob": "03519980d07d0d98eadb8d44640067f1463e2d67"
    },
    "source/source-manifest.json": {
        "bytes": 6229,
        "sha256": "afe45719679fb1c0d21250c6e06b9c41361e33a06e6070a902a9f7aa0c75c6f4",
        "git_blob": "07af116cbe29324f05636ca735367bd29e90b2bd"
    },
    "source/proof.md": {
        "bytes": 8169,
        "sha256": "2906fd53cea53fe273db5ceb5f46e09acdc7a232d4d0d8e5f1caa9c6b5fd8dec",
        "git_blob": "f2f8c79c2848303cdb12ca46b43d306d689fe0c3"
    },
    "helpers/original-frame.py": {
        "bytes": 24027,
        "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
        "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
    },
    "helpers/original-graph.py": {
        "bytes": 19611,
        "sha256": "20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f",
        "git_blob": "fdaff1b60ff138feb264bcb0cbd68e3f3998836c"
    },
    "helpers/original-elf.py": {
        "bytes": 10416,
        "sha256": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
        "git_blob": "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
    },
    "history/findbit02-observer.py": {
        "bytes": 15651,
        "sha256": "d007be12a37f2b118ade6063d03232633de52b0889fdcd81a5d5c2aa157e5526",
        "git_blob": "864fcfd6471b5ca23c81c1798cd0ac1e32b8c65f"
    },
    "history/findbit02-report.json": {
        "bytes": 38635,
        "sha256": "4b1e47cf191578d79f99fc88587d65cdb2122550365cf82eff70420dba31f827",
        "git_blob": "76fb2b350f17244b25c81ac41be8422c0752acca"
    },
    "history/findbit02-custody.json": {
        "bytes": 4905,
        "sha256": "3f058458ff5db94c4dd752256b529a0b2a74fd32bf040b636192e07c2ac3afe7",
        "git_blob": "88a693e967e70b36cf3ae3f0d0d57929ccecf2d5"
    },
    "history/findbit02-members.json": {
        "bytes": 12112,
        "sha256": "a5170b133e335550600007d979b0958b31894b45aec3c6ced4876b54ce9380fd",
        "git_blob": "d80a26b0c4faf926c7da7046f29616aa988db342"
    },
    "history/original43-recipe.json": {
        "bytes": 17790,
        "sha256": "65129a5f2b27d6175db25ff0046369c969f6e95a87ae1a5b2238d40afae1ba8f",
        "git_blob": "c9ea99856bd21a40a563f9a2cec3f931cda736cf"
    },
    "history/toolchains-recovery.json": {
        "bytes": 16376,
        "sha256": "9f16837871223123667a755df3c7889a8cf2420f937036cfe6b0f2048553c23c",
        "git_blob": "5a3fb3656584453dd0b0ab9a9cdfcbebd393cefd"
    },
    "history/provider-abi.json": {
        "bytes": 6768,
        "sha256": "39ae53bf85e223040d55aefa9602acf65b9c64b538fa127053d647de15d49620",
        "git_blob": "0af9d5efd565f3176395df66e85934b2069d89f7"
    },
    "history/provider-source.hepta": {
        "bytes": 6205,
        "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
        "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88"
    }
}
TOOLS = [
    {
        "bytes": 6832784,
        "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea",
        "mode": 493,
        "path": "/usr/bin/python3.13",
        "requested": "/usr/bin/python3",
        "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"
    },
    {
        "bytes": 1162264,
        "git_blob": "64bfade7b0b4c125a28c6a56b8c5acd951304923",
        "mode": 493,
        "path": "/usr/bin/x86_64-linux-gnu-gcc-14",
        "requested": "/usr/bin/gcc-14",
        "sha256": "a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f"
    },
    {
        "bytes": 34148896,
        "git_blob": "fc0affcd6175678b2097468c1e3f0c2a8c544626",
        "mode": 493,
        "path": "/usr/libexec/gcc/x86_64-linux-gnu/14/cc1",
        "requested": "/usr/libexec/gcc/x86_64-linux-gnu/14/cc1",
        "sha256": "02675980109a4a5496cddf67d5286de57942759edc830deaa525e36f9a2a0291"
    },
    {
        "bytes": 422136,
        "git_blob": "c16a2296f6cfe626861aa0c9ff5683142df1f3b6",
        "mode": 493,
        "path": "/usr/libexec/gcc/x86_64-linux-gnu/14/collect2",
        "requested": "/usr/libexec/gcc/x86_64-linux-gnu/14/collect2",
        "sha256": "ea31a4cebd9df1b6428c463428d461ccecfe66c897936409d5b2cde0b3af9e27"
    },
    {
        "bytes": 795184,
        "git_blob": "0cc3fa31721487fe998f9278044c67b21a86b784",
        "mode": 493,
        "path": "/usr/bin/x86_64-linux-gnu-as",
        "requested": "/usr/bin/as",
        "sha256": "07dd8551ea0aa065975e4dddb8e1bb7dc308d12d54eca22c3858db79467c7cb9"
    },
    {
        "bytes": 1861256,
        "git_blob": "6d18c4bf72892c9c4b92ffa368da1353b696878a",
        "mode": 493,
        "path": "/usr/bin/x86_64-linux-gnu-ld.bfd",
        "requested": "/usr/bin/ld",
        "sha256": "d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b"
    }
]
ARCHIVES = {
    "toolchains":{"bytes":1901516,"sha256":"c2f6c1b759acb141007fd9a31cb89eec8fe705bc720b59b6b8b53c5e9ae3fe55","git_blob":"6553e64cace964121128a92b6d445432fc75d923"},
    "findbit02":{"bytes":271899,"sha256":"bc927d6a62fffc61a6429cde7a77bfd384c1bafc116ec219f59eb934e1751c80","git_blob":"a203ba6debfa3b3500eacb961999d445e635d0ab"}}
INPUTS = {}
EXPANDED_TAR_CHARGE = 0
QUIESCENT = True
OWN_ROOT = False
REPORT = {"schema":"heptakernel.linux-find-bit-public-packed-local-observation.v1",
    "status":"STARTED","commands":[],"provider_compiler_invocations":0,
    "native_prelink_executions":0,"actual_native_entries":0,"public_wrapper_native_entries":0,
    "kernel_or_allocator_activation":False,"whole_linux_acceptance":"HOLD",
    "system_library_complete_custody":False,"automatic_retry":False}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def triple(row):
    return {key:row[key] for key in ("bytes","sha256","git_blob")}

def serial(value):
    return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()

def read(path):
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink==1,
         "ordinary single-link file: "+str(path))
    need(before.st_size<=MAX_FILE,"64 MiB member cap")
    with path.open("rb") as stream:
        raw=stream.read(MAX_FILE+1)
    after=path.lstat()
    need(len(raw)<=MAX_FILE and len(raw)==after.st_size,"bounded complete read")
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"stable read")
    return raw,{**identity(raw),"mode":stat.S_IMODE(after.st_mode)}

def budget(pending=0):
    sizes={}
    if ROOT.exists():
        need(ROOT.is_dir() and not ROOT.is_symlink(),"ordinary task root")
        for path in ROOT.rglob("*"):
            need(not path.is_symlink(),"task symlink")
            info=path.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=MAX_FILE,
                 "ordinary bounded task file")
            sizes[str(path)]=info.st_size
    for row in TOOLS:
        path=Path(row["path"]);info=path.lstat()
        need(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_nlink==1
             and info.st_size==row["bytes"],"whole actual tool charge")
        need(str(path) not in sizes,"tool/task paths disjoint")
        sizes[str(path)]=info.st_size
    total=sum(sizes.values())+EXPANDED_TAR_CHARGE
    need(0<=pending and total+pending<=MAX_ALL,"complete 128 MiB physical and conservative TAR budget")
    return {"physical_files":len(sizes),"physical_bytes":sum(sizes.values()),
        "expanded_original_TAR_conservative_charge":EXPANDED_TAR_CHARGE,
        "pending":pending,"total_with_pending":total+pending,"maximum":MAX_ALL,"member_maximum":MAX_FILE}

def save(name,raw,mode=0o600):
    path=ROOT/name
    need(PurePosixPath(name).as_posix()==name and name and not name.startswith("/")
         and ".." not in PurePosixPath(name).parts and "\\" not in name,"saved relative path")
    need(len(raw)<=MAX_FILE,"saved member bound")
    budget(len(raw))
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    path.chmod(mode)
    need(read(path)==(raw,{**identity(raw),"mode":mode}),"complete saved bytes and mode")
    return path

def take(path, expected=None):
    raw,row=read(path)
    if expected is not None:
        need(triple(row)==triple(expected),"whole fixed input: "+str(path))
    need(str(path) not in INPUTS or INPUTS[str(path)]==row,"unchanged input identity")
    INPUTS[str(path)]=row
    return raw

def unpack(raw,expected,label):
    global EXPANDED_TAR_CHARGE
    with gzip.GzipFile(fileobj=io.BytesIO(raw),mode="rb") as stream:
        tar_raw=stream.read(MAX_FILE+1)
        need(len(tar_raw)<=MAX_FILE and stream.read(1)==b"","bounded full gzip EOF and CRC")
    EXPANDED_TAR_CHARGE+=len(tar_raw)
    budget()
    found={};modes={};last=0
    with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as archive:
        for member in archive:
            name=member.name
            need(member.isfile() and name in expected and name not in found
                 and not member.pax_headers,"exact regular original member")
            need(member.size==expected[name]["bytes"] and member.mode==expected[name]["mode"],
                 "original complete member size and mode")
            need(member.offset_data>=0 and member.offset_data+member.size<=len(tar_raw),"TAR extent")
            stream=archive.extractfile(member);data=stream.read(MAX_FILE+1)
            need(identity(data)==triple(expected[name]),"full original member identity")
            found[name]=data;modes[name]=member.mode
            last=member.offset_data+((member.size+511)//512)*512
    need(set(found)==set(expected) and not any(tar_raw[last:]),"complete original path set and zero TAR tail")
    REPORT.setdefault("original_archives",{})[label]={
        "archive":identity(raw),"expanded_tar":identity(tar_raw),"members":len(found),
        "all_members_full_hash_mode_checked":True}
    return found

def load_selected(raw,functions,constants,label):
    selected=[];found_f=set();found_c=set()
    for node in ast.parse(raw).body:
        if isinstance(node,ast.FunctionDef) and node.name in functions:
            selected.append(node);found_f.add(node.name)
        elif isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in constants:
                selected.append(node);found_c.add(name)
    need(found_f==set(functions) and found_c==set(constants),"complete original helper closure: "+label)
    ns=dict(re=re,struct=struct,hashlib=hashlib,subprocess=subprocess,time=time)
    exec(compile(ast.Module(body=selected,type_ignores=[]),"<original-"+label+">","exec"),ns)
    REPORT.setdefault("original_helper_definitions",{})[label]=[
        {"name":node.name if isinstance(node,ast.FunctionDef) else node.targets[0].id,
         "first_line":node.lineno,"last_line":node.end_lineno,
         "AST_sha256":hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest()}
        for node in selected]
    return ns

def authored(abi,provider=False):
    type_ids={"u64":1,"readbuf":6}
    if provider:
        exports={row["name"]:{"parameters":row["parameter_type_codes"],"result":row["result_type_code"],
            "effects":row["effect_mask"],"call_sites":0} for row in abi["exports"]}
        imports={};counts=abi["source_counts"]
    else:
        exports={row["name"]:{"parameters":[type_ids[p] for p in row["parameters"]],"result":1,
            "effects":row["effect_bits"],"call_sites":0} for row in abi["exports"]}
        imports={row["name"]:{"parameters":[type_ids[p] for p in row["parameters"]],"result":1,
            "effects":row["effect_bits"],"call_sites":row["calls"]} for row in abi["imports"]}
        counts=abi["static_counts"]
    records=len(exports)+len(imports)
    metadata={"source_export_order":list(exports),"source_import_order":list(imports),
        "imports":imports,"exports":exports,"contract":1,"magic":"HIALVW01","section":".hia.abi",
        "records":records,"external_calls":sum(x["call_sites"] for x in imports.values()),
        "expected_metadata_bytes":32+320*records}
    config={key:metadata[key] for key in ("contract","magic","section","records","external_calls")}
    config.update(exports=len(exports),source_profile="hepta.hia.program.link-views.v1")
    return metadata,config,counts

def typed_graph(raws,graph,elf):
    records=[graph["object_record"](raw,elf,label,"exact original or newly double-compiled",label+".o")
             for label,raw in raws.items()]
    definitions={}
    for row in records:
        for name in row["exports"]:
            need(name not in definitions,"duplicate HIA export")
            definitions[name]=row
    bindings=[]
    for caller in records:
        for name,declaration in caller["metadata"]["imports"].items():
            need(name in definitions,"undefined HIA import")
            provider=definitions[name]
            need(name in provider["metadata"]["exports"],"typed HIA provider")
            exported=provider["metadata"]["exports"][name]
            need(graph["signature"](declaration)==graph["signature"](exported)
                 and declaration["contract"]==exported["contract"]==1,"exact typed/effect/contract signature")
            sites=[r for r in caller["metadata"]["relocations"] if r["name"]==name]
            need(len(sites)==declaration["calls"],"all typed import CALLs")
            bindings.append({"caller":caller["label"],"provider":provider["label"],"name":name,
                "declaration":declaration,"exported":exported,"sites":sites})
    need(len(definitions)==12 and len(bindings)==6
         and sum(len(x["sites"]) for x in bindings)==6,"12 exports and all six typed CALLs")
    return {"status":"PASS","objects":records,"bindings":bindings,"exports":12,"imports":6,
        "actual_external_CALL_relocations":6,"native_prelink_executions":0,
        "scope":"Original full ELF/metadata/CALL byte readers plus exact signature resolution; physical link checked separately."}

def linked_bytes(raw,raws,elf):
    image=elf(raw)
    need(struct.unpack_from("<H",raw,16)[0]==2,"actual non-PIE ET_EXEC")
    text=image["sections"][".text"];results=[];spans=[];meta=bytearray()
    for label,original in raws.items():
        obj=elf(original);original_text=obj["sections"][".text"]["data"]
        exports=[(name,row) for name,row in obj["symbols"].items() if row["section"]==1 and row["info"]==18]
        name,entry=exports[0]
        need(name in image["symbols"],"linked HIA anchor")
        base=image["symbols"][name]["value"]-entry["value"]
        expected=bytearray(original_text);relocations=[]
        rel=obj["sections"][".rela.text"]["data"]
        for at in range(0,len(rel),24):
            offset,info,addend=struct.unpack_from("<QQq",rel,at)
            need(info&0xffffffff==4 and addend==-4,"original PLT32 relocation")
            symbol=obj["records"][info>>32]["name"]
            need(symbol in image["symbols"] and image["symbols"][symbol]["section"]!=0,"linked target")
            target=image["symbols"][symbol]["value"];displacement=target+addend-(base+offset)
            need(-(1<<31)<=displacement<(1<<31) and expected[offset-1]==0xe8
                 and expected[offset:offset+4]==bytes(4),"complete rel32 field")
            struct.pack_into("<i",expected,offset,displacement)
            relocations.append({"offset":offset,"symbol":symbol,"target":target,
                "addend":addend,"displacement":displacement})
        index=base-text["address"]
        need(0<=index<=len(text["data"]) and len(expected)<=len(text["data"])-index
             and text["data"][index:index+len(expected)]==expected,"whole original HIA text after only declared relocation patches")
        for name,row in exports:
            linked=image["symbols"][name]
            need(linked["info"]==18 and linked["size"]==row["size"] and
                 linked["value"]==base+row["value"],"all public symbol spans")
        spans.append((base,base+len(expected)))
        meta+=obj["sections"][".hia.abi"]["data"]
        results.append({"label":label,"original":identity(original),"text_base":base,
            "whole_relocated_text":identity(bytes(expected)),"whole_bytes_checked":True,"relocations":relocations})
    spans.sort();need(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"disjoint whole HIA object text spans")
    need(image["sections"][".hia.abi"]["data"]==meta,"all concatenated HIA metadata unchanged")
    header=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    programs=[struct.unpack_from("<IIQQQQQQ",raw,header[5]+i*header[9]) for i in range(header[10])]
    stack=[x for x in programs if x[0]==0x6474e551]
    need(len(stack)==1 and not(stack[0][1]&1),"nonexecutable native stack")
    return {"status":"PASS","native_image":identity(raw),"bindings":results,"whole_metadata":identity(bytes(meta)),
        "nonexecutable_stack":True,"public_wrapper_native_entries":0}

def group_alive(pid):
    try:
        os.killpg(pid,0);return True
    except ProcessLookupError:
        return False

def invoke(label,argv,timeout,reserve):
    global QUIESCENT
    budget(reserve+MIB)
    row={"label":label,"argv":argv,"cwd":str(ROOT/"native"),
        "environment":{"PATH":"/usr/bin:/bin","LC_ALL":"C","TMPDIR":str(ROOT/"native/tmp")},
        "timeout_seconds":timeout,"started":False,"output_file_soft_limit":MIB,
        "output_file_hard_limit":MAX_FILE,"aggregate_reservation":reserve}
    REPORT["commands"].append(row)
    save("commands/"+label+"-start.json",serial(row))
    out=ROOT/("streams/"+label+".stdout");err=ROOT/("streams/"+label+".stderr")
    out.parent.mkdir(parents=True,exist_ok=True)
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
        resource.setrlimit(resource.RLIMIT_CPU,(120,120))
        resource.setrlimit(resource.RLIMIT_FSIZE,(MIB,MAX_FILE))
    started=time.monotonic();process=None
    with out.open("xb") as stdout,err.open("xb") as stderr:
        try:
            budget(reserve)
            process=subprocess.Popen(argv,cwd=row["cwd"],env=row["environment"],stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True,preexec_fn=limits)
            row.update(started=True,pid=process.pid);QUIESCENT=False
            while True:
                code=process.poll()
                if code is not None and not group_alive(process.pid):
                    break
                need(time.monotonic()-started<timeout,"bounded command deadline")
                budget()
                time.sleep(0.02)
        except BaseException:
            if process is not None:
                try: os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: pass
                until=time.monotonic()+5
                while group_alive(process.pid) and time.monotonic()<until:
                    time.sleep(0.02)
                QUIESCENT=process.poll() is not None and not group_alive(process.pid)
            raise
        finally:
            row["seconds"]=round(time.monotonic()-started,6)
            if process is not None:
                row["exit_code"]=process.poll()
                row["owned_group_absent"]=not group_alive(process.pid)
                QUIESCENT=process.poll() is not None and row["owned_group_absent"]
            if QUIESCENT:
                row["stdout"]=identity(read(out)[0]);row["stderr"]=identity(read(err)[0])
                save("commands/"+label+"-result.json",serial(row))
    need(QUIESCENT and row["exit_code"]==0,"original command returned zero: "+label)
    need(row["stderr"]["bytes"]==0,"no unexplained stderr: "+label)
    budget()
    return read(out)[0]

def main(payload):
    global QUIESCENT, OWN_ROOT
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__,"Python -I -S -B with assertions")
    need(sys.version_info[:3]==(3,13,5) and os.getuid()==1000 and os.getgid()==1000
         and platform.machine()=="x86_64","exact local interpreter/UID/architecture")
    need(Path("/tmp").resolve(strict=True)==Path("/tmp") and ROOT.parent==Path("/tmp")
         and not ROOT.exists() and not ROOT.is_symlink(),"fresh canonical /tmp attempt")
    need(identity(FROZEN_SOURCE)["git_blob"]==os.environ["HEPTAKERNEL_RUNNER_GIT_BLOB"],"whole frozen runner")
    plan_raw=payload["plan"].encode()
    need(identity(plan_raw)["git_blob"]==os.environ["HEPTAKERNEL_PLAN_GIT_BLOB"],"whole frozen plan")
    plan=json.loads(plan_raw)
    need(plan["runner"]==identity(FROZEN_SOURCE) and plan["fixed_inputs"]==PINS
         and plan["tools"]==TOOLS and plan["root"]==str(ROOT),"frozen execution binding")
    need(set(payload)=={"plan","texts","archives"} and set(payload["texts"])==set(PINS)
         and set(payload["archives"])==set(ARCHIVES),"exact full payload role set")
    tool_rows={}
    for row in TOOLS:
        p=Path(row["requested"]).resolve(strict=True)
        need(str(p)==row["path"],"canonical actual tool")
        take(p,row);tool_rows[str(p)]=INPUTS[str(p)]
    os.umask(0o077);ROOT.mkdir(mode=0o700);OWN_ROOT=True
    save("control/runner.py",FROZEN_SOURCE);save("control/plan.json",plan_raw)
    REPORT["runner"]=identity(FROZEN_SOURCE);REPORT["plan"]=identity(plan_raw)
    REPORT["environment"]={"python":sys.version,"uid":os.getuid(),"gid":os.getgid(),
        "platform":platform.platform(),"tools":tool_rows,"historical_findbit02_GCC":"15",
        "this_run_GCC":"14","system_library_complete_custody":False}
    for name,text in payload["texts"].items():
        raw=text.encode()
        need(identity(raw)==PINS[name],"frozen complete text role")
        take(save(name,raw),PINS[name])
    recovery=json.loads(payload["texts"]["history/toolchains-recovery.json"])
    expected_tools={row["recovered_from"]:{**triple(row),"mode":row["mode"]} for row in recovery["files"]}
    expected_tools.update({row["path"]:{**triple(row),"mode":row["mode"]} for row in recovery["additional_archived_files"]})
    old_manifest=json.loads(payload["texts"]["history/findbit02-members.json"])
    expected_old={row["path"]:{**triple(row),"mode":row["mode"]} for row in old_manifest["members"]}
    recovered={}
    for label in ARCHIVES:
        encoded=payload["archives"][label]
        need(isinstance(encoded,str) and "\n" not in encoded and "\r" not in encoded,"canonical archive base64")
        packed=base64.b64decode(encoded,validate=True)
        need(base64.b64encode(packed).decode()==encoded and identity(packed)==ARCHIVES[label],"whole original archive identity")
        take(save("archives/"+label+".tar.gz",packed),ARCHIVES[label])
        recovered[label]=unpack(packed,expected_tools if label=="toolchains" else expected_old,label)
    tool_members=recovered["toolchains"]
    prior_raw=tool_members["original-views-report.json"];prior=json.loads(prior_raw)
    need(prior["status"]=="PASS" and len(prior["compiler_inputs"])==43,"original43 compiler qualification")
    for name,wanted in prior["compiler_inputs"].items():
        raw=tool_members["ordinary/"+name]
        need(identity(raw)==triple(wanted),"original43 full triple")
        take(save("restored/ordinary/"+name,raw),wanted)
    take(save("restored/original-views-report.json",prior_raw))
    release=json.loads(tool_members["ordinary/report.json"])
    need(release["status"]=="PASS" and release["native_successor_rebuilds"]==3 and
         release["all_four_native_executables_byte_identical"] is True,"original fixed-point qualification")
    for name in ("compiler","compiler-seed","compiler-rebuilt-1","compiler-rebuilt-2"):
        need(identity(tool_members["ordinary/"+name])==COMPILER,"four identical original producers")
    old=recovered["findbit02"];old_report=json.loads(old["report.json"])
    need(old["report.json"]==payload["texts"]["history/findbit02-report.json"].encode()
         and old_report["status"]=="ORIGINAL_HIA_DOUBLE_COMPILE_AND_FINITE_NATIVE_ABI_PASS"
         and old_report["object"]==PROVIDER and old_report["actual_HIA_compiler_calls"]==2,"original provider qualification")
    provider=old["compile/candidate.o"]
    need(identity(provider)==PROVIDER and old["compile/compile-1.stdout"]==provider
         and old["compile/compile-2.stdout"]==provider,"entire unchanged original provider")
    take(save("compile/provider.o",provider),PROVIDER)
    compiler=save("compile/original-compiler",tool_members["ordinary/compiler-rebuilt-2"],0o500)
    take(compiler,COMPILER)
    del recovered,tool_members,old,payload
    save("environment.json",serial(REPORT["environment"]))
    frame=load_selected(read(ROOT/"helpers/original-frame.py")[0],
        {"need","identity","write_new","source_signatures","canonical_object","compiler_call"},
        {"ELF_HEADER","SECTION","SYMBOL","TYPE_IDS","EFFECT_BITS"},"frame")
    graph=load_selected(read(ROOT/"helpers/original-graph.py")[0],
        {"need","identity","metadata","object_record","signature"},{"PROFILE"},"graph")
    original_elf=load_selected(read(ROOT/"helpers/original-elf.py")[0],{"sha","elf"},set(),"elf")["elf"]
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(120,120))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
    hia={"public":None,"packed":None,"provider":provider}
    REPORT["signatures"]={};REPORT["canonical_objects"]={}
    for label in ("public","packed","provider"):
        raw=read(ROOT/("history/provider-source.hepta" if label=="provider" else "source/"+label+".hepta"))[0]
        abi=json.loads(read(ROOT/("history/provider-abi.json" if label=="provider" else "source/"+label+"-abi.json"))[0])
        metadata,config,counts=authored(abi,label=="provider")
        compatible={"source_sha256":identity(raw)["sha256"],"metadata":metadata,
            "source_counts":{"calls":counts["calls"],"functions":counts["functions"]}}
        REPORT["signatures"][label]=frame["source_signatures"](raw,compatible,config)
        if label!="provider":
            compiled=[]
            for repeat in (1,2):
                command_label=label+"-compile-"+str(repeat)
                save("commands/"+command_label+"-start.json",serial({"label":command_label,
                    "compiler":COMPILER,"stdin":identity(raw),"timeout_seconds":120,
                    "original_helper":"9db079c9cea596c818119c425f3d9ce5ee15a585",
                    "output_file_soft_limit":MIB,"output_file_hard_limit":MAX_FILE}))
                budget(3*MIB)
                resource.setrlimit(resource.RLIMIT_FSIZE,(MIB,MAX_FILE))
                try:
                    data=frame["compiler_call"](compiler,raw,ROOT/"compile",command_label,REPORT)
                finally:
                    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
                    if REPORT["commands"] and REPORT["commands"][-1].get("label")==command_label:
                        save("commands/"+command_label+"-result.json",serial(REPORT["commands"][-1]))
                compiled.append(data);budget()
            need(compiled[0]==compiled[1],"two complete identical original compiler outputs")
            hia[label]=compiled[0];save("compile/"+label+".o",compiled[0])
        REPORT["canonical_objects"][label]=frame["canonical_object"](hia[label],metadata,config)
    REPORT["actual_HIA_compiler_calls"]=sum(x.get("started") is True and "-compile-" in x["label"] for x in REPORT["commands"])
    REPORT["typed_link"]=typed_graph(hia,graph,original_elf)
    save("typed-link.json",serial(REPORT["typed_link"]))
    (ROOT/"native/tmp").mkdir(parents=True)
    binary=ROOT/"native/boundary"
    argv=["/usr/bin/gcc-14","-std=gnu11","-O2","-Wall","-Wextra","-Werror",
        "-fno-builtin","-fno-strict-aliasing","-fwrapv","-fno-trapv","-fno-pie","-no-pie",
        "-Wl,-z,noexecstack","-save-temps=obj",str(ROOT/"source/boundary.c"),
        str(ROOT/"compile/public.o"),str(ROOT/"compile/packed.o"),str(ROOT/"compile/provider.o"),
        "-o",str(binary)]
    invoke("gcc-build-and-link",argv,120,8*MIB)
    binary.chmod(0o500)
    native_raw=read(binary)[0]
    REPORT["physical_link"]=linked_bytes(native_raw,hia,original_elf)
    save("physical-link.json",serial(REPORT["physical_link"]))
    output=invoke("native-boundary",[str(binary)],60,2*MIB)
    boundary=json.loads(read(ROOT/"source/boundary-plan.json")[0])
    expected=["FIND_BIT_PACKED_BOUNDARY_V1"]
    for row in boundary["cases"]:
        expected.append("ROW,"+str(row["id"])+","+",".join(map(str,row["expected"])))
    expected.append("DONE,26,8,112")
    need(output==("\n".join(expected)+"\n").encode(),"complete exact 26-row and 8 no-read transcript")
    REPORT["actual_native_entries"]=112
    REPORT["native"]={"status":"PASS","runs":1,"literal_rows":26,"row_calls":104,
        "no_read_calls":8,"packed_entries":112,"public_wrapper_entries":0,"stdout":identity(output)}
    need(read(binary)[0]==native_raw,"native binary unchanged")
    for name,raw in hia.items():
        need(read(ROOT/("compile/"+name+".o"))[0]==raw,"all HIA objects unchanged")
    for name,wanted in INPUTS.items():
        need(read(Path(name))[1]==wanted,"complete fixed input reread: "+name)
    REPORT["all_43_original_toolchain_files_and_fixed_inputs_reread"]=True
    REPORT["status"]="ORIGINAL_TWO_SOURCE_DOUBLE_COMPILE_TYPED_AND_PHYSICAL_LINK_PACKED_112_PASS"

def archive_results():
    need(QUIESCENT,"no active subject writer before archival")
    selected=[]
    for path in sorted(ROOT.rglob("*")):
        need(not path.is_symlink(),"final task symlink")
        if path.is_dir():continue
        rel=path.relative_to(ROOT).as_posix()
        if rel.startswith(("restored/","archives/")):continue
        selected.append((rel,path))
    inventory={name:read(path)[1] for name,path in selected}
    cap=min(24*MIB,MAX_ALL-budget()["total_with_pending"]-MIB)
    need(cap>0,"archive room without relaxing aggregate cap")
    destination=ROOT/"transport/originals.tar.gz"
    destination.parent.mkdir()
    class Bounded:
        def __init__(self,stream):self.stream=stream;self.total=0
        def write(self,data):
            need(self.total+len(data)<=cap,"remaining-budget archive cap")
            n=self.stream.write(data);self.total+=n;return n
        def flush(self):return self.stream.flush()
    with destination.open("xb") as out:
        with gzip.GzipFile(filename="",fileobj=Bounded(out),mode="wb",mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode="w|",format=tarfile.USTAR_FORMAT) as tar:
                for name,path in selected:
                    raw,row=read(path);need(row==inventory[name],"final immutable archive input")
                    member=tarfile.TarInfo(name);member.size=len(raw);member.mode=row["mode"]
                    member.uid=member.gid=member.mtime=0;member.uname=member.gname=""
                    tar.addfile(member,io.BytesIO(raw))
        out.flush();os.fsync(out.fileno())
    packed=read(destination)[0]
    need(len(packed)<=cap,"bounded whole result archive")
    with gzip.GzipFile(fileobj=io.BytesIO(packed),mode="rb") as stream:
        tar_raw=stream.read(MAX_FILE+1)
        need(len(tar_raw)<=MAX_FILE and stream.read(1)==b"","complete result gzip EOF/CRC")
    seen=set();last=0
    with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as tar:
        for member in tar:
            need(member.isfile() and member.name in inventory and member.name not in seen
                 and not member.pax_headers,"exact saved result member")
            raw=tar.extractfile(member).read(MAX_FILE+1)
            need({**identity(raw),"mode":member.mode}==inventory[member.name],"whole result readback")
            seen.add(member.name);last=member.offset_data+((member.size+511)//512)*512
    need(seen==set(inventory) and not any(tar_raw[last:]),"complete results and zero archive tail")
    receipt={"schema":"heptakernel.linux-find-bit-public-packed-local-archive.v1",
        "archive":identity(packed),"uncompressed_tar":identity(tar_raw),"members":inventory,
        "all_original_commands_streams_objects_reports_retained":True,
        "original_inputs_reconstruction":{"toolchains":ARCHIVES["toolchains"],"findbit02":ARCHIVES["findbit02"]},
        "note":"Old complete input archives and their restored original43 files remain unchanged on disk and in preexisting Git; they are referenced, not duplicated in this new result archive.",
        "budget":budget(),"subject_executions_during_archival":0}
    raw=serial(receipt);need(len(raw)<=MIB,"bounded archive receipt")
    save("transport/receipt.json",raw)
    budget()
    return packed,receipt

def alarm_handler(signum,frame):
    raise TimeoutError("single campaign wall bound")

def session():
    global QUIESCENT
    need("FROZEN_SOURCE" in globals(),"explicit frozen source transport")
    if sys.stdin.isatty():
        settings=termios.tcgetattr(sys.stdin.fileno())
        settings[0]=0;settings[1]=0;settings[3]=0
        settings[6][termios.VMIN]=1;settings[6][termios.VTIME]=0
        termios.tcsetattr(sys.stdin.fileno(),termios.TCSANOW,settings)
    print("FIND_BIT_SESSION_READY "+identity(FROZEN_SOURCE)["git_blob"],flush=True)
    signal.signal(signal.SIGALRM,alarm_handler);signal.alarm(600)
    status=1
    try:
        header=sys.stdin.buffer.readline(32)
        need(re.fullmatch(rb"[0-9]{1,8}\n",header) is not None,"length-prefixed complete payload")
        count=int(header);need(0<count<=8*MIB,"bounded payload")
        raw=sys.stdin.buffer.read(count);need(len(raw)==count,"whole payload received")
        need(identity(raw)["git_blob"]==os.environ["HEPTAKERNEL_PAYLOAD_GIT_BLOB"],"frozen complete stdin payload")
        payload=json.loads(raw)
        REPORT["stdin_payload"]=identity(raw)
        main(payload);status=0
    except BaseException as error:
        REPORT.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        signal.alarm(0)
    REPORT["actual_HIA_compiler_calls"]=sum(x.get("started") is True and "-compile-" in x["label"] for x in REPORT["commands"])
    REPORT["actual_native_runs"]=sum(x.get("started") is True and x["label"]=="native-boundary" for x in REPORT["commands"])
    if REPORT["actual_native_runs"] and REPORT["actual_native_entries"]!=112:
        REPORT["actual_native_entries"]=None
    REPORT["inputs"]=INPUTS
    if OWN_ROOT:
        try:
            REPORT["budget_before_report"]=budget()
            save("report.json",serial(REPORT))
            signal.alarm(90)
            packed,receipt=archive_results()
            print("FIND_BIT_RESULT "+json.dumps({"status":REPORT["status"],
                "report":identity(read(ROOT/"report.json")[0]),"archive":identity(packed),
                "receipt":identity(serial(receipt)),"actual_HIA_compiler_calls":REPORT["actual_HIA_compiler_calls"],
                "actual_native_entries":REPORT["actual_native_entries"]},sort_keys=True),flush=True)
            for index,offset in enumerate(range(0,len(packed),8190)):
                print("FIND_BIT_ARCHIVE_PART "+str(index)+" "+base64.b64encode(packed[offset:offset+8190]).decode(),flush=True)
                need(sys.stdin.buffer.readline(32)==b"ACK\n","archive delivery acknowledgement")
            print("FIND_BIT_ARCHIVE_RECEIPT "+base64.b64encode(serial(receipt)).decode(),flush=True)
            print("FIND_BIT_ARCHIVE_DONE "+json.dumps(identity(packed),sort_keys=True),flush=True)
        except BaseException as error:
            print("FIND_BIT_ARCHIVE_FAILURE "+json.dumps({"type":type(error).__name__,"message":str(error),
                "original_local_files_deleted":False,"automatic_retry":False},sort_keys=True),flush=True)
            status=1
        finally:
            signal.alarm(0)
    else:
        print("FIND_BIT_PRESTART_FAILURE "+json.dumps(REPORT,sort_keys=True),flush=True)
    raise SystemExit(status)

if __name__=="__main__":
    session()
