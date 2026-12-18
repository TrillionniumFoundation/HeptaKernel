#!/usr/bin/env python3
"""Read only fixed saved CI bytes. No compiler, linker, objdump, Analyzer or guest process."""
import base64, gzip, hashlib, io, json, os, pathlib, resource, stat, tarfile, zipfile, zlib
W=pathlib.Path("/workspace/scratch/8180d1087e74/ci8-saved-recovery-01")
Z=pathlib.Path("/tmp/heptakernel-8180-ci-independent-read-50244912714/original-artifact.zip")
PREFIX="heptakernel-8180-vfs-eight-ci-01/artifacts/"
MAX=128<<20
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
      "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(ok,message):
    if not ok:raise ValueError(message)
def budget(pending=0):
    rows={}
    for p in W.rglob("*"):
        info=p.lstat();need(not p.is_symlink(),"no recovery symlink")
        if stat.S_ISDIR(info.st_mode):continue
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=64<<20,"bounded regular recovery file")
        rows[str(p)]=info.st_size
    for p in (Z,pathlib.Path("/usr/bin/python3").resolve()):
        need(p.is_file() and not p.is_symlink(),"fixed external data file");rows[str(p)]=p.stat().st_size
    total=sum(rows.values());need(total+pending<=MAX,"recovery originals plus fixed ZIP/Python128MiB")
    return {"bytes":total,"pending":pending,"maximum":MAX,"files":len(rows)}
def save(name,raw):
    p=W/name;need(not p.exists() and not p.is_symlink(),"fresh selected file")
    budget(len(raw));p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need(p.read_bytes()==raw,"selected complete readback")
    return {"path":str(p),"mode":0o600,**identity(raw)}
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
resource.setrlimit(resource.RLIMIT_CPU,(120,120))
resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20))
os.umask(0o077)
mraw=(W/"transport-manifest.json").read_bytes()
need(identity(mraw)=={"bytes":140407,"sha256":"b89794f1f7a815ed59d99bdc1fdab50aefedac1d695831a4f1dec02f46f5c027",
 "git_blob":"1af071e3af9ab8441cbe1435f62208003271b1c2"},"fixed original export manifest")
m=json.loads(mraw)
zraw=Z.read_bytes()
need(len(zraw)==44221142 and hashlib.sha256(zraw).hexdigest()=="83fb9687115601936375b12bfac7650fbe26f998ef7e4c81e6a2ab7ca2c4275b","official complete ZIP")
with zipfile.ZipFile(io.BytesIO(zraw)) as z:
    names=z.namelist();need(len(names)==328 and len(set(names))==328,"328 original ZIP members")
    for info in z.infolist():
        need(not info.is_dir() and not info.flag_bits&1 and info.file_size<=64<<20,"bounded original regular ZIP member")
        need(not info.filename.startswith("/") and all(p not in ("",".","..") for p in info.filename.split("/")),"safe ZIP name")
    compressed=z.read("heptakernel-8180-vfs-eight-ci-01/transport/originals.tar.gz")
    need(identity(compressed)==m["artifact"],"same original gzip as56 fully readback Git parts")
    need(z.read("heptakernel-8180-vfs-eight-ci-01/transport/manifest.json")==mraw,"same exact original manifest")
    dec=zlib.decompressobj(31);tarraw=dec.decompress(compressed,MAX+1)
    need(len(tarraw)<=MAX and dec.eof and not dec.unused_data and not dec.unconsumed_tail,"complete bounded gzip CRC")
    rows,selected,original_modes={}, {}, {}
    with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as tf:
        for member in tf:
            name=member.name
            need(name in m["members"] and name not in rows and not name.startswith("/")
              and all(p not in ("",".","..") for p in name.split("/")),"unique fixed safe member")
            need(member.isreg() and member.type in (tarfile.REGTYPE,tarfile.AREGTYPE)
              and member.sparse is None and not member.linkname and not member.pax_headers,"ordinary original USTAR member")
            pin=m["members"][name]
            need(member.mode==pin["mode"] and member.size==pin["bytes"] and member.mode in (0o500,0o600,0o644),"original mode/size")
            with tf.extractfile(member) as f:raw=f.read((64<<20)+1)
            need(identity(raw)=={k:pin[k] for k in ("bytes","sha256","git_blob")},"whole original TAR member")
            need(z.read(PREFIX+name)==raw,"full ZIP CRC and byte equality with original TAR")
            rows[name]={"mode":member.mode,**identity(raw)}
            select=(name.startswith("stack13/") and not name.startswith("stack13/tools/")) or name.endswith(".o") or name.endswith("/report.json") or name.endswith("plan.json") or ("compile-" in name and name.endswith((".stdout",".stderr"))) or name.startswith("controller/")
            if select:selected[name]=raw;original_modes[name]=member.mode
    need(rows==m["members"] and len(rows)==326,"all326 original files completely identical")
    # Save only immutable selected originals. All326 remain in the complete original gzip.
    save("originals.tar.gz",compressed)
    restored={}
    for name in sorted(selected):restored[name]=save("original-files/"+name,selected[name])
    key=io.BytesIO()
    with tarfile.open(fileobj=key,mode="w",format=tarfile.USTAR_FORMAT) as tf:
        for name in ("stack13/analysis.elf","stack13/analysis-report.json"):
            raw=selected[name];info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600
            info.uid=info.gid=info.mtime=0;tf.addfile(info,io.BytesIO(raw))
    keyraw=key.getvalue();keygz=gzip.compress(keyraw,compresslevel=9,mtime=0)
    keyid=save("critical-image-analysis.tar.gz",keygz)
    need(gzip.decompress(keygz)==keyraw,"critical transport whole inverse")
    report={"schema":"heptakernel.vfs-eight-ci-full-saved-custody.v1","status":"FULL_ZIP_GZIP_326MEMBER_BYTES_PASS",
      "original_export_manifest":identity(mraw),"original_ZIP":identity(zraw),"original_archive":identity(compressed),
      "original_tar":identity(tarraw),"members":rows,"member_count":326,"member_bytes":sum(p["bytes"] for p in rows.values()),
      "selected_members":restored,"selected_original_modes":original_modes,
      "critical_transport":keyid,"critical_tar":identity(keyraw),"budget_before_report":budget(),
      "subject_calls":0,"original_Analyzer_calls":0,"Compiler_calls":0,"Linker_calls":0,"objdump_calls":0,
      "native_calls":0,"guest_entries":0,"raw_reports_reserialized":False}
    rid=save("recovery-report.json",(json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
    print(json.dumps({"status":report["status"],"report":rid,"critical_transport":keyid,
     "image":restored["stack13/analysis.elf"],"analysis":restored["stack13/analysis-report.json"],
     "selected_files":len(restored),"selected_bytes":sum(r["bytes"] for r in restored.values()),"budget":budget()}))
