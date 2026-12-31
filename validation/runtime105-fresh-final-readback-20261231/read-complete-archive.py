#!/usr/bin/env python3
"""Read the complete original fresh final archive as inert data."""
import hashlib,json,lzma,os,tarfile,time
from pathlib import Path,PurePosixPath
R=Path(__file__).resolve().parent
Z=R/"zip-contents"
INDEX=Z/"production-kernel-entry-v3-52941398550-1.tar.xz.index.json"
ARCHIVE=Z/"production-kernel-entry-v3-52941398550-1.tar.xz"
OUT=R/"selected-originals"
def pairs(items):
    result={}
    for k,v in items:
        assert k not in result,"duplicate JSON key"
        result[k]=v
    return result
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1<<20),b""):h.update(b)
    return h.hexdigest()
def safe(name):
    p=PurePosixPath(name)
    assert name and not p.is_absolute() and ".." not in p.parts and "\\" not in name
    assert p.as_posix()==name and "." not in p.parts
    return p
class SingleXZ:
    def __init__(self,path):
        self.raw=path.open("rb");self.dec=lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        self.buf=b"";self.done=False;self.position=0;self.compressed_read=0
    def more(self):
        assert not self.done
        incoming=self.raw.read(1<<20) if self.dec.needs_input else b""
        self.compressed_read+=len(incoming)
        if self.dec.needs_input and not incoming:raise AssertionError("truncated XZ")
        self.buf+=self.dec.decompress(incoming,max_length=1<<20)
        if self.dec.eof:
            assert not self.dec.unused_data,"extra XZ stream/trailing compressed data"
            assert not self.raw.read(1),"trailing compressed data"
            self.done=True
        assert len(self.buf)<=2<<20
    def read(self,n):
        assert 0<=n<=1<<20
        while len(self.buf)<n and not self.done:self.more()
        out=self.buf[:n];self.buf=self.buf[len(out):];self.position+=len(out)
        return out
    def exact(self,n):
        b=self.read(n);assert len(b)==n,"truncated tar"
        return b
    def padding(self,size):
        pad=(-size)%512
        if pad:assert self.exact(pad)==bytes(pad),"nonzero member padding"
    def close(self):self.raw.close()
def pax(raw):
    result={};pos=0
    while pos<len(raw):
        end=raw.index(b" ",pos);token=raw[pos:end]
        assert token.isdigit() and token and token[:1]!=b"0"
        n=int(token);assert n>len(token)+2 and pos+n<=len(raw)
        rec=raw[end+1:pos+n];assert rec.endswith(b"\n")
        key,value=rec[:-1].split(b"=",1)
        key=key.decode("utf-8");value=value.decode("utf-8")
        assert key not in result
        assert key in {"path","mtime"},"unexpected PAX property "+key
        result[key]=value;pos+=n
    assert pos==len(raw)
    return result
def selected(name):
    if name.count("/")<=1:return True
    if name.startswith("default-check/"):return True
    if name.startswith(("entry/execution/","entry/aggregate/","entry/runtime105/","default-entry/readbacks/")):
        return name.endswith((".json",".stdout",".stderr"))
    return name in {"entry/baseline104/report.json","entry/user-entry-component/report.json",
        "entry/user-entry-saved-controls/report.json","workflow-source.yml"}
report={"schema":"heptakernel.original-runtime105-fresh-complete-archive-readback.v1","status":"IN_PROGRESS",
    "run_id":52941398550,"artifact_id":18335723219,"phase":"final",
    "native_subject_executions":0,"guest_executions":0,"physical_frame_accesses":0}
started=time.monotonic();reader=None
try:
    index=json.loads(INDEX.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
    assert index["schema"]=="heptakernel.production-entry-ci-archive.v3"
    assert index["archive_phase"]=="final" and index["status"]=="ARCHIVE_READBACK_PASS"
    assert index["archive"]==ARCHIVE.name and index["bytes"]==ARCHIVE.stat().st_size==89322240
    assert digest(ARCHIVE)==index["sha256"]=="be6fdad5d3a696c69c316998375b98f0c498612685d79a288bb709ef9b1d21f5"
    assert digest(INDEX)=="eab7499c4292a30e360ea0297d97bc61c98caa8d94b5993e50dbf54a79f317ae"
    expected=index["files"];assert len(expected)==index["members"]==40098
    for name,info in expected.items():
        safe(name);assert info["kind"] in {"file","directory"}
        assert type(info["mode"]) is int and 0<=info["mode"]<=0o7777
        fields={"kind","mode"}|({"bytes","sha256"} if info["kind"]=="file" else set())
        assert set(info)==fields
        if info["kind"]=="file":
            assert type(info["bytes"]) is int and info["bytes"]>=0
            assert len(info["sha256"])==64 and int(info["sha256"],16)>=0
    OUT.mkdir(exist_ok=False)
    reader=SingleXZ(ARCHIVE)
    seen=set();regular=directories=payload=0;local_pax=None;longname=None;metadata_count=0
    selections=[];selection_bytes=0
    while True:
        block=reader.exact(512)
        if block==bytes(512):
            assert reader.exact(512)==bytes(512),"missing second tar zero block"
            assert local_pax is None and longname is None
            trailing=1024
            while True:
                extra=reader.read(1<<20)
                if not extra:break
                assert not any(extra),"nonzero data after tar end"
                trailing+=len(extra)
            assert reader.done and reader.position%10240==0
            break
        info=tarfile.TarInfo.frombuf(block,"utf-8","strict")
        if info.type in (tarfile.XHDTYPE,tarfile.GNUTYPE_LONGNAME):
            assert 0<info.size<=65536
            raw=reader.exact(info.size);reader.padding(info.size);metadata_count+=1
            if info.type==tarfile.XHDTYPE:
                assert local_pax is None
                local_pax=pax(raw)
            else:
                assert longname is None and raw.endswith(b"\0") and b"\0" not in raw[:-1]
                longname=raw[:-1].decode("utf-8")
            continue
        assert info.type in (tarfile.REGTYPE,tarfile.AREGTYPE,tarfile.DIRTYPE),"unsupported tar type"
        name=(local_pax or {}).get("path",longname or info.name)
        if info.isdir():name=name.rstrip("/")
        local_pax=None;longname=None
        path=safe(name);assert name not in seen and name in expected,name
        want=expected[name];seen.add(name)
        assert info.mode==want["mode"],"mode differs "+name
        assert info.linkname=="" and not info.sparse
        if info.isdir():
            assert want["kind"]=="directory" and info.size==0
            directories+=1
            continue
        assert want["kind"]=="file" and info.size==want["bytes"],"file schema differs "+name
        retain=selected(name);target=None
        if retain:
            destination=OUT.joinpath(*path.parts);destination.parent.mkdir(parents=True,exist_ok=True)
            target=destination.open("xb")
        h=hashlib.sha256();remaining=info.size
        try:
            while remaining:
                chunk=reader.exact(min(remaining,1<<20));h.update(chunk)
                if target:target.write(chunk)
                remaining-=len(chunk);payload+=len(chunk)
        finally:
            if target:target.close()
        reader.padding(info.size)
        assert h.hexdigest()==want["sha256"],"file bytes differ "+name
        regular+=1
        if retain:
            os.chmod(destination,want["mode"]);selection_bytes+=info.size
            assert destination.stat().st_size==info.size and digest(destination)==want["sha256"]
            assert destination.stat().st_mode&0o7777==want["mode"]
            selections.append({"name":name,**want})
        if len(seen)%5000==0:print(json.dumps({"verified_members":len(seen),"payload_bytes":payload}),flush=True)
    assert seen==set(expected)
    assert payload==sum(v.get("bytes",0) for v in expected.values())==1698639667
    report.update(status="PASS",archive={"name":ARCHIVE.name,"bytes":ARCHIVE.stat().st_size,"sha256":index["sha256"]},
        index={"bytes":INDEX.stat().st_size,"sha256":digest(INDEX)},
        verified_members=len(seen),regular_files=regular,directories=directories,payload_bytes=payload,
        all_file_bytes_sha256_modes_equal=True,all_directory_modes_equal=True,single_xz_stream=True,
        complete_tar_padding_zero=True,tar_bytes=reader.position,tar_trailing_zero_bytes=trailing,
        extended_metadata_records=metadata_count,selected_files=len(selections),selected_bytes=selection_bytes,
        selected=selections,source_archive_execution=False,elapsed_seconds=time.monotonic()-started)
except BaseException as error:
    report.update(status="FAIL",error_type=type(error).__name__,error=str(error),elapsed_seconds=time.monotonic()-started)
    raise
finally:
    if reader:reader.close()
    (R/"archive-readback.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="selected"},sort_keys=True),flush=True)
