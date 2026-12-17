import resource
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_FSIZE,(134217728,134217728))
resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
import sys,json,os,tempfile,urllib.request,hashlib,zipfile,stat,pathlib
spec=json.loads(sys.stdin.read())
assert set(spec)=={"url","bytes","sha256"}
assert spec["bytes"]==2931731
assert spec["sha256"]=="397d5dfccc8c8b64d9f37150093d082e9c64b0d7e0be56a5752749f0bb6fcba5"
assert spec["url"].startswith("https://sdmntpreastus3.oaiusercontent.com/")
base=pathlib.Path(tempfile.mkdtemp(prefix="heptakernel-8180-math-failure-original-"))
os.chmod(base,0o700)
target=base/"original-artifact.zip"
request=urllib.request.Request(spec["url"],headers={"Accept":"application/octet-stream"})
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request,timeout=45) as response:
    assert response.status==200
    if response.headers.get("Content-Length"): assert int(response.headers["Content-Length"])==spec["bytes"]
    with target.open("xb") as out:
        os.chmod(target,0o600); total=0; digest=hashlib.sha256()
        while True:
            data=response.read(min(65536,spec["bytes"]+1-total))
            if not data:break
            total+=len(data); assert total<=spec["bytes"]
            digest.update(data);out.write(data)
        out.flush();os.fsync(out.fileno())
assert total==spec["bytes"] and digest.hexdigest()==spec["sha256"]
outdir=base/"contents";outdir.mkdir(mode=0o700)
rows=[];names=set();expanded=0;diagnostics=[]
with zipfile.ZipFile(target) as archive:
    infos=archive.infolist();assert len(infos)<=256
    for info in infos:
        name=info.filename;p=pathlib.PurePosixPath(name)
        assert name and "\\" not in name and "\x00" not in name and not p.is_absolute() and ".." not in p.parts
        assert name not in names; names.add(name)
        mode=info.external_attr>>16
        assert not stat.S_ISLNK(mode) and (not stat.S_IFMT(mode) or stat.S_ISREG(mode) or stat.S_ISDIR(mode))
        assert not info.flag_bits&1
        if info.is_dir():
            (outdir/p).mkdir(mode=0o700,parents=True,exist_ok=True)
            rows.append({"path":name,"directory":True});continue
        assert info.file_size<=64*1024*1024
        expanded+=info.file_size;assert expanded<=128*1024*1024
        data=archive.read(info);assert len(data)==info.file_size
        destination=outdir/p;destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with destination.open("xb") as out:out.write(data)
        os.chmod(destination,0o600)
        row={"path":name,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest(),"crc32":format(info.CRC,"08x")}
        rows.append(row)
        if name.endswith("failure.json") or ("clang-O0" in name and name.endswith((".stderr",".json"))):
            assert len(data)<=65536
            diagnostics.append({"path":name,"text":data.decode("utf-8","strict")})
receipt={"schema":"heptakernel.original-artifact-data-only-read.v1","artifact_id":17150430459,"zip_bytes":total,"zip_sha256":digest.hexdigest(),"root":str(base),"expanded_bytes":expanded,"members":rows,"all_member_crc_checked":True,"compiler_calls":0,"solver_calls":0}
receipt_path=base/"readback.json"
with receipt_path.open("x") as f:json.dump(receipt,f,sort_keys=True,indent=2);f.write("\n")
os.chmod(receipt_path,0o600)
print(json.dumps({"root":str(base),"receipt":str(receipt_path),"zip_bytes":total,"zip_sha256":digest.hexdigest(),"members":len(rows),"expanded_bytes":expanded,"all_member_crc_checked":True,"diagnostics":diagnostics},sort_keys=True))
