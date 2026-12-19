import base64, gzip, hashlib, io, json, os, pathlib, stat, tarfile
ROOT=pathlib.Path("/tmp/heptakernel-8180-next-nine-compile-01")
def require(x,m):
    if not x: raise ValueError(m)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read_regular(path,limit=2<<20):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0<=st.st_size<=limit,"bounded regular input")
        chunks=[];left=st.st_size
        while left:
            piece=os.read(fd,min(left,1<<20));require(piece,"complete read")
            chunks.append(piece);left-=len(piece)
        require(os.read(fd,1)==b"","no suffix")
        return b"".join(chunks)
    finally: os.close(fd)
def write_new(path,raw,mode=0o600):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);require(n>0,"complete write");view=view[n:]
        os.fsync(fd)
    finally: os.close(fd)
    require(read_regular(path,16<<20)==raw,"new file readback")
manifest_raw=read_regular(ROOT/"local-inputs.json")
manifest=json.loads(manifest_raw)
inputs={}
for row in manifest["files"]:
    path=pathlib.Path(row["path"])
    require(path.is_relative_to(ROOT/"source-tree"),"fixed input subtree")
    raw=read_regular(path)
    require(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")},"whole input "+str(path))
    inputs[str(path)]=raw
custody=ROOT/"source-tree/validation/new-kernel-compiler-pairs-8180/custody"
am=json.loads(inputs[str(custody/"archive-manifest.json")])
encoded=b"".join(inputs[str(custody/("original-pairs.tar.gz.part-%04d.b64"%i))].strip() for i in (1,2,3))
archive=base64.b64decode(encoded,validate=True)
require(identity(archive)==manifest["compiler_archive"],"complete archive identity")
with gzip.GzipFile(fileobj=io.BytesIO(archive),mode="rb") as stream:
    tar=stream.read((16<<20)+1)
    require(len(tar)<=16<<20 and not stream.read(1),"bounded complete tar")
expected={row["path"]:row for row in am["original_files"]}
require(len(expected)==34 and am["original_file_count"]==34,"exact original file count")
observed=[];compiler=None
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
    members=tf.getmembers();require(len(members)==34,"no archive extras");seen=set()
    for member in members:
        require(member.isfile() and member.name in expected and member.name not in seen,"unique regular member")
        require(member.mode==0o600,"fixed archival mode")
        seen.add(member.name);row=expected[member.name]
        require(member.size==row["bytes"],"exact member extent")
        with tf.extractfile(member) as stream: raw=stream.read(member.size+1)
        ident=identity(raw)
        require(ident=={k:row[k] for k in ("bytes","sha256","git_blob")},"whole archived member "+member.name)
        observed.append({"path":member.name,**ident})
        if member.name==manifest["compiler_member"]: compiler=raw
require(sum(row["bytes"] for row in observed)==4057718==am["original_file_bytes"],"whole aggregate bytes")
require(compiler is not None and identity(compiler)==manifest["compiler"],"exact compiler member")
for path,raw in inputs.items(): require(read_regular(path)==raw,"original input postread")
require(read_regular(ROOT/"local-inputs.json")==manifest_raw,"input manifest postread")
write_new(ROOT/"compiler",compiler,0o500)
report={"schema":"heptakernel.next-nine-local-data-preparation.v1","status":"COMPLETE_INPUTS_AND_ARCHIVE_MEMBERS_VERIFIED","source_snapshot":manifest["fixed_source_snapshot"],"source_tree":manifest["fixed_source_tree"],"input_manifest":identity(manifest_raw),"local_input_count":len(inputs),"local_input_bytes":sum(map(len,inputs.values())),"all_inputs_postread_equal":True,"compressed_archive":identity(archive),"archive_members":observed,"archive_member_count":len(observed),"archive_member_bytes":sum(row["bytes"] for row in observed),"compiler":identity(compiler),"compiler_path":str(ROOT/"compiler"),"method":identity(read_regular(pathlib.Path(__file__))),"compiler_calls":0,"target_object_calls":0,"old_producer_replays":0,"guest_boots":0}
write_new(ROOT/"data-readback.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps({k:report[k] for k in ("status","local_input_count","local_input_bytes","archive_member_count","archive_member_bytes","compiler","compiler_calls","target_object_calls")},sort_keys=True))
