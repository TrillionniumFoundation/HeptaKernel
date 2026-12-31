import os,sys,json,stat,hashlib

ROOT="/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2-delivery-r1"
CAMPAIGN="/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2"
CAPSULE_SCHEMA="heptakernel.itimerspec64-valid-native-byte-capsule.v1"
IDENTITY_SCHEMA="heptakernel.itimerspec64-valid-part-transfer-identities.v1"
IDENTITY_STATUS="COMPLETE_CAPSULE_PART_BYTE_IDENTITIES_PASS"
PART_BYTES=8388480
MAX_TOTAL=2*1024*1024*1024
MAX_JSON=32*1024*1024
MAX_RANGE=327552
SAFE_INTEGER=(1<<53)-1

def require(condition,message):
    if not condition: raise ValueError(message)

def integer(value,label,lower=0,upper=SAFE_INTEGER):
    require(type(value) is int and lower<=value<=upper,"invalid integer: "+label)
    return value

def decimal(value,label):
    require(type(value) is str and value and value.isascii() and value.isdecimal()
            and (value=="0" or value[0]!="0"),"invalid decimal argument: "+label)
    return integer(int(value),label)

def hex_digest(value,length,label):
    require(type(value) is str and len(value)==length and
            all(c in "0123456789abcdef" for c in value),"invalid digest: "+label)
    return value

def unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,"duplicate JSON key")
        result[key]=value
    return result

def reject_constant(value):
    raise ValueError("non-finite JSON constant")

def strict_json(text):
    require(type(text) is str and len(text.encode("utf-8"))<=MAX_JSON,"JSON limit exceeded")
    return json.loads(text,object_pairs_hook=unique_object,parse_constant=reject_constant)

def sig(st):
    result={"device":st.st_dev,"inode":st.st_ino,"mode":stat.S_IMODE(st.st_mode),
            "bytes":st.st_size,"mtime_ns":str(st.st_mtime_ns),"ctime_ns":str(st.st_ctime_ns)}
    for key in ("device","inode","mode","bytes"): integer(result[key],"stat."+key)
    return result

def validate_sig(row):
    require(type(row) is dict and set(row)==
            {"device","inode","mode","bytes","mtime_ns","ctime_ns"},"invalid stat shape")
    for key in ("device","inode","mode","bytes"): integer(row[key],"stat."+key)
    for key in ("mtime_ns","ctime_ns"):
        value=row[key]
        require(type(value) is str and len(value)<=32 and value and
                str(int(value))==value,"invalid decimal stat nanoseconds")
    return row

def ancestors(path):
    current="/"
    for name in path.split("/")[1:-1]:
        current=os.path.join(current,name)
        ancestor=os.lstat(current)
        require(stat.S_ISDIR(ancestor.st_mode) and not stat.S_ISLNK(ancestor.st_mode),
                "non-directory or symlink ancestor")

def unchanged(path,expected):
    ancestors(path)
    current=os.lstat(path)
    require(stat.S_ISREG(current.st_mode) and sig(current)==expected,
            "ordinary file identity changed")

def read_capsule(path,expected_sha256):
    require(path==ROOT+"/capsule.json","capsule path is outside the fixed delivery")
    hex_digest(expected_sha256,64,"capsule SHA256")
    ancestors(path)
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode)==0o644 and
                0<before.st_size<=MAX_JSON,"capsule is not a bounded ordinary file")
        chunks=[]; remaining=before.st_size
        while remaining:
            chunk=os.read(fd,min(1048576,remaining))
            require(bool(chunk),"short capsule read")
            chunks.append(chunk); remaining-=len(chunk)
        require(os.read(fd,1)==b"","capsule grew during read")
        data=b"".join(chunks)
        after=os.fstat(fd)
    finally:
        os.close(fd)
    require(sig(before)==sig(after),"capsule changed during read")
    unchanged(path,sig(after))
    require(hashlib.sha256(data).hexdigest()==expected_sha256,"capsule SHA256 mismatch")
    document=strict_json(data.decode("utf-8"))
    require(type(document) is dict and document.get("schema")==CAPSULE_SCHEMA and
            document.get("scope")=="FILE_BYTES_AND_METADATA_ONLY" and
            document.get("campaign_root")==CAMPAIGN and
            document.get("qualification_reexecuted") is False,"unexpected capsule identity or scope")
    archive=document.get("archive")
    require(type(archive) is dict and archive.get("format")=="pax" and
            archive.get("compression")=="gzip" and
            integer(archive.get("part_bytes"),"part_bytes")==PART_BYTES,"unexpected archive layout")
    compressed_bytes=integer(archive.get("compressed_bytes"),"compressed bytes",1,MAX_TOTAL)
    compressed_sha256=hex_digest(archive.get("compressed_sha256"),64,"compressed SHA256")
    parts=archive.get("parts")
    require(type(parts) is list and 1<=len(parts)<=(MAX_TOTAL+PART_BYTES-1)//PART_BYTES,
            "invalid part count")
    expected=[]; total=0
    for index,part in enumerate(parts):
        require(type(part) is dict and set(part)=={"path","bytes","mode","sha256","git_blob"},
                "unexpected part identity fields")
        name="complete-evidence.tar.gz.part"+str(index).zfill(4)
        require(part["path"]==name,"part name/order is not the fixed contiguous sequence")
        size=integer(part["bytes"],"part bytes",1,PART_BYTES)
        require(index==len(parts)-1 or size==PART_BYTES,"short nonfinal part")
        require(integer(part["mode"],"part mode")==0o644,"unexpected part mode")
        hex_digest(part["sha256"],64,"part SHA256")
        hex_digest(part["git_blob"],40,"part Git blob")
        expected.append(dict(part,index=index,part_name=name,path=ROOT+"/"+name))
        total+=size
    require(total==compressed_bytes,"part sum differs from compressed size")
    capsule={"path":path,"bytes":len(data),"mode":stat.S_IMODE(after.st_mode),
             "sha256":expected_sha256,
             "git_blob":hashlib.sha1(b"blob "+str(len(data)).encode("ascii")+b"\0"+data).hexdigest(),
             "stat":sig(after)}
    archive_identity={"compressed_bytes":compressed_bytes,"compressed_sha256":compressed_sha256,
                      "part_bytes":PART_BYTES}
    return capsule,archive_identity,expected

def validate_complete(text,capsule,archive,expected):
    document=strict_json(text)
    require(type(document) is dict and set(document)==
            {"schema","status","capsule","archive","part_count","python_executable","python_version","files"},
            "invalid complete-identity report shape")
    require(document["schema"]==IDENTITY_SCHEMA and document["status"]==IDENTITY_STATUS,
            "complete identity status/schema mismatch")
    saved_capsule=document["capsule"]
    require(type(saved_capsule) is dict and set(saved_capsule)==set(capsule),
            "invalid saved capsule identity shape")
    for key in ("bytes","mode"): integer(saved_capsule[key],"saved capsule "+key)
    validate_sig(saved_capsule["stat"])
    require(saved_capsule==capsule,"complete report is bound to another capsule file or generation")
    saved_archive=document["archive"]
    require(type(saved_archive) is dict and set(saved_archive)==set(archive),"invalid archive identity shape")
    for key in ("compressed_bytes","part_bytes"): integer(saved_archive[key],"saved archive "+key)
    require(saved_archive==archive,"complete report archive identity differs")
    require(integer(document["part_count"],"saved part count")==len(expected),"saved part count differs")
    require(all(type(document[key]) is str and document[key] for key in ("python_executable","python_version")),
            "missing complete-reader interpreter record")
    files=document["files"]
    require(type(files) is list and len(files)==len(expected),"saved file count differs")
    for wanted,row in zip(expected,files):
        require(type(row) is dict and set(row)==set(wanted)|{"stat"},"saved part identity shape differs")
        for key in ("index","bytes","mode"): integer(row[key],"saved part "+key)
        require({key:row[key] for key in wanted}==wanted,"saved part order or identity differs")
        validate_sig(row["stat"])
        require(row["stat"]["bytes"]==row["bytes"] and row["stat"]["mode"]==row["mode"],
                "saved stat size/mode differs")
    return files

require(len(sys.argv)==3,"usage: full_identity_reader.py CAPSULE_PATH CAPSULE_SHA256")
CAPSULE,ARCHIVE,EXPECTED=read_capsule(sys.argv[1],sys.argv[2])
stream=hashlib.sha256()
rows=[]
for wanted in EXPECTED:
    path=wanted["path"]
    current="/"
    for name in path.split("/")[1:-1]:
        current=os.path.join(current,name)
        st=os.lstat(current)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise ValueError("non-directory or symlink ancestor")
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("not an ordinary regular file")
        require(before.st_size==wanted["bytes"] and stat.S_IMODE(before.st_mode)==wanted["mode"],
                "declared part size or mode differs before complete read")
        h256=hashlib.sha256()
        h1=hashlib.sha1(b"blob "+str(before.st_size).encode("ascii")+b"\0")
        total=0
        while True:
            chunk=os.read(fd,1048576)
            if not chunk: break
            total+=len(chunk)
            require(total<=wanted["bytes"],"part grew during complete read")
            h256.update(chunk)
            h1.update(chunk)
            stream.update(chunk)
        after=os.fstat(fd)
    finally:
        os.close(fd)
    if sig(before)!=sig(after) or sig(after)!=sig(os.lstat(path)):
        raise ValueError("file identity changed during complete read")
    actual={"index":wanted["index"],"part_name":wanted["part_name"],"path":path,"bytes":total,"mode":stat.S_IMODE(after.st_mode),"sha256":h256.hexdigest(),"git_blob":h1.hexdigest(),"stat":sig(after)}
    for key in ("path","bytes","mode","sha256","git_blob"):
        if actual[key]!=wanted[key]:
            raise ValueError("expected file identity differs: "+key)
    rows.append(actual)
for row in rows: unchanged(row["path"],row["stat"])
unchanged(CAPSULE["path"],CAPSULE["stat"])
require(stream.hexdigest()==ARCHIVE["compressed_sha256"],"concatenated archive SHA256 differs")
print(json.dumps({"schema":IDENTITY_SCHEMA,"status":IDENTITY_STATUS,"capsule":CAPSULE,
                  "archive":ARCHIVE,"part_count":len(rows),"python_executable":sys.executable,
                  "python_version":sys.version,"files":rows},sort_keys=True,separators=(",",":")))
