#!/usr/bin/env python3
"""Complete saved FOLD archive custody; no archived code or subject executes."""
import gzip,hashlib,io,json,os,re,resource,stat,sys,tarfile,zipfile
from pathlib import Path,PurePosixPath
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
resource.setrlimit(resource.RLIMIT_FSIZE,(134217728,134217728))
os.umask(0o077)
ROOT=Path(__file__).resolve().parent
OUT=ROOT/'complete-data-readback-2'
OUT.mkdir(mode=0o700)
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


raw=(ROOT/'original-artifact.zip').read_bytes()
need(ident(raw)['bytes']==55338878 and ident(raw)['sha256']=='f3b9e7ffd92a9b2a7ca028a7542c636e78e5ba4822f83dcdd84646039236709a','exact official FOLD ZIP')
zipped,modes,crc={},{},{}
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    need(len(z.infolist())==278,'exact ZIP file count')
    for i in z.infolist():
        safe(i.filename); mode=i.external_attr>>16
        need(not i.is_dir() and i.filename not in zipped and not i.flag_bits&1 and stat.S_IFMT(mode) in (0,stat.S_IFREG) and i.file_size<=67108864,'regular original bounded ZIP')
        b=z.read(i);need(len(b)==i.file_size,'whole original ZIP CRC')
        zipped[i.filename]=b;modes[i.filename]=stat.S_IMODE(mode);crc[i.filename]=format(i.CRC,'08x')
need(sum(map(len,zipped.values()))==77557968,'exact complete original ZIP payload')
packed=zipped['evidence.tar.gz'];manifest=parse(zipped['archive-manifest.json'])
need(ident(packed)=={'bytes':18408147,'sha256':'19edf3ad807ea89e97946c87651ba0a598c049bdf0707355f3857089a660e4a9','git_blob':'efd80a1f37921eb9d6ae1179dadc0a9a99a91849'},'exact original whole gzip')
need(ident(zipped['archive-manifest.json'])['git_blob']=='5ff8bc8b0fe1704721207e3664030cf273815a9d','original manifest')
outer,rows=unpack(packed,manifest);need(len(outer)==18,'exact original18 outer members')
expected={'archive-manifest.json','evidence.tar.gz','transport.json'}; original={};layers={};absent_raw_zip_copies=[]
for name,b in outer.items():
    need(zipped['packet/'+name]==b and modes['packet/'+name]==rows[name]['mode'],'all outer ZIP/TAR copies')
    expected.add('packet/'+name)
    if not any(name.startswith(g+'/') for g in ['objects','source-model','sources','toolchains']):
        need(zipped['run/'+name]==b and modes['run/'+name]==rows[name]['mode'],'all raw root originals')
        original[name]=rows[name];expected.add('run/'+name)
for group,prefix,count in [('objects','objects/',86),('source-model','evidence/source-model/',30),('sources','inputs/',83),('toolchains','toolchains/',49)]:
    m=parse(outer[group+'/archive-manifest.json']);files,rr=unpack(outer[group+'/evidence.tar.gz'],m)
    need(len(files)==count,'original group count')
    for name,b in files.items():
        key=prefix+name
        if 'run/'+key in zipped:
            need(zipped['run/'+key]==b and modes['run/'+key]==rr[name]['mode'],'whole original group ZIP/TAR copy')
            expected.add('run/'+key)
        else:
            need(group=='sources' and name=='.github/workflows/linux-percpu-counter-fold-original-compile.yml','only observed hidden raw workflow copy absent')
            absent_raw_zip_copies.append({'path':'run/'+key,'complete_original_bytes_retained_in_nested_archive':True,**rr[name]})
        original[key]=rr[name]
    layers[group]={'archive':ident(outer[group+'/evidence.tar.gz']),'manifest':ident(outer[group+'/archive-manifest.json']),'regular_members':count,'payload_bytes':sum(map(len,files.values()))}
need(set(zipped)==expected,'all278 exact original ZIP paths accounted')
need(len(absent_raw_zip_copies)==1 and len(original)==258,'one hidden raw ZIP copy absent; all258 original archive members complete')
transport=parse(zipped['transport.json'])
need(transport['archive']==ident(packed) and transport['archive_manifest']==ident(zipped['archive-manifest.json']) and transport['source_commit']=='7013a7b5340dad62bc5b33ff5caffcc5499d543d','original transport context')
need(transport['remote_custody_complete'] is False and transport['artifact_id'] is None,'original prepared descriptor untouched')
for name,row in transport['logged_original_files'].items():
    need(ident(zipped[name])==row,'original complete advertised report')
obj=zipped['run/objects/ordinary/original.o']
need(ident(obj)['git_blob']=='e228854cea6585475f18f3c9af668af2419e8665','existing qualified FOLD object')
for i in (1,2):
    need(zipped['run/objects/ordinary/ordinary-compile-'+str(i)+'.stdout']==obj and zipped['run/objects/ordinary/ordinary-compile-'+str(i)+'.stderr']==b'','both original compiler outputs unchanged')
for name,b in [('evidence.tar.gz',packed),('archive-manifest.json',zipped['archive-manifest.json']),('transport.json',zipped['transport.json'])]:save('original/'+name,b)
result={'schema':'heptakernel.fold-complete-original-archive-data-readback.v1','status':'COMPLETE_ORIGINAL_DATA_CUSTODY_PASS','original_ZIP':ident(raw),'original_archive':ident(packed),'original_manifest':ident(zipped['archive-manifest.json']),'ZIP_files':278,'ZIP_payload_bytes':77557968,'all_ZIP_member_CRCs_verified':True,'CRC_by_path':crc,'complete_gzip_and_USTAR_layers_verified':5,'outer_members':18,'inner_layers':layers,'all_original_raw_identities_and_modes':original,'observed_absent_raw_ZIP_copies':absent_raw_zip_copies,'all258_original_logical_files_retained_in_full_archive':True,'original_FOLD_object':ident(obj),'both_original_compiler_outputs_equal':True,'original_transport_FALSE_fields_preserved':True,'original_model_or_compiler_replayed':False,'new_subject_or_archived_code_executions':0,'live_runtime_qualified':False,'full_Linux_acceptance':'HOLD'}
r=save('data-observation.json',json_bytes(result));print(json.dumps({'status':result['status'],'observation':r,'original_archive':ident(packed),'raw_original_files':len(original)}))
