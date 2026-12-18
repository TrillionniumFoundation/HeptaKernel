"""Pure saved-byte packing regression; no collector loading or child processes."""
from pathlib import Path,PurePosixPath
import gzip,hashlib,io,json,os,re,stat,sys,tarfile,zipfile,zlib
MAX_MEMBER_BYTES=64*1024*1024
MAX_ARCHIVE_BYTES=128*1024*1024
MAX_ARCHIVE_FILES=96
def need(ok, message):
    if not ok:
        raise ValueError(message)



def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}



def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")



def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw



def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current



def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail



def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise



def exact_id(item):
    result = {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}
    need(type(result['bytes']) is int and result['bytes'] >= 0
         and re.fullmatch(r'[0-9a-f]{64}', result['sha256'])
         and re.fullmatch(r'[0-9a-f]{40}', result['git_blob']), 'complete frozen identity')
    return result



def checked_name(value):
    need(type(value) is str and value and "\\" not in value and "\0" not in value,
         "normalized relative member name")
    item = PurePosixPath(value)
    need(not item.is_absolute() and item.as_posix() == value
         and all(p not in ("", ".", "..") for p in item.parts), "canonical member name")
    return value



def archive_original_group(run, output, original_members):
    """Pack exact original paths directly; create no duplicate raw group tree."""
    need(run.is_dir() and not run.is_symlink(), "regular original run root")
    need(type(original_members) is dict
         and 0 < len(original_members) <= MAX_ARCHIVE_FILES,
         "bounded nonempty exact original group")
    selected = {}
    for name, row in sorted(original_members.items()):
        checked_name(name)
        need(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"}
             and row["mode"] in (0o500, 0o600),
             "complete original group identity and inert data mode")
        selected[name] = {**exact_id(row), "mode": row["mode"]}
    need(sum(row["bytes"] for row in selected.values()) <= MAX_ARCHIVE_BYTES,
         "unchanged original group payload cap")

    def selected_inventory():
        current = {}
        for name, wanted in selected.items():
            path = safe_path(run, name)
            raw = read(path)
            row = {**identity(raw), "mode": stat.S_IMODE(path.lstat().st_mode)}
            need(row == wanted, "same complete original group bytes and mode")
            current[name] = row
        return current

    before = selected_inventory()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            path = safe_path(run, name)
            raw = read(path)
            need(identity(raw) == exact_id(row)
                 and stat.S_IMODE(path.lstat().st_mode) == row["mode"],
                 "original group member stable before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(selected_inventory() == before, "original group stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(safe_path(run, member.name)), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before and selected_inventory() == before,
         "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.vm-stat-account-linked99-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw



TASK=Path('/tmp/heptakernel-8180-graph-direct-packing')
RECOVERY=Path('/tmp/heptakernel-8180-vm-linked99-recovery')
ZIP=RECOVERY/'original-artifact.zip'
OUTPUT=TASK/'saved-data-regression-01'
PREFIX='__w/_temp/heptakernel-vm-stat-account-linked99-graph/'
LABELS=('restored-parent-a','restored-parent-b','restored-other','environment',
        'graph-objects-a','graph-objects-b','graph-other')
COUNTS=(64,49,60,24,64,35,60)
need(not OUTPUT.exists(),'fresh saved-data-only output')
OUTPUT.mkdir(mode=0o700)
zip_bytes=ZIP.read_bytes()
need(len(zip_bytes)==51183262 and hashlib.sha256(zip_bytes).hexdigest()==
     '153256ee952c3ccd46372f8b9075a0281908e4d388ef47386bfc18941f4564ed',
     'complete immutable original ZIP identity')
original_zip_identity=identity(zip_bytes)
del zip_bytes
rows={}
with zipfile.ZipFile(ZIP) as z:
    infos=z.infolist()
    need(len(infos)==805 and len({i.filename for i in infos})==805,
         'all original805 unique ZIP files')
    for info in infos:
        need(info.filename.startswith(PREFIX),'the exact unique original ZIP prefix')
        name=info.filename[len(PREFIX):]
        checked_name(name)
        need(not info.is_dir() and not stat.S_ISLNK(info.external_attr>>16)
             and info.file_size<=MAX_MEMBER_BYTES,'original bounded regular ZIP file')
        raw=z.read(info)
        need(len(raw)==info.file_size,'whole original ZIP member and CRC readback')
        mode=stat.S_IMODE(info.external_attr>>16)
        need(mode in (0o500,0o600),'exact original inert member modes')
        rows[name]={**identity(raw),'mode':mode}
        if name.startswith('run/'):
            path=OUTPUT/name
            save(path,raw)
            path.chmod(mode)
            need(read(path)==raw and stat.S_IMODE(path.stat().st_mode)==mode,
                 'same original byte and mode snapshot')
    need(sum(r['bytes'] for r in rows.values())==114730389,
         'complete measured original ZIP payload')
    need(sum(n.startswith('run/') for n in rows)==394,'all pre-parent raw originals')
    duplicates={n:r for n,r in rows.items() if n.startswith('groups/')}
    need(len(duplicates)==356 and sum(r['bytes'] for r in duplicates.values())==40336190,
         'all and only original356 duplicated raw copies')
    for name,row in duplicates.items():
        original='run/'+name.split('/',2)[2]
        need(rows[original]==row,'exact duplicate equals retained original including mode')
    group_results=[]
    for label,count in zip(LABELS,COUNTS):
        original_gzip=z.read(PREFIX+'packet/'+label+'/evidence.tar.gz')
        original_manifest_raw=z.read(PREFIX+'packet/'+label+'/archive-manifest.json')
        manifest=json.loads(original_manifest_raw)
        need(identity(original_gzip)==manifest['archive'] and len(manifest['members'])==count,
             'original complete nested archive identity')
        for name,row in manifest['members'].items():
            need(rows['run/'+name]==row,'original manifest agrees with raw run byte and mode')
        reproduced,observed,manifest_raw=archive_original_group(
            OUTPUT/'run',OUTPUT/'reproduced-packet'/label,manifest['members'])
        original_tar=gzip.decompress(original_gzip)
        reproduced_tar=gzip.decompress(reproduced)
        need(original_tar==reproduced_tar,'entire original USTAR byte stream reproduced')
        need(observed['members']==manifest['members'],
             'every original name byte length SHA Git and mode preserved')
        group_results.append({'label':label,'members':count,
          'payload_bytes':sum(r['bytes'] for r in observed['members'].values()),
          'original_gzip':identity(original_gzip),'reproduced_gzip':identity(reproduced),
          'compressed_bytes_identical':reproduced==original_gzip,
          'original_complete_TAR':identity(original_tar),
          'complete_TAR_bytes_identical':True,'all_member_identity_modes_identical':True})
    for name,row in rows.items():
        if name.startswith('run/'):
            p=OUTPUT/name
            need({**identity(read(p)),'mode':stat.S_IMODE(p.stat().st_mode)}==row,
                 'all394 originals unchanged after every archive')
    environment=json.loads(z.read(PREFIX+'run/environment/observation.json'))
    sources={n:row for n,row in rows.items() if n.startswith('run/inputs/')}
    need(len(sources)==30,'complete original checkout roles')
    checkout=sum(r['bytes'] for r in sources.values())
    setup=environment['all_seven_setup_original_files']
    need(len(setup)==7,'complete original seven setup records')
    for name,row in setup.items():
        need(exact_id(row)==exact_id(rows['run/environment/setup/'+name]),
             'external setup identity equals its preserved original copy')
    setup_bytes=sum(r['bytes'] for r in setup.values())
    alias=environment['original26_requested_payload_bytes']-environment['canonical_payload_bytes']
    need(checkout==5078225 and setup_bytes==27595 and alias==5397320,
         'same complete original external and alias charges')
    extra=checkout+setup_bytes+13854720+alias
    old_payload=sum(r['bytes'] for r in rows.values())
    retained=old_payload-sum(r['bytes'] for r in duplicates.values())
    budget={'original_failed_ZIP_output_files':805,'original_failed_output_payload_bytes':old_payload,
      'duplicate_raw_group_files':356,'duplicate_raw_group_payload_bytes':40336190,
      'same_failed_package_without_those_copies_files':449,
      'same_failed_package_without_those_copies_payload_bytes':retained,
      'checkout_original_bytes':checkout,'external_setup_original_bytes':setup_bytes,
      'five_original_TAR_charge_bytes':13854720,'environment_alias_charge_bytes':alias,
      'original_failed_package_charged_bytes':old_payload+extra,
      'retained_saved_package_charged_bytes':retained+extra,
      'unchanged_global_cap_bytes':MAX_ARCHIVE_BYTES,
      'retained_saved_package_unused_bytes':MAX_ARCHIVE_BYTES-retained-extra,
      'is_new_collector_run_or_success_receipt':False,
      'new_collector_future_complete_budget_still_enforced':True,
      'missing_final_parent_copies_and_descriptor_not_in_failed_ZIP':True}
    need(old_payload+extra>MAX_ARCHIVE_BYTES and retained+extra<=MAX_ARCHIVE_BYTES,
         'saved-byte budget isolates the observed duplicate-copy failure')
    report={'schema':'heptakernel.linked99-direct-packing-saved-data-regression.v1',
      'status':'SAVED_DATA_PACKING_REGRESSION_PASS','original_CI_conclusion':'failure',
      'original_failure_not_promoted':True,'original_ZIP':original_zip_identity,
      'all_original805_members_fully_read_CRC_hashed':True,
      'original805_payload_bytes':old_payload,'duplicate356_equal_original_run':True,
      'exact_new_data_helper_used':True,'collector_module_loaded':False,
      'archive_helper_source':identity((TASK/'source/archive_original_group.py.txt').read_bytes()),
      'collector_source':identity((TASK/'source/check_disk_init_vm_stat_account_linked_graph_ci.py.in').read_bytes()),
      'reproduction_script':identity(Path(__file__).read_bytes()),
      'python':sys.version,'zlib_compile_version':zlib.ZLIB_VERSION,'zlib_runtime_version':zlib.ZLIB_RUNTIME_VERSION,
      'seven_complete_original_TARs_and_members_preserved':group_results,
      'no_raw_groups_directory_created':not (OUTPUT/'groups').exists(),
      'all394_original_snapshots_reread_after_packing':True,
      'saved_data_budget':budget,'new_linker_compiler_HIA_Inspector_Analyzer_native_calls':0,
      'new_CI_execution':False,'full_linux_acceptance':'HOLD'}
    save(OUTPUT/'report.json',serialized(report))
    print(json.dumps({'status':report['status'],'report':identity(read(OUTPUT/'report.json')),
      'seven_TARs_exact':True,'removed_duplicate_bytes':40336190,'budget':budget},sort_keys=True))
