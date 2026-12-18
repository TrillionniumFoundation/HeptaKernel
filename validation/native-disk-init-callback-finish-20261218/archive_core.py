#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stream an immutable runtime91 evidence archive and verify every logical tar member.

Original files are read only. Content/mode/owner deduplication exists solely as
internal tar hardlinks. No generated kernel or guest code is executed here.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import resource
import sqlite3
import stat
import subprocess
import tarfile
import time

CHUNK = 512 * 1024
LIMIT = 100_000_000
EMPTY_SHA = hashlib.sha256(b'').hexdigest()
REVISION = '20261218T073142Z-fa89a601d3f4'
RUNTIME_SHA = '746ed4f70fd7b58e91cb3c700a189f7de593c425677ed7da1bc34d9335314339'
COMPILERS = ('core-compiler','kernel-compiler','link-views-compiler','link-subviews-compiler',
    'link-disjoint-compiler','syscall-capture-compiler','user-frame-compiler','irq-user-compiler',
    'vm-views-compiler','user-views-compiler','anoncall-compiler')
CAMPAIGNS = ('host','transport','binding','stack','exit-stack-retry','readonly')
PATH_FIELD = re.compile(rb'\{\s*"bytes"\s*:\s*([0-9]+)\s*,\s*"path"\s*:\s*("(?:\\.|[^"\\])*")\s*,\s*"sha256"\s*:\s*"([0-9a-f]{64})"\s*\}')
TOP_FIELD = re.compile(r'^  "([A-Za-z_][A-Za-z_0-9]*)": (.*)$')
TOP_KEYS = {'schema','status','runtime_report','runtime_image','native_report','proof','boots',
    'rejected_controls','rejection_controls','native_linked_object_count','runtime_qualified',
    'full_linux_acceptance','native_entries','total_native_coordinator_calls'}


def sha_stream(handle):
    digest = hashlib.sha256(); size = 0
    while True:
        block = handle.read(CHUNK)
        if not block: break
        digest.update(block); size += len(block)
    return digest.hexdigest(), size


def fingerprint(value):
    return dict(device=value.st_dev,inode=value.st_ino,mode=value.st_mode,uid=value.st_uid,
        gid=value.st_gid,size=value.st_size,mtime_ns=value.st_mtime_ns,ctime_ns=value.st_ctime_ns)


def snapshot(path):
    path = Path(path)
    before = path.lstat(); marker = fingerprint(before)
    mode = stat.S_IMODE(before.st_mode)
    if stat.S_ISREG(before.st_mode):
        with path.open('rb') as handle:
            assert fingerprint(os.fstat(handle.fileno())) == marker, str(path)
            digest, size = sha_stream(handle)
            assert fingerprint(os.fstat(handle.fileno())) == marker, str(path)
        assert size == before.st_size
        kind, target = 'regular', None
    elif stat.S_ISLNK(before.st_mode):
        target = os.readlink(path); data = os.fsencode(target)
        digest, size, kind = hashlib.sha256(data).hexdigest(), len(data), 'symlink'
    elif stat.S_ISDIR(before.st_mode):
        digest, size, kind, target = EMPTY_SHA, 0, 'directory', None
    else:
        raise AssertionError('unsupported original file type: '+str(path))
    assert fingerprint(path.lstat()) == marker, str(path)
    return dict(kind=kind,bytes=size,sha256=digest,mode=mode,uid=before.st_uid,gid=before.st_gid,
                link_target=target,source_stat=marker)


def identity(path):
    value = snapshot(path)
    assert value['kind'] == 'regular', str(path)
    return dict(path=str(Path(path).absolute()),bytes=value['bytes'],sha256=value['sha256'])


def write_json(path, value):
    with Path(path).open('x') as handle:
        json.dump(value,handle,sort_keys=True,indent=2);handle.write('\n')


def summary(path):
    """Read selected top-level fields of the existing pretty-printed reports."""
    result = {}; collecting = None; fragments = []
    with Path(path).open() as handle:
        for line in handle:
            if collecting is not None:
                fragments.append(line)
                if line.rstrip() in ('  },','  }'):
                    result[collecting] = json.loads(''.join(fragments).rstrip().rstrip(','))
                    collecting = None; fragments = []
                continue
            match = TOP_FIELD.match(line)
            if not match or match[1] not in TOP_KEYS: continue
            key, value = match[1], match[2].rstrip().rstrip(',')
            if value == '{': collecting=key;fragments=['{\n']
            else: result[key]=json.loads(value)
    assert collecting is None
    return result


def connection(path):
    db = sqlite3.connect(path)
    db.execute('pragma journal_mode=DELETE')
    db.execute('pragma cache_size=-2048')
    db.execute('pragma temp_store=FILE')
    return db


def initialize(db):
    db.executescript('''
    create table files(path text primary key,archive text unique not null,scope text not null,
        payload text,scanned integer not null default 0);
    create table refs(path text primary key,example text not null);
    create table coverage(path text primary key,status text not null,archive text,example text);
    ''')


def member_name(root, path):
    path = Path(os.path.abspath(path))
    if path.is_relative_to(root): return 'HeptaKernel/'+path.relative_to(root).as_posix()
    return 'external/'+path.as_posix().lstrip('/')


def add(db, root, path, scope):
    path = Path(os.path.abspath(path))
    assert not any(part in ('.git','.ssh','.env','.netrc','id_rsa','id_ed25519','credentials.json') for part in path.parts),str(path)
    assert 'allocator-retry' not in str(path) and 'callback-finish-normal' not in str(path)
    assert '20261218T072820' not in str(path)
    assert path.exists() or path.is_symlink(), str(path)
    db.execute('insert or ignore into files(path,archive,scope) values(?,?,?)',
               (str(path),member_name(root,path),scope))


def walk(db, root, path, scope):
    path = Path(path); add(db,root,path,scope)
    if path.is_dir() and not path.is_symlink():
        with os.scandir(path) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            if name in ('.git','.ssh','.env','.netrc','id_rsa','id_ed25519','credentials.json','__pycache__','.build.lock') or name.endswith('.pyc'): continue
            walk(db,root,path/name,scope)


def path_references(path):
    tail = b''
    with Path(path).open('rb') as handle:
        while True:
            block = handle.read(65536)
            if not block: break
            data = tail + block
            for match in PATH_FIELD.finditer(data):
                value = json.loads(match[2])
                if value.startswith('/'): yield value
            tail = data[-8192:]


def prepare(root, destination, work):
    work.mkdir(parents=True,exist_ok=False)
    db = connection(work/'inventory.sqlite'); initialize(db)
    runtime = root/'build/callback-finish-runtime'
    assert os.readlink(runtime/'current') == 'revisions/'+REVISION+'/build'
    assert [p.name for p in (runtime/'revisions').iterdir()] == [REVISION]
    runtime_report = runtime/'revisions'/REVISION/'build/report.json'
    rid = identity(runtime_report)
    assert rid['sha256'] == RUNTIME_SHA
    observed = summary(runtime_report)
    assert observed['status']=='BUILT' and observed['native_linked_object_count']==91
    assert observed['runtime_qualified'] is False and observed['full_linux_acceptance']=='HOLD'
    qualified = {}
    for name in CAMPAIGNS:
        path = root/('build/callback-finish-'+name+'/report.json')
        value = summary(path)
        assert value['status']=='PASS' and value['full_linux_acceptance']=='HOLD',name
        if name in ('host','transport'):
            assert value['native_report']['path']==str(runtime_report.parent/'native/callback-finish/report.json')
            assert identity(value['native_report']['path'])==value['native_report']
        else: assert value['runtime_report']==rid,name
        qualified[name]=dict(receipt=identity(path),observed=value)
    assert qualified['binding']['observed']['rejected_controls']==62
    assert qualified['stack']['observed']['rejection_controls']==19
    assert qualified['exit-stack-retry']['observed']['rejection_controls']==57
    assert qualified['readonly']['observed']['boots']==12
    selections=[]
    def select(relative,scope='core'):
        path=root/relative;walk(db,root,path,scope)
        selections.append(dict(original_path=str(path),archive_path=member_name(root,path),scope=scope))
    select('build/callback-finish-runtime')
    for name in CAMPAIGNS:
        select('build/callback-finish-'+name)
        log=root/('build/callback-finish-'+name+'.log')
        if log.exists():select(str(log.relative_to(root)))
    select('build/callback-finish-runtime-build-final.log')
    for name in COMPILERS:select('build/'+name,'compilers')
    for relative in ('src','tools','tests','compatibility','arch','docs','.github'):
        select(relative)
    for relative in ('Makefile','README.md','LICENSE'):
        if (root/relative).is_file():select(relative)
    select('.toolchain/environment.sh','environment')
    select('.toolchain/qualified-qemu/runtime','environment')
    select('.toolchain/qualified-qemu/receipt.json','environment')
    select('.toolchain/e2fsprogs/root','environment')
    select('.toolchain/e2fsprogs/packages.json','environment')
    for path in sorted((root/'.toolchain/e2fsprogs').glob('*.deb')):
        select(str(path.relative_to(root)),'environment')
    add(db,root,Path(__file__).resolve(),'core')
    db.commit()
    # Add existing identity-referenced files outside the selected immutable trees.
    # Directory references are catalogued, not recursively expanded without scope.
    while True:
        batch=db.execute("select path from files where scanned=0 and path like '%.json' order by path limit 64").fetchall()
        if not batch:break
        for (filename,) in batch:
            if Path(filename).is_file() and not Path(filename).is_symlink():
                for value in path_references(filename):
                    db.execute('insert or ignore into refs values(?,?)',(value,filename))
            db.execute('update files set scanned=1 where path=?',(filename,))
        db.commit()
        for value,example in db.execute('select path,example from refs where path not in (select path from coverage)').fetchall():
            path=Path(value)
            existing=db.execute('select archive from files where path=?',(value,)).fetchone()
            if existing:status,archive='included',existing[0]
            elif any(token in value for token in ('allocator-retry','callback-finish-normal','20261218T072820')):
                status,archive='excluded-incomplete-or-failed-evidence',None
            elif not (path.is_relative_to(root) or value.startswith(('/usr/bin/','/usr/sbin/','/usr/lib/','/lib/','/lib64/','/opt/codex/runtimes/codex-primary-runtime/dependencies/python/','/workspace/scratch/8fc1ae46a5b3/'))) or any(part in ('.git','.ssh','.env','.netrc','id_rsa','id_ed25519','credentials.json') for part in path.parts):
                status,archive='outside-native-environment-file-scope',None
            elif path.is_file() or path.is_symlink():
                add(db,root,path,'environment' if not path.is_relative_to(root) else 'core')
                status,archive='included-referenced-file',member_name(root,path)
            elif path.is_dir():status,archive='directory-reference-not-expanded',None
            else:status,archive='missing-original-path',None
            db.execute('insert into coverage values(?,?,?,?)',(value,status,archive,example))
        db.commit()
    # Preserve symlink targets that are existing files, without rewriting links.
    for (filename,) in db.execute('select path from files order by path').fetchall():
        path=Path(filename)
        if path.is_symlink():
            resolved=path.resolve()
            if resolved.is_file(): add(db,root,resolved,'environment' if not resolved.is_relative_to(root) else 'core')
    db.commit()
    reference_path=destination/'evidence-core.references.jsonl'
    with reference_path.open('x') as handle:
        for path,status,archive,example in db.execute('select * from coverage order by path'):
            handle.write(json.dumps(dict(original_path=path,status=status,archive_path=archive,example_report=example),sort_keys=True)+'\n')
    scope=dict(schema='heptakernel.runtime91-evidence-core-scope.v1',runtime_report=rid,
        runtime_revision=REVISION,qualified_campaigns=qualified,selections=selections,
        project_root=str(root),git_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
        exclusions=['all allocator-retry outputs','failed/incomplete normal and process campaigns',
            'failed20261218T072820 revision','unreferenced preliminary component/transport attempts',
            'original QEMU tar.gz (verified extracted runtime retained)',
            'e2fsprogs Packages.xz and download HTML index','.git','__pycache__','*.pyc','.build.lock'],
        native_compiler_profile_directories=list(COMPILERS),native_compiler_profiles=11,
        original_project_upstream_directory_present=(root/'.upstream').exists(),
        credential_metadata_review=dict(paths=['.toolchain/environment.sh',
            '.toolchain/qualified-qemu/receipt.json','.toolchain/e2fsprogs/packages.json'],
            credential_assignments_or_signed_queries_found=0,credential_values_printed=False),
        portable_full_bootstrap_claimed=False,complete_host_operating_system_archived=False,
        qualification_is_inherited_from_unchanged_reports=True,new_guest_execution_credit=0,
        full_linux_acceptance='HOLD',references=identity(reference_path),
        external_path_mapping='external/<original absolute path with leading slash removed>',
        manifest_hashes='regular/hardlink file bytes; symlink target bytes; empty payload for directories')
    scope_path=destination/'evidence-core.scope.json';write_json(scope_path,scope)
    add(db,root,reference_path,'core');add(db,root,scope_path,'core')
    db.commit()
    count=0
    for path, in db.execute('select path from files order by archive'):
        value=snapshot(path)
        db.execute('update files set payload=? where path=?',(json.dumps(value,sort_keys=True),path))
        count+=1
        if count%1000==0:db.commit();print(json.dumps(dict(stage='snapshot',members=count)),flush=True)
    db.commit()
    stats=db.execute("select scope,count(*) from files group by scope").fetchall()
    write_json(work/'prepared.json',dict(status='PREPARED',members=count,scopes=stats,
        scope=identity(scope_path),references=identity(reference_path),rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))
    db.close();print(json.dumps(dict(stage='prepared',members=count,scopes=stats)),flush=True)


class HashedReader:
    def __init__(self, handle):
        self.handle=handle;self.digest=hashlib.sha256();self.count=0
    def read(self, size=-1):
        data=self.handle.read(size);self.digest.update(data);self.count+=len(data);return data


def archive_part(db, destination, work, basename, scopes):
    temporary=work/(basename+'.tar.xz')
    manifest=work/(basename+'.manifest.jsonl')
    assert not temporary.exists() and not manifest.exists()
    db.execute('drop table if exists dedup')
    db.execute('create table dedup(digest text,size integer,mode integer,uid integer,gid integer,target text,primary key(digest,size,mode,uid,gid))')
    query='select path,archive,scope,payload from files where scope in ('+','.join('?' for x in scopes)+') order by archive'
    counts=dict(regular=0,hardlink=0,symlink=0,directory=0)
    logical_bytes=stored_bytes=0
    with temporary.open('xb') as output, lzma.LZMAFile(output,'w',format=lzma.FORMAT_XZ,
            check=lzma.CHECK_CRC64,preset=3) as compressed, manifest.open('x') as index:
        with tarfile.open(fileobj=compressed,mode='w|',format=tarfile.PAX_FORMAT,bufsize=CHUNK) as archive:
            for path,name,scope,payload in db.execute(query,tuple(scopes)):
                original=json.loads(payload)
                assert fingerprint(Path(path).lstat())==original['source_stat'],path
                row=dict(original,archive_path=name,original_path=path,scope=scope)
                info=tarfile.TarInfo(name)
                info.mode=original['mode'];info.uid=original['uid'];info.gid=original['gid']
                info.uname='';info.gname='';info.mtime=original['source_stat']['mtime_ns']//1_000_000_000
                info.pax_headers={'mtime':str(original['source_stat']['mtime_ns']/1_000_000_000)}
                if original['kind']=='regular':
                    logical_bytes+=original['bytes']
                    key=(original['sha256'],original['bytes'],original['mode'],original['uid'],original['gid'])
                    prior=db.execute('select target from dedup where digest=? and size=? and mode=? and uid=? and gid=?',key).fetchone()
                    if prior:
                        info.type=tarfile.LNKTYPE;info.linkname=prior[0];info.size=0
                        row.update(kind='hardlink',source_kind='regular',link_target=prior[0])
                        archive.addfile(info);counts['hardlink']+=1
                    else:
                        info.type=tarfile.REGTYPE;info.size=original['bytes']
                        with open(path,'rb') as handle:
                            assert fingerprint(os.fstat(handle.fileno()))==original['source_stat'],path
                            reader=HashedReader(handle);archive.addfile(info,reader)
                            assert reader.count==original['bytes'] and reader.digest.hexdigest()==original['sha256'],path
                            assert fingerprint(os.fstat(handle.fileno()))==original['source_stat'],path
                        db.execute('insert into dedup values(?,?,?,?,?,?)',(*key,name))
                        counts['regular']+=1;stored_bytes+=original['bytes']
                elif original['kind']=='symlink':
                    assert os.readlink(path)==original['link_target'],path
                    info.type=tarfile.SYMTYPE;info.linkname=original['link_target'];info.size=0
                    archive.addfile(info);counts['symlink']+=1
                else:
                    assert original['kind']=='directory'
                    info.type=tarfile.DIRTYPE;info.size=0;archive.addfile(info);counts['directory']+=1
                archive.members.clear()
                assert fingerprint(Path(path).lstat())==original['source_stat'],path
                index.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
                total=sum(counts.values())
                if total%2000==0:
                    print(json.dumps(dict(stage='archive',part=basename,members=total,
                        compressed_bytes=output.tell(),rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)),flush=True)
    db.commit()
    result=dict(name=basename,scopes=list(scopes),member_counts=counts,members=sum(counts.values()),
        logical_regular_bytes=logical_bytes,stored_regular_bytes=stored_bytes,
        duplicate_regular_bytes_saved=logical_bytes-stored_bytes,compression='xz preset3 / CRC64',
        archive=identity(temporary),manifest=identity(manifest))
    print(json.dumps(dict(stage='compressed',part=basename,bytes=result['archive']['bytes'],members=result['members'])),flush=True)
    return result


def verify_part(archive_path, manifest_path, work):
    db=connection(work/('verify-'+Path(archive_path).name+'.sqlite'))
    db.executescript('''drop table if exists expected;drop table if exists observed;
        create table expected(name text primary key,row text not null);
        create table observed(name text primary key,kind text,sha text,bytes integer,mode integer,uid integer,gid integer);
    ''')
    count=0
    with Path(manifest_path).open() as handle:
        for line in handle:
            value=json.loads(line)
            name=value['archive_path']
            assert not name.startswith('/') and '..' not in Path(name).parts
            db.execute('insert into expected values(?,?)',(name,line));count+=1
    db.commit();seen=0;total_bytes=0;counts=dict(regular=0,hardlink=0,symlink=0,directory=0)
    archive_before=identity(archive_path);manifest_before=identity(manifest_path)
    with tarfile.open(archive_path,'r|xz',bufsize=CHUNK) as archive:
        for member in archive:
            stored=db.execute('select row from expected where name=?',(member.name,)).fetchone()
            assert stored is not None,'unexpected member: '+member.name
            row=json.loads(stored[0])
            assert (member.mode,member.uid,member.gid)==(row['mode'],row['uid'],row['gid']),member.name
            if member.isfile():
                assert row['kind']=='regular' and member.size==row['bytes'],member.name
                extracted=archive.extractfile(member)
                assert extracted is not None
                digest,length=sha_stream(extracted);extracted.close()
                assert (digest,length)==(row['sha256'],row['bytes']),member.name
                total_bytes+=length;kind='regular'
            elif member.islnk():
                assert row['kind']=='hardlink' and member.linkname==row['link_target'],member.name
                target=db.execute('select kind,sha,bytes,mode,uid,gid from observed where name=?',(member.linkname,)).fetchone()
                assert target==('regular',row['sha256'],row['bytes'],row['mode'],row['uid'],row['gid']),member.name
                kind='hardlink';digest,length=row['sha256'],row['bytes']
            elif member.issym():
                assert row['kind']=='symlink' and member.linkname==row['link_target'],member.name
                data=os.fsencode(member.linkname);digest,length=hashlib.sha256(data).hexdigest(),len(data)
                assert (digest,length)==(row['sha256'],row['bytes']),member.name
                kind='symlink'
            else:
                assert member.isdir() and row['kind']=='directory' and row['bytes']==0 and row['sha256']==EMPTY_SHA,member.name
                kind='directory';digest,length=EMPTY_SHA,0
            db.execute('insert into observed values(?,?,?,?,?,?,?)',(member.name,kind,digest,length,row['mode'],row['uid'],row['gid']))
            counts[kind]+=1;seen+=1;archive.members.clear()
            if seen%2000==0:db.commit();print(json.dumps(dict(stage='readback',members=seen,part=Path(archive_path).name)),flush=True)
    assert seen==count and db.execute('select count(*) from observed').fetchone()[0]==count
    assert identity(archive_path)==archive_before and identity(manifest_path)==manifest_before
    db.commit();db.close()
    return dict(status='PASS',members=seen,member_counts=counts,regular_payload_bytes_hashed=total_bytes,
        every_regular_payload_sha256_verified=True,every_internal_hardlink_target_sha256_and_mode_verified=True,
        every_symlink_target_verified=True,every_member_accounted_for=True,
        archive_and_manifest_stable_during_readback=True,archive=archive_before,manifest=manifest_before)


def finish(root,destination,work):
    db=connection(work/'inventory.sqlite')
    parts=[archive_part(db,destination,work,'evidence-core',('core','compilers','environment'))]
    if parts[0]['archive']['bytes']>=LIMIT:
        parts=[archive_part(db,destination,work,'evidence-core-runtime',('core','compilers')),
               archive_part(db,destination,work,'evidence-environment',('environment',))]
        if parts[0]['archive']['bytes']>=LIMIT:
            parts=[archive_part(db,destination,work,'evidence-core-runtime-only',('core',)),
                   archive_part(db,destination,work,'evidence-compilers',('compilers',)),parts[1]]
    assert all(part['archive']['bytes']<LIMIT for part in parts),'meaningful parts exceed Git blob budget'
    verified=[]
    for index,part in enumerate(parts):
        final_name='evidence-core' if index==0 else part['name']
        target=destination/(final_name+'.tar.xz')
        target_manifest=destination/(final_name+'.manifest.jsonl')
        assert not target.exists() and not target_manifest.exists()
        Path(part['archive']['path']).rename(target);Path(part['manifest']['path']).rename(target_manifest)
        part['archive']=identity(target);part['manifest']=identity(target_manifest)
        checked=verify_part(target,target_manifest,work)
        assert checked['member_counts']==part['member_counts'] and checked['members']==part['members']
        verified.append(dict(part,verification=checked))
    restored=0
    for path,payload in db.execute('select path,payload from files order by archive'):
        assert snapshot(path)==json.loads(payload),'original changed after archiving: '+path
        restored+=1
        if restored%2000==0:print(json.dumps(dict(stage='source-readback',members=restored)),flush=True)
    assert os.readlink(root/'build/callback-finish-runtime/current')=='revisions/'+REVISION+'/build'
    assert identity(root/('build/callback-finish-runtime/revisions/'+REVISION+'/build/report.json'))['sha256']==RUNTIME_SHA
    scope=json.loads((destination/'evidence-core.scope.json').read_bytes())
    coverage=dict(db.execute('select status,count(*) from coverage group by status'))
    external=[]
    for path,archive,kind in db.execute('select path,archive,scope from files where archive like ? order by archive',('external/%',)):
        external.append(dict(original_path=path,archive_path=archive,scope=kind))
    receipt=dict(schema='heptakernel.runtime91-evidence-core-archive.v1',status='VERIFIED',
        source_scope=identity(destination/'evidence-core.scope.json'),reference_inventory=identity(destination/'evidence-core.references.jsonl'),
        runtime_revision=REVISION,runtime_report=scope['runtime_report'],parts=verified,
        original_sources_reread_after_complete_archive_verification=restored,
        original_files_modified=False,original_files_removed=False,
        deduplication='internal tar hardlinks keyed by SHA256,byte length,mode,uid,gid; original files unchanged',
        original_individual_stat_metadata_preserved_in_manifest=True,
        hardlinked_duplicate_extraction_mtimes_may_coalesce=True,
        external_native_and_environment_files=external,reference_coverage=coverage,
        qualified_campaigns=scope['qualified_campaigns'],native_compiler_profiles=11,
        archived_current_runtime_only=True,failed_and_running_campaigns_excluded=True,
        new_guest_executions=0,portable_full_bootstrap_claimed=False,
        complete_host_operating_system_archived=False,full_linux_acceptance='HOLD',
        max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        archive_limit_bytes=LIMIT,all_archive_parts_below_git_blob_budget=True)
    write_json(destination/'evidence-core.receipt.json',receipt)
    db.close()
    print(json.dumps(dict(status='VERIFIED',parts=[dict(path=p['archive']['path'],bytes=p['archive']['bytes'],sha256=p['archive']['sha256'],members=p['members']) for p in verified],
        original_members=restored,max_rss_kib=receipt['max_rss_kib'],reference_coverage=coverage)),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare','archive','verify'))
    parser.add_argument('--root',type=Path)
    parser.add_argument('--destination',type=Path)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--archive',type=Path)
    parser.add_argument('--manifest',type=Path)
    args=parser.parse_args()
    if args.action=='verify':
        args.work.mkdir(parents=True,exist_ok=True)
        print(json.dumps(verify_part(args.archive,args.manifest,args.work),sort_keys=True))
    else:
        assert args.root and args.destination
        root=args.root.resolve();destination=args.destination.resolve();work=args.work.resolve()
        assert destination.is_relative_to(root/'validation') and work.is_relative_to(root/'build')
        if args.action=='prepare':prepare(root,destination,work)
        else:finish(root,destination,work)


if __name__=='__main__':main()
