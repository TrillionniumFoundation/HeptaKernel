#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore frozen prepared-heap sources and three inputs into a fresh directory.

Reads/copies ordinary file bytes only. Never imports restored source, executes
a compiler/native subject/guest, reconstructs missing builders, or writes to
the original absolute provenance paths.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

ROOT=Path(__file__).resolve().parents[1]
DEFAULT_CONTRACT=ROOT/'compatibility/disk-init-prepared-heap-inputs-v1.json'
SCHEMA='heptakernel.prepared-heap-isolated-inputs.v1'
SOURCE_ARCHIVE={'bytes':1332380,'sha256':'4ce12f0b45ec53343100e64d769f55c3f8caf1ba8fc969004c559bad9b1b050b'}
EVIDENCE_ARCHIVE={'bytes':4891960,'sha256':'41cb366fd8e5e2a2b662fc7129ff55ef1f36807b5d27c552b6445d1616004c12'}
BASE_INVENTORY_SHA256='9190663ec8f64434f370c16d5cb8b9d1a2510b24d3ece812741c216ead997637'
OVERLAY_PATHS=(
 'tests/disk_init_prepared_heap_reference_v1.py',
 'tests/disk_init_prepared_heap_program_v1.py',
 'tests/disk_init_prepared_heap_observer_helpers_v1.py',
 'tests/disk_init_prepared_heap_observer_v1.py',
 'tests/test_disk_init_prepared_heap_reference_v1.py',
 'tools/author_disk_init_prepared_heap_observer_v1.py',
 'tools/run_disk_init_prepared_heap_guest_v1.py',
 'tools/check_disk_init_prepared_heap_saved_v1.py',
 'tools/disk_init_prepared_heap_replay_contract_v1.py',
 'tests/test_disk_init_prepared_heap_replay_contract_v1.py')
INPUTS={
 'build_report':{'member':'roots/tmp/heptakernel-c60-guest-download/build-report.json',
   'target':'inputs/build-report.json','original_path':'/tmp/heptakernel-c60-guest-download/build-report.json',
   'bytes':4593084,'mode':420,'sha256':'7df733d633f741881cdf187917811a65347cf5c47effcd9d0ee278e6cf248bea'},
 'linked':{'member':'roots/tmp/heptakernel-c60-prepared-runtime-r2/guest.elf',
   'target':'inputs/guest.elf','original_path':'/tmp/heptakernel-c60-prepared-runtime-r2/guest.elf',
   'bytes':3024568,'mode':420,'sha256':'d1400b50aace2fd20ccf71dcc9e71b7b106b9c56c9122527daa18446340bc34f'},
 'image':{'member':'roots/tmp/heptakernel-c60-prepared-runtime-r2/guest32.elf',
   'target':'inputs/guest32.elf','original_path':'/tmp/heptakernel-c60-prepared-runtime-r2/guest32.elf',
   'bytes':3018692,'mode':420,'sha256':'385463f5ae3425d44e5f3aac47e699f3c2c85192d5f841ad3d37f48349031951'}}

def require(condition,message):
    if not condition:raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def _pairs(items):
    result={}
    for key,value in items:
        require(key not in result,'duplicate JSON key: '+key);result[key]=value
    return result

def decoded(raw):
    return json.loads(raw,object_pairs_hook=_pairs)

def safe_name(name):
    require(type(name) is str and 0<len(name)<=4096,'invalid member pathname')
    require('\\' not in name and '\x00' not in name,'non-POSIX member pathname')
    path=PurePosixPath(name)
    require(not path.is_absolute(),'absolute archive pathname')
    require(bool(path.parts) and name==path.as_posix() and all(p not in ('','.','..') and len(p)<=255 for p in path.parts),
            'noncanonical or traversing archive pathname: '+name)
    return name

def file_identity(raw,mode):
    return {'bytes':len(raw),'mode':mode,'sha256':sha(raw)}

def check_identity(value):
    require(type(value) is dict and set(value)=={'bytes','mode','sha256'},'invalid file identity fields')
    require(type(value['bytes']) is int and 0<=value['bytes']<=64*1024*1024,'invalid member size')
    require(type(value['mode']) is int and 0<=value['mode']<=0o777,'special or invalid permission bits')
    digest=value['sha256']
    require(type(digest) is str and len(digest)==64 and all(c in '0123456789abcdef' for c in digest),
            'invalid SHA256')
    return value

def read_regular(path):
    path=Path(path);before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and not path.is_symlink(),'input is not a regular non-link file: '+str(path))
    require(before.st_nlink==1,'hard-linked input file: '+str(path))
    require(before.st_size<=64*1024*1024,'oversized input file: '+str(path))
    descriptor=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
    try:
        opened=os.fstat(descriptor)
        require((opened.st_dev,opened.st_ino)==(before.st_dev,before.st_ino),'input changed before open')
        with os.fdopen(descriptor,'rb',closefd=False) as stream:raw=stream.read()
        after=os.fstat(descriptor)
        fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink)
        require(fields(before)==fields(after) and len(raw)==before.st_size,'input changed while reading')
    finally:os.close(descriptor)
    return raw,stat.S_IMODE(before.st_mode)

def read_child(root,relative):
    safe_name(relative);root=Path(root).resolve(strict=True);current=root
    for part in PurePosixPath(relative).parts[:-1]:
        current=current/part
        require(stat.S_ISDIR(current.lstat().st_mode) and not current.is_symlink(),'symlink/non-directory input ancestor')
    return read_regular(current/PurePosixPath(relative).name)

def verify_archive(raw,expected_files,expected_directories,retain):
    """Validate every member; return only explicitly retained ordinary payloads."""
    require(type(expected_files) is dict and type(expected_directories) is dict,'invalid archive inventory')
    for name,identity in expected_files.items():
        safe_name(name);check_identity(identity)
    for name,mode in expected_directories.items():
        safe_name(name)
        require(type(mode) is int and 0<=mode<=0o777,'invalid directory mode')
    require(not set(expected_files)&set(expected_directories),'file/directory inventory collision')
    require(set(retain)<=set(expected_files),'retained member absent from inventory')
    seen=set();payloads={};unpacked=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as archive:
        for member in archive:
            name=safe_name(member.name)
            require(name not in seen,'duplicate archive member: '+name);seen.add(name)
            require(type(member.mode) is int and 0<=member.mode<=0o777,'special archive permission bits')
            if member.isdir():
                require(name in expected_directories,'unexpected archive directory: '+name)
                require(member.mode==expected_directories[name] and member.size==0,'directory identity mismatch: '+name)
                continue
            require(member.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not member.issparse(),
                    'archive link/special/sparse member: '+name)
            require(name in expected_files,'unexpected archive file: '+name)
            wanted=expected_files[name]
            require(member.size==wanted['bytes'] and member.mode==wanted['mode'],'archive size/mode mismatch: '+name)
            stream=archive.extractfile(member)
            require(stream is not None,'unreadable archive member')
            with stream:payload=stream.read(wanted['bytes']+1)
            require(file_identity(payload,member.mode)==wanted,'archive byte identity mismatch: '+name)
            unpacked+=len(payload)
            if name in retain:payloads[name]=payload
    require(seen==set(expected_files)|set(expected_directories),'missing archive members')
    return payloads,{'regular_files':len(expected_files),'directories':len(expected_directories),'unpacked_bytes':unpacked}

def digest_identity(raw,wanted,label):
    require(type(wanted) is dict and set(wanted)=={'bytes','sha256'},'invalid compressed identity')
    require({'bytes':len(raw),'sha256':sha(raw)}==wanted,label+' size/SHA256 mismatch')

def manifest_files(raw):
    value=decoded(raw)
    require(type(value) is dict and value.get('schema')=='heptakernel.prepared-runtime-stack-recovery-evidence.v1',
            'wrong evidence manifest schema')
    require(type(value.get('files')) is list,'missing evidence inventory')
    files={}
    for item in value['files']:
        require(type(item) is dict and set(item)=={'bytes','member','mode','path','sha256'},'invalid evidence member fields')
        name=safe_name(item['member'])
        require(name.startswith('roots/') and item['path']=='/'+name[len('roots/'):],'noncanonical original provenance')
        require(name not in files,'duplicate evidence manifest member')
        files[name]=check_identity({key:item[key] for key in ('bytes','mode','sha256')})
    return files

def load_contract(path):
    raw,_=read_regular(path);contract=decoded(raw)
    require(type(contract) is dict and contract.get('schema')==SCHEMA+'.contract','wrong recovery contract schema')
    require(contract.get('source_archive')==SOURCE_ARCHIVE and contract.get('evidence_archive')==EVIDENCE_ARCHIVE,
            'changed original archive identity')
    require(contract.get('evidence_manifest')=={'bytes':153730,'sha256':'45851ecbf01d64d15827ec8e52a2e240046fc4a82af713ccc18cca5a62a952c8'},
            'changed published evidence manifest')
    base=contract.get('base_files')
    require(type(base) is dict and len(base)==611,'frozen source must contain 611 files')
    for name,identity in base.items():
        safe_name(name);check_identity(identity)
        require(name.startswith(('tests/','tools/')),'source outside frozen tools/tests')
    require(sha(json.dumps(base,sort_keys=True,separators=(',',':')).encode())==BASE_INVENTORY_SHA256,
            'changed 611-file source inventory')
    require(contract.get('source_directories')=={'repo':448,'repo/tests':448,'repo/tests/fixtures':448,'repo/tools':448},
            'changed original source directory modes')
    require(contract.get('evidence_directories')=={} and contract.get('evidence_files')==496 and
            contract.get('evidence_unpacked_bytes')==41341839,'changed evidence archive geometry')
    overlays=contract.get('overlay_files')
    require(type(overlays) is dict and set(overlays)==set(OVERLAY_PATHS),'changed overlay path set')
    require(not set(base)&set(overlays),'overlay would replace frozen source')
    for name,identity in overlays.items():
        safe_name(name);check_identity(identity);require(identity['mode']==0o600,'changed source overlay mode')
    require(contract.get('overlay_transport_modes')==[384,420],'changed overlay transport-mode policy')
    require(contract.get('inputs')==INPUTS,'changed selected original inputs')
    require(contract.get('restored_source_files')==621,'changed restored source count')
    return contract,raw

def archive_inputs(contract,source_raw,evidence_raw,manifest_raw):
    digest_identity(source_raw,contract['source_archive'],'source archive')
    digest_identity(evidence_raw,contract['evidence_archive'],'evidence archive')
    digest_identity(manifest_raw,contract['evidence_manifest'],'evidence manifest')
    base={'repo/'+name:value for name,value in contract['base_files'].items()}
    source,source_check=verify_archive(source_raw,base,contract['source_directories'],set(base))
    evidence_files=manifest_files(manifest_raw)
    require(len(evidence_files)==contract['evidence_files'],'evidence regular count mismatch')
    for row in contract['inputs'].values():
        require(evidence_files.get(row['member'])=={key:row[key] for key in ('bytes','mode','sha256')},
                'selected input absent or changed in evidence inventory')
    selected={row['member'] for row in contract['inputs'].values()}
    evidence,evidence_check=verify_archive(evidence_raw,evidence_files,contract['evidence_directories'],selected)
    require(evidence_check['unpacked_bytes']==contract['evidence_unpacked_bytes'],'evidence unpacked total mismatch')
    output={}
    for member,payload in source.items():
        relative=member[len('repo/'):];output['source/'+relative]=(payload,contract['base_files'][relative]['mode'])
    for row in contract['inputs'].values():output[row['target']]=(evidence[row['member']],row['mode'])
    return output,{'source':source_check,'evidence':evidence_check}

def overlay_inputs(contract,root):
    payloads={};transport={}
    for name,wanted in contract['overlay_files'].items():
        raw,mode=read_child(root,name)
        require(mode in contract['overlay_transport_modes'],'unexpected overlay checkout mode: '+name)
        require(len(raw)==wanted['bytes'] and sha(raw)==wanted['sha256'],'overlay checkout byte mismatch: '+name)
        payloads['source/'+name]=(raw,wanted['mode'])
        transport[name]=file_identity(raw,mode)
    return payloads,transport

def directory_inventory(files):
    directories={}
    for name in files:
        safe_name(name)
        for parent in PurePosixPath(name).parents:
            if str(parent)!='.':directories[str(parent)]=0o700
    return directories

def create_tree(output,files):
    """Only create a new private tree, never call tar extraction APIs."""
    output=Path(output)
    require(output.name not in ('','.','..'),'invalid output directory')
    parent=output.parent.resolve(strict=True)
    require(parent.is_dir(),'output parent is not a directory')
    output=parent/output.name
    require(not os.path.lexists(output),'output already exists; choose a fresh isolated directory')
    directories=directory_inventory(files)
    require(not set(files)&set(directories),'file/directory target collision')
    # All byte identities are validated before this first mutation.
    output.mkdir(mode=0o700);os.chmod(output,0o700)
    for name in sorted(directories,key=lambda n:(len(PurePosixPath(n).parts),n)):
        (output/name).mkdir(mode=0o700);os.chmod(output/name,directories[name])
    for name,(raw,mode) in sorted(files.items()):
        check_identity(file_identity(raw,mode))
        descriptor=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        try:
            with os.fdopen(descriptor,'wb',closefd=False) as stream:
                stream.write(raw);stream.flush()
            os.fchmod(descriptor,mode)
        finally:os.close(descriptor)
    return output

def tree_inventory(root):
    root=Path(root)
    require(not root.is_symlink() and stat.S_ISDIR(root.lstat().st_mode),'restored root is not a real directory')
    require(stat.S_IMODE(root.lstat().st_mode)==0o700,'restored root mode changed')
    files={};directories={}
    for current,dirnames,filenames in os.walk(root,followlinks=False):
        for name in dirnames:
            path=Path(current)/name;metadata=path.lstat()
            require(stat.S_ISDIR(metadata.st_mode) and not path.is_symlink(),'linked/special restored directory')
            directories[path.relative_to(root).as_posix()]=stat.S_IMODE(metadata.st_mode)
        for name in filenames:
            path=Path(current)/name;raw,mode=read_regular(path)
            files[path.relative_to(root).as_posix()]=file_identity(raw,mode)
    return files,directories

def restored_files(contract,source_raw,evidence_raw,manifest_raw,contract_raw,overlay_payloads):
    files,checks=archive_inputs(contract,source_raw,evidence_raw,manifest_raw)
    require(not set(files)&set(overlay_payloads),'overlay target collision')
    files.update(overlay_payloads)
    files.update({
        'archives/frozen-source-base.tar.xz':(source_raw,0o600),
        'archives/native-evidence.tar.xz':(evidence_raw,0o600),
        'archives/evidence-manifest.json':(manifest_raw,0o600),
        'contract.json':(contract_raw,0o600)})
    return files,checks

def make_report(contract,files,checks,transport):
    require(set(transport)==set(contract['overlay_files']),'missing checkout transport identity')
    for name,row in transport.items():
        check_identity(row);wanted=contract['overlay_files'][name]
        require(row['bytes']==wanted['bytes'] and row['sha256']==wanted['sha256'] and
                row['mode'] in contract['overlay_transport_modes'],'invalid checkout transport receipt')
    return {
        'schema':SCHEMA+'.report','status':'PASS',
        'source_files':len(contract['base_files'])+len(contract['overlay_files']),
        'selected_input_files':len(contract['inputs']),
        'validated_archives':checks,
        'files':{name:file_identity(raw,mode) for name,(raw,mode) in sorted(files.items())},
        'overlay_checkout_files':transport,'overlay_restored_files':contract['overlay_files'],
        'inputs':contract['inputs'],
        'new_guest_executions':0,'new_native_subject_calls':0,'new_hia_compiler_invocations':0,
        'historical_full_build_reader_reexecuted':False,'missing_builders_reconstructed':False,
        'original_absolute_paths_written':False}

def verify_restored(output,contract,contract_raw):
    output=Path(output)
    require(not output.is_symlink(),'linked restored root')
    saved_contract,mode=read_child(output,'contract.json')
    require(mode==0o600 and saved_contract==contract_raw,'stored contract differs from trusted contract')
    raw_report,report_mode=read_child(output,'report.json')
    require(report_mode==0o600,'restoration report mode changed')
    report=decoded(raw_report)
    source,_=read_child(output,'archives/frozen-source-base.tar.xz')
    evidence,_=read_child(output,'archives/native-evidence.tar.xz')
    manifest,_=read_child(output,'archives/evidence-manifest.json')
    overlay={}
    for name,wanted in contract['overlay_files'].items():
        raw,mode=read_child(output,'source/'+name)
        require(file_identity(raw,mode)==wanted,'restored overlay changed: '+name)
        overlay['source/'+name]=(raw,mode)
    files,checks=restored_files(contract,source,evidence,manifest,contract_raw,overlay)
    require(type(report) is dict,'invalid restored report')
    expected_report=make_report(contract,files,checks,report.get('overlay_checkout_files',{}))
    require(report==expected_report and raw_report==encoded(expected_report),'restored report identity/content changed')
    files['report.json']=(raw_report,0o600)
    actual,actual_directories=tree_inventory(output)
    require(actual=={name:file_identity(raw,mode) for name,(raw,mode) in files.items()},'restored file inventory/bytes/modes changed')
    require(actual_directories==directory_inventory(files),'restored directory inventory/modes changed')
    return {'schema':SCHEMA+'.verification','status':'PASS','source_files':report['source_files'],
            'selected_input_files':report['selected_input_files'],'validated_archives':checks,
            'report_sha256':sha(raw_report),'new_guest_executions':0,'new_native_subject_calls':0,
            'new_hia_compiler_invocations':0,'historical_full_build_reader_reexecuted':False}

def restore(source_archive,evidence_archive,evidence_manifest,overlay_root,output,contract,contract_raw):
    # Fail an occupied destination before reading any source; never remove/reuse it.
    require(not os.path.lexists(output),'output already exists; choose a fresh isolated directory')
    source,_=read_regular(source_archive);evidence,_=read_regular(evidence_archive)
    manifest,_=read_regular(evidence_manifest)
    overlays,transport=overlay_inputs(contract,overlay_root)
    files,checks=restored_files(contract,source,evidence,manifest,contract_raw,overlays)
    report=make_report(contract,files,checks,transport);files['report.json']=(encoded(report),0o600)
    destination=create_tree(output,files)
    return verify_restored(destination,contract,contract_raw)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--contract',type=Path,default=DEFAULT_CONTRACT,
                        help='trusted repository contract, never the saved output contract')
    parser.add_argument('--source-archive',type=Path,
                        default=ROOT/'validation/prepared-heap-source-v1-20270102/frozen-source-base.tar.xz')
    parser.add_argument('--evidence-archive',type=Path,
                        default=ROOT/'validation/prepared-runtime-stack-recovery-v2-20270101/native-evidence.tar.xz')
    parser.add_argument('--evidence-manifest',type=Path,
                        default=ROOT/'validation/prepared-runtime-stack-recovery-v2-20270101/manifest.json')
    parser.add_argument('--overlay-root',type=Path,default=ROOT)
    operation=parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--output',type=Path,help='new isolated directory under an existing parent')
    operation.add_argument('--verify-only',type=Path,help='read and verify a previously restored directory')
    args=parser.parse_args(argv)
    try:
        contract,contract_raw=load_contract(args.contract)
        if args.verify_only is not None:result=verify_restored(args.verify_only,contract,contract_raw)
        else:result=restore(args.source_archive,args.evidence_archive,args.evidence_manifest,args.overlay_root,
                            args.output,contract,contract_raw)
    except (OSError,ValueError,TypeError,KeyError,tarfile.TarError) as error:
        print('prepared heap recovery refused: '+str(error),file=sys.stderr);return 1
    print(json.dumps(result,sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
