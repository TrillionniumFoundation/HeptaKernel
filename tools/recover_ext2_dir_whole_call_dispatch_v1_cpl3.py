#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover only exact selected existing R2 compiler/provider and QEMU members.

No new execution, no global packages or old reports are published. All
temporary paths are local; original absolute receipt paths are not reused.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,os,stat,subprocess,tarfile
from pathlib import Path,PurePosixPath

ROOT=Path(__file__).resolve().parents[1]
GRAPH='validation/native-ext2-dir-whole-call-cpl3-20261223/real-cpl3-r2/'
QEMU='validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/'
GRAPH_SHA='5b21030b84fd8c9c2dfb0d76c0400e16a0eb9135ab3955856b5880e3f730ad3c'
GRAPH_MANIFEST_SHA='f2d14a0abe0fb737b5ad9c8d5ac68de6272d2f2635fc2521efcb73598f20194d'
QEMU_SHA='5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e'
QEMU_MANIFEST_SHA='8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb'

def sha(data):return hashlib.sha256(data).hexdigest()

def source(path):
    p=ROOT/path
    if p.is_file():return p.read_bytes()
    return subprocess.check_output(['git','show','HEAD:'+path],cwd=ROOT)

def assemble(directory,prefix,parts,part_prefix,expected,expected_bytes):
    output=directory/'raw-evidence.tar.xz';h=hashlib.sha256()
    with output.open('wb')as f:
        for row in parts:
            raw=source(prefix+part_prefix+row['name'])
            assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            f.write(raw);h.update(raw)
    assert output.stat().st_size==expected_bytes and h.hexdigest()==expected
    return output

def extract(archive,selected,dest,strip=''):
    dest.mkdir(mode=0o700,parents=True,exist_ok=False);seen=set();size=0
    with tarfile.open(archive,mode='r|xz')as tar:
        for member in tar:
            name=member.name.removeprefix('./')
            if name not in selected:continue
            assert member.isfile() and name not in seen
            row=selected[name];mode=row['mode']
            mode=int(mode,8) if isinstance(mode,str) else mode
            assert stat.S_IMODE(member.mode)==stat.S_IMODE(mode)
            raw=tar.extractfile(member).read()
            assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            rel=PurePosixPath(name.removeprefix(strip))
            assert not rel.is_absolute() and '..' not in rel.parts
            path=dest/rel;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            path.write_bytes(raw);os.chmod(path,stat.S_IMODE(mode))
            seen.add(name);size+=len(raw)
            if seen==set(selected):break
    assert seen==set(selected)
    return dict(files=len(seen),bytes=size,all_selected_member_bytes_and_modes_checked=True)

def recover(output):
    os.umask(0o077);output.mkdir(mode=0o700,parents=True,exist_ok=False)
    graph=output/'graph';graph.mkdir()
    parts=json.loads(source(GRAPH+'parts.json'))
    a=assemble(graph,GRAPH,parts['parts'],'parts/',GRAPH_SHA,31272056)
    raw=source(GRAPH+'manifest.json.gz');assert sha(raw)==GRAPH_MANIFEST_SHA
    (graph/'manifest.json.gz').write_bytes(raw)
    files=json.loads(gzip.decompress(raw))['files']
    selected={k:v for k,v in files.items()if k.startswith(('runs/graph-r1/','runs/entry-r1/'))
        or k.endswith(('/compiler-rebuilt-2','/native-compiler-rebuilt-2'))}
    graph_result=extract(a,selected,graph/'extract')
    # The complete compressed archives are byte-bound; only selected payload
    # members are expanded and credited, not every original guest result.
    qemu=output/'qemu';qemu.mkdir()
    parts=json.loads(source(QEMU+'archive-parts.json'))
    assert parts['original']['bytes']==24656740
    b=assemble(qemu,QEMU,parts['parts'],'',QEMU_SHA,24656740)
    raw=source(QEMU+'manifest.json');assert sha(raw)==QEMU_MANIFEST_SHA
    (qemu/'manifest.json').write_bytes(raw)
    files=json.loads(raw)['files'];prefix='payload/r2/qualified-qemu/runtime/'
    selected={k:v for k,v in files.items()if k.startswith(prefix)}
    qemu_result=extract(b,selected,qemu/'runtime',prefix)
    result=dict(status='PASS',graph_archive_sha256=GRAPH_SHA,qemu_archive_sha256=QEMU_SHA,
        graph=graph_result,qemu=qemu_result,new_compilers=0,new_guest_executions=0)
    (output/'recovery.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True,type=Path)
    print(json.dumps(recover(parser.parse_args().output.resolve()),sort_keys=True))
