#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extract one saved owned-byte fixture after strict complete original readback."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]
ZIP_SHA='a4c1efabca570808741cfa5cda6029078857287a9171a8930d2483329be32948'
INDEX_SHA='9031f0a2eed1338dcd7bbaa45ccdc28074d75c23817d00ab9d9e1da9d91c4103'
TAR_SHA='a43860e71d7d68545dbac6b5ffe27cdb739c66a5460d575ff5292b28bf4a1f32'
BUILD_SHA='f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47'
ARCHIVE='runtime105-guest-resume-52949703838-1.tar.xz'
TARGETS={'execution/source-runtime-report.json','execution/report.json',
         'execution/runtime/pc-a/report.json','execution/runtime/pc-a/kernel-memory.bin'}
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zip',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    reader=ROOT/'tools/restore_hia_runtime105_checkpoint_v1.py'
    spec=importlib.util.spec_from_file_location('strict_checkpoint_reader',reader)
    strict=importlib.util.module_from_spec(spec);spec.loader.exec_module(strict)
    original=strict.regular(a.zip)
    assert original['bytes']==96962344 and original['sha256']==ZIP_SHA
    with zipfile.ZipFile(a.zip) as z:
        info=z.infolist()
        assert len(info)==2 and {i.filename for i in info}=={ARCHIVE,ARCHIVE+'.index.json'}
        assert all(not i.is_dir() and not (i.flag_bits&1) for i in info)
        raw=z.read(ARCHIVE+'.index.json')
        assert len(raw)==1175996 and sha(raw)==INDEX_SHA
        index=strict.parse(raw)
        assert index['schema']=='heptakernel.runtime105-failed-guest-resume-archive.v1'
        assert index['status']=='ARCHIVE_READBACK_PASS'
        assert index['root_mode']==448
        assert index['archive']['sha256']==TAR_SHA and index['archive']['bytes']==95785944
        assert index['payload']=={'members':5697,'bytes':633719842}
        for name,row in index['files'].items():
            strict.safe(name)
            assert row['kind'] in ('file','directory')
            assert type(row['mode']) is int and 0<=row['mode']<=0o777
        (a.output/(ARCHIVE+'.index.json')).write_bytes(raw)
        with z.open(ARCHIVE) as source,(a.output/ARCHIVE).open('xb') as sink:
            h=hashlib.sha256();count=0
            while block:=source.read(1024**2):
                sink.write(block);h.update(block);count+=len(block)
            assert count==95785944 and h.hexdigest()==TAR_SHA
        os.chmod(a.output/ARCHIVE,index['archive']['mode'])
    selected=a.output/'selected';selected.mkdir()
    identities={}
    def consume(name,row,stream):
        if stream is None:return
        sink=None
        if name in TARGETS:
            path=selected/name;path.parent.mkdir(parents=True,exist_ok=True);sink=path.open('xb')
        h=hashlib.sha256();count=0
        try:
            while block:=stream.read(1024**2):
                count+=len(block);h.update(block)
                if sink is not None:sink.write(block)
        finally:
            if sink is not None:sink.close()
        assert count==row['bytes'] and h.hexdigest()==row['sha256'],name
        if name in TARGETS:
            os.chmod(selected/name,row['mode'])
            identities[name]=dict(member=name,bytes=count,sha256=h.hexdigest(),mode=row['mode'])
    all_members=strict.visit_archive(a.output/ARCHIVE,index['files'],consume)
    assert all_members==index['payload'] and set(identities)==TARGETS
    assert strict.regular(a.zip)==original
    (a.output/'strict-archive-transport.json').write_text(json.dumps(dict(
        status='ARCHIVE_READBACK_PASS',original_zip=original,payload=all_members,
        archive_sha256=TAR_SHA,index_sha256=INDEX_SHA,selected=identities,
        complete_single_xz_and_tar_end=True),indent=2,sort_keys=True)+'\n')
    build_raw=(selected/'execution/source-runtime-report.json').read_bytes()
    assert sha(build_raw)==BUILD_SHA and len(build_raw)==6907194
    build=strict.parse(build_raw)
    report=strict.parse((selected/'execution/runtime/pc-a/report.json').read_bytes())
    dump=report['machine']['dumps']['kernel-memory']
    identity=identities['execution/runtime/pc-a/kernel-memory.bin']
    assert all(dump['file'][k]==identity[k] for k in ('bytes','sha256'))
    assert dump['file']['path'].endswith('/execution/runtime/pc-a/kernel-memory.bin')
    syms=build['proofs']['physical_binding']['symbols']
    raw=(selected/'execution/runtime/pc-a/kernel-memory.bin').read_bytes()
    address=syms['system_context'];offset=address-dump['address']
    assert 0<=offset and offset+65600<=len(raw)
    window=raw[offset:offset+65600]
    assert window[:8]==b'HKVMC001'
    assert window[10240:10752]==bytes(512),'new record was not an unused original byte region'
    compressed=lzma.compress(window,format=lzma.FORMAT_XZ,preset=9)
    (a.output/'runtime105-current-mm-owned-bytes-v1.bin.xz').write_bytes(compressed)
    source_inputs=build['source_inputs']
    required={'src/disk_init_usercopy_plan.hepta','src/disk_init_anon_ownership.hepta'}
    bound={}
    assert type(source_inputs) is dict
    for source_name,row in source_inputs.items():
        path=row['path']
        for wanted in required:
            if path.endswith('/'+wanted):
                assert wanted not in bound
                assert source_name==wanted
                actual=(ROOT/wanted).read_bytes()
                assert row['bytes']==len(actual) and row['sha256']==sha(actual)
                bound[wanted]=row
    assert set(bound)==required
    record=dict(schema='heptakernel.current-mm-saved-owned-bytes.v1',
        status='READONLY_SAVED_BYTES_PASS',github_run=52949703838,artifact_id=18326623437,
        original_zip=original,index=dict(bytes=1175996,sha256=INDEX_SHA),
        archive=dict(bytes=95785944,sha256=TAR_SHA),complete_archive=all_members,
        all_members_bytes_modes_and_kinds_checked=True,strict_single_xz_and_tar_end=True,
        strict_reader=dict(path='tools/restore_hia_runtime105_checkpoint_v1.py',
                           bytes=reader.stat().st_size,sha256=sha(reader.read_bytes())),
        selected=identities,source_bindings=bound,
        window=dict(bytes=len(window),sha256=sha(window),symbol='system_context',
                    physical_address=address,dump_offset=offset,
                    compressed_bytes=len(compressed),compressed_sha256=sha(compressed)),
        original_unused_record=dict(offset=10240,bytes=512,all_zero=True),
        original_build=dict(status=build['status'],runtime_qualified=build['runtime_qualified'],
                            guest_executions=build['guest_executions']),
        qualification_scope='Original saved runtime105 only. New current-MM inputs are explicitly derived owned bytes.',
        new_guest_executions=0,new_native_subject_calls=0,observer_reexecution=False)
    (a.output/'runtime105-current-mm-owned-bytes-v1.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status=record['status'],complete_archive=all_members,window=record['window']),sort_keys=True))


if __name__=='__main__':main()
