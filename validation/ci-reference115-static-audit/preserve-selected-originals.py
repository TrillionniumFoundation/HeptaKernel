#!/usr/bin/env python3
"""Preserve selected original ZIP bytes in separate compiler and trace bundles."""
from pathlib import Path
import base64
import hashlib
import io
import json
import lzma
import tarfile
import zipfile

ROOT=Path('/workspace/scratch/284970d60e09/local-toolchain113/ci-audit115')
ZIP=Path('/workspace/scratch/284970d60e09/ci-reference115/normal-waitid-reference-4a215107.zip')
OUTPUT=ROOT/'retained';OUTPUT.mkdir(exist_ok=True)
inventory=json.loads((ROOT/'zip-member-readback.json').read_text())
audit=json.loads((ROOT/'audit-summary.json').read_text())
assert inventory['status']==audit['status']=='PASS'
members={x['zip_member']:x for x in inventory['members']}
def identity(data):
    return {'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
assert {k:identity(ZIP.read_bytes())[k] for k in ['bytes','sha256']}==inventory['archive']
compiler_names=['build/core-compiler/native-compiler',
    *['build/link-disjoint-compiler/'+n for n in ['compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2']],
    'build/link-disjoint-compiler/candidate/candidate-seed.hepta',
    'build/link-disjoint-compiler/candidate/candidate-self.hepta',
    'build/link-disjoint-compiler/report.json']
prefixes=['build/task-waitid-normal-linux-source-state/',
          'build/task-waitid-normal-linux-commands/',
          'build/task-waitid-normal-linux-observations/',
          'build/task-waitid-normal-linux-prepared/',
          'build/task-waitid-normal-linux-comparison/',
          'build/task-waitid-normal-linux-ci/']
trace_names=[n for n in members if any(n.startswith(p) for p in prefixes) and '/inputs/' not in n
             and n!='build/task-waitid-normal-linux-observations/waitid-normal-host']
trace_names += ['build/task-waitid-normal-step-native/report.json',
                'build/task-waitid-normal-step-native/providers/admission/report.json',
                'build/task-waitid-normal-step-native/providers/owner/report.json',
                'build/core-compiler/bootstrap-report.json','build/kernel-compiler/report.json',
                'build/link-disjoint-compiler/report.json']
plans=[('compiler-inputs',compiler_names),('observation-evidence',trace_names)]
receipts=[]
with zipfile.ZipFile(ZIP) as archive:
    for label,names in plans:
        assert len(names)==len(set(names));names=sorted(names)
        entries=[];objects={}
        for name in names:
            data=archive.read(name);got=identity(data);expected=members[name]
            assert all(got[k]==expected[k] for k in ['bytes','sha256','git_blob_sha1'])
            if label=='observation-evidence':
                assert not data.startswith(b'\x7fELF') and not name.endswith(('.so','.o'))
                if name.endswith('.bin'):
                    assert name in ['build/task-waitid-normal-linux-prepared/seed.bin','build/task-waitid-normal-linux-comparison/seed.bin'] and len(data)==32
            member='objects/'+got['sha256']+'-'+str(got['bytes'])
            if member in objects: assert objects[member]==data
            else: objects[member]=data
            entries.append({'zip_member':name,'original_mode':expected['mode'],'crc32':expected['crc32'],
                            **got,'object_member':member})
        index={'schema':'heptakernel.ci115-selected-original-byte-index.v1','selection':label,
               'source_artifact_id':17207530102,'source_workflow_run_id':50247011571,
               'source_zip':inventory['archive'],'original_files':entries,
               'original_file_count':len(entries),'logical_bytes':sum(x['bytes'] for x in entries),
               'stored_object_count':len(objects),'stored_object_bytes':sum(len(x) for x in objects.values()),
               'deduplication_is_storage_only':True,'restore_each_path_as_separate_regular_file':True,
               'original_report_bytes_preserved':True,'original_report_absolute_paths_modified':False,
               'archived_code_executed':False,'fresh_native_qualification':False,
               'signed_download_urls_included':False}
        index_bytes=(json.dumps(index,indent=2,sort_keys=True)+'\n').encode()
        index_path=OUTPUT/(label+'.index.json');index_path.write_bytes(index_bytes)
        packed=OUTPUT/(label+'.tar.xz')
        with tarfile.open(packed,'w:xz',preset=6,format=tarfile.USTAR_FORMAT) as tar:
            for name,data in [('index.json',index_bytes),*sorted(objects.items())]:
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
                tar.addfile(info,io.BytesIO(data))
        encoded=base64.b64encode(packed.read_bytes());(OUTPUT/(label+'.tar.xz.base64')).write_bytes(encoded)
        decoder=lzma.LZMADecompressor(memlimit=134217728)
        plain=decoder.decompress(packed.read_bytes(),max_length=30000000)
        assert decoder.eof and decoder.unused_data==b''
        checked={}
        with tarfile.open(fileobj=io.BytesIO(plain),mode='r:') as tar:
            all_members=tar.getmembers();assert len(all_members)==len(objects)+1
            assert len({m.name for m in all_members})==len(all_members)
            assert tar.extractfile('index.json').read()==index_bytes
            for member in all_members:
                assert member.isfile()
                if member.name=='index.json': continue
                data=tar.extractfile(member).read();assert data==objects[member.name]
                checked[member.name]=identity(data)
            for entry in entries:
                assert checked[entry['object_member']]=={k:entry[k] for k in ['bytes','sha256','git_blob_sha1']}
                assert tar.extractfile(entry['object_member']).read()==archive.read(entry['zip_member'])
        receipt={'schema':'heptakernel.ci115-selected-original-bundle-readback.v1','status':'PASS','selection':label,
                 'archive':identity(packed.read_bytes()),'utf8_base64':identity(encoded),'index':identity(index_bytes),
                 'original_files_verified':len(entries),'unique_objects_verified':len(objects),
                 'all_original_path_mode_size_sha256_git_sha1_preserved_in_index':True,
                 'every_original_byte_readback_equal_to_source_zip':True,'complete_xz_stream_and_footer_read':True,
                 'trailing_compressed_bytes_rejected':True,'source_reports_reencoded':False,
                 'ci_restored_directory_read_or_written':False,'source_zip_modified':False,
                 'new_hia_native_entries':0,'new_linux_reference_executions':0,'new_saved_verifier_executions':0,
                 'project_code_imports_or_executions':0,'signed_download_urls_included':False,
                 'whole_original_zip_published':False,'fresh_native_qualification':False}
        (OUTPUT/(label+'.readback.json')).write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
        receipts.append(receipt)
plan={'schema':'heptakernel.ci115-artifact-expiry-retention-plan.v1','status':'SELECTED_ORIGINALS_PACKED_AND_FULLY_READ_BACK',
      'compiler_bundle':receipts[0],'observation_bundle':receipts[1],
      'complete_zip_inventory':'zip-member-readback.json','independent_byte_audit':'audit-summary.json',
      'source_commit':'4a215107d1fd2cc458d864a3e51d128de96087a1',
      'source_tree':'61430ae4a54024680004ffbd8094ab2a2c9743f5',
      'source_gate_and_190_native_input_copies_bound_to_source_git':True,
      'all_3677_member_identities_retained':True,
      'entire_3677_member_content_retained':False,
      'excluded_content':['unselected kernel qualification intermediates','normal native component executable and object images','host tool binaries absent from original ZIP'],
      'retained_unique_observation_data':['original Linux binary stdout','original parsed Linux observations and case plan','original paired native attempt/return journal','original compressed native before/after call transcript','original case inventory','all ten workflow command streams and exits','eight Linux command requests/statuses/streams','original CI/source/native/provider/Linux/prepared/comparison/bootstrap reports','original three Linux primary source byte copies'],
      'original_native_component_identities_remain_in_full_inventory_and_reports':True,
      'original_runtime_or_fault_branch_payloads_included':False,
      'binary_images_in_compiler_bundle_are_exact_selected_compiler_inputs_only':True,
      'desktop_reference105_remains_unknown_and_separate':True,
      'fresh_native_qualification':False,'full_linux_acceptance':'HOLD','signed_download_urls_included':False}
(ROOT/'retention-plan.json').write_text(json.dumps(plan,indent=2,sort_keys=True)+'\n')
total=sum(p.stat().st_size for p in ROOT.parent.rglob('*') if p.is_file());assert total<200000000
print(json.dumps({'status':'PASS','bundles':[{'selection':r['selection'],'xz_bytes':r['archive']['bytes'],'base64_bytes':r['utf8_base64']['bytes'],'files':r['original_files_verified'],'unique_objects':r['unique_objects_verified']} for r in receipts],'task_directory_bytes':total}))
