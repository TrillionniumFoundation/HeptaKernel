#!/usr/bin/env python3
"""Build an additions-only merge, except for one reviewed Make include."""
import hashlib
import json
from pathlib import Path

ROOT=Path('/workspace/scratch/284970d60e09')
OUT=Path(__file__).resolve().parent

def read_tree(path):
    value=json.loads(Path(path).read_bytes())
    if 'original_content' in value:value=json.loads(value['original_content'])
    elif 'structuredContent' in value:value=json.loads(value['structuredContent']['content'])
    assert value['truncated'] is False
    leaves={x['path']:{k:x[k] for k in ('path','mode','type','sha')} for x in value['tree'] if x['type']!='tree'}
    assert len(leaves)==sum(x['type']!='tree' for x in value['tree'])
    return value['sha'],leaves

def identity(path):
    raw=Path(path).read_bytes()
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        sha=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

base_sha,base=read_tree(ROOT/'recovery108/integration-tree-get-original.json')
owner_sha,owner=read_tree(ROOT/'publication112/tree-readback-original.json')
archive_sha,archive=read_tree(OUT/'archive-tree-original.json')
archive_base_sha,archive_base=read_tree(ROOT/'integration-plan112/trees/f1f9abe.json')
assert base_sha=='61430ae4a54024680004ffbd8094ab2a2c9743f5' and len(base)==8703
assert owner_sha=='9c536631ac9ab8ec3940e6e9ddcb92e52e55e6f2' and len(owner)==8460
assert archive_sha=='b38c2db4f0a74986f67fc88243708795b842f5d9'
assert archive_base_sha=='30dc9edf3abc9254b55ab92c97e80f34d8ef01e2'
assert all(archive.get(name)==row for name,row in archive_base.items())
archive_new={name:row for name,row in archive.items() if name not in archive_base}
assert all(name.startswith('validation/') for name in archive_new)
owner_new={name:row for name,row in owner.items() if name not in base}
assert len(owner_new)==33
conflicts={name for name in set(owner)&set(base) if owner[name]!=base[name]}
protected={'tests/disk_init_fionbio_usercopy_closure.py':'a17f4da69ae1d71bfe71908465d4659c88b0a9f4',
 'tools/build_disk_init_fionbio_runtime.py':'a7432091711cdcca38826f7fc1423fef519e8fe6',
 'tools/ensure_disk_init_fionbio_runtime.py':'b53a7f96f2ac36f34d77576211477d701e673726'}
assert conflicts=={'Makefile',*protected}
for name,sha in protected.items():assert base[name]['sha']==sha
assert all(name not in base and name not in owner_new for name in archive_new)
elements={**owner_new,**archive_new}
variant=ROOT/'formatter-entry108/variants/integration/Makefile'
original=ROOT/'recovery108/blobs/integration-Makefile.raw'
assert identity(original)['sha']==base['Makefile']['sha']=='f8d24e45d1d622f60b27d0c9b3a462ff41797402'
assert variant.read_bytes()==original.read_bytes()+b'\ninclude tools/task_waitid_siginfo_normal.mk\n'
assert variant.read_bytes().count(b'include tools/task_waitid_admit.mk\n')==1
assert identity(variant)['sha']=='6e7d592054d2c766eb4f34175bc25aeb1ba72f40'
elements['Makefile']=dict(path='Makefile',mode='100644',type='blob',sha=identity(variant)['sha'])

pub=ROOT/'publication112'
commit=json.loads((pub/'commit-create-original.json').read_bytes())['structuredContent']['sha']
ref=json.loads(json.loads((pub/'ref-readback-original.json').read_bytes())['original_content'])
assert commit==ref['object']['sha']=='f2a2ea741c1fc3ddc97ec0345dc35a5eb216203c'
receipt=dict(schema='heptakernel.source-publication-receipt.v1',status='PUSH_AND_COMPLETE_READBACK_PASS',
 repository='TrillionniumFoundation/HeptaKernel',branch='codex/hia-task-wait-observe-284970-candidate97',
 parent='76d5b161212b297046e78a3e7e0be9d66afc0f85',commit=commit,tree=owner_sha,
 verification=json.loads((pub/'tree-verification.json').read_bytes()),native_execution_qualified=False,full_linux_acceptance='HOLD')
(pub/'publication-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
scope=dict(schema='heptakernel.integration114.scope.v1',status='PREPARED_NOT_YET_PUBLISHED',
 base_commit='4a215107d1fd2cc458d864a3e51d128de96087a1',base_tree=base_sha,
 owner_commit=commit,owner_tree=owner_sha,owner_added_paths=sorted(owner_new),
 archive_commit='f44a8253e8b5b1bd800b1f540180418327dafa7d',archive_tree=archive_sha,
 archive_baseline='f1f9abe913d4b083ce3db11f921baa078d027ebf',archive_added_paths=sorted(archive_new),
 protected_root_paths=protected,Makefile_before=identity(original),Makefile_after=identity(variant),
 modified_existing_paths=['Makefile'],deleted_paths=[],
 original_plan_note='The independently reviewed plan covered owner 76d5b161 and archive 30e5db4d. This extension compares their newer complete trees and adds the later formatter entry plus read-only preflight receipts.',
 excluded_old_archive_baseline_preparation_paths=34,
 archive_request_records_are_passive_evidence=True,unknown_jobs_not_relaunched=True,
 native_results_added=0,full_linux_acceptance='HOLD')
(OUT/'integration-scope.json').write_text(json.dumps(scope,sort_keys=True,indent=2)+'\n')
prefix='validation/waitid-owned-components-integration-20261217/batch114/'
files=[('Makefile',variant),
 (prefix+'independent-plan.json',ROOT/'integration-plan112/integration-plan.json'),
 (prefix+'independent-plan.md',ROOT/'integration-plan112/integration-plan.md'),
 (prefix+'independent-tree-comparison.py',ROOT/'integration-plan112/compare-complete-trees.py'),
 (prefix+'excluded-old-baseline-validation.json',ROOT/'integration-plan112/excluded-old-baseline-validation.json'),
 (prefix+'owner-formatter-publication.json',pub/'publication-receipt.json'),
 (prefix+'integration-scope.json',OUT/'integration-scope.json'),
 (prefix+'prepare-integration.py',Path(__file__))]
uploads=[]
for name,path in files:
    row=dict(path=name,mode='100644',type='blob',local_path=str(path.resolve()),**identity(path))
    if name!='Makefile':assert name not in base and name not in elements
    elements[name]={k:row[k] for k in ('path','mode','type','sha')};uploads.append(row)
assert all(elements.get(name,base[name])==base[name] for name in protected)
(OUT/'upload-manifest.json').write_text(json.dumps(uploads,sort_keys=True,indent=2)+'\n')
(OUT/'tree-elements.json').write_text(json.dumps(sorted(elements.values(),key=lambda x:x['path']),sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(base_leaves=len(base),owner_additions=len(owner_new),archive_validation_additions=len(archive_new),
 new_validation_evidence=len(files)-1,element_count=len(elements),new_leaves=len(base)+len(elements)-1,
 changed_old_paths=['Makefile'],preserved_production_conflicts=protected,new_uploads=len(uploads)),sort_keys=True))
