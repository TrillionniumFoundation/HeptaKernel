from pathlib import Path
import gzip,hashlib,json,os,tarfile,time
os.umask(0o077)
base=Path('/home/qq/heptakernel-2a79-20261221/tls-taskpair-v2');pub=base/'publish-pair-r1';out=base/'root-pair-capsule-review-r1';out.mkdir()
sha=lambda b:hashlib.sha256(b).hexdigest()
git=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
expected_files=[{"repo_path":"tools/author_default_task_tls_authority_v2.py","bytes":11411,"sha256":"12ba8adae1e372cbcd3949a45eeb80c959ac60b982a6d3c1734987a668e79730","git_blob":"c5ee147a6e672c3b3514cbcebe47d453d0c9d29c"},{"repo_path":"src/default_task_tls_authority_v2.hepta","bytes":134181,"sha256":"c94a7f1884b4bb2ceeba90028437966ba9a6689777e67e7185c5c23103929d62","git_blob":"15e664802e5fd7292b932295a0f24c8c8bada677"},{"repo_path":"compatibility/default-task-tls-authority-v2-abi.json","bytes":51137,"sha256":"872091a6d0f49a6adff5a172bba22ac0d5e67f128ea518ca04f5074ada605a3c","git_blob":"ef880ecfc24d5f181bbecab24ca5519a31e3ee6b"},{"repo_path":"tests/default_task_tls_authority_v2_build_support.py","bytes":9334,"sha256":"4a1fa241a8e439d802d411794c3dc9ad2ea374363653245b040faa790e29806d","git_blob":"8c711a54b282fca2ff13be53f276bf2f0da70532"},{"repo_path":"tests/default_task_tls_authority_v2_oracle.py","bytes":8946,"sha256":"5c3883762e5fe3457db79bcd09eede129c517caed091ed4a91582aa7d746d5cd","git_blob":"9a78b47153029e04e4ba15ce454c6f28e825fc74"},{"repo_path":"tests/test_default_task_tls_authority_v2_host.py","bytes":12898,"sha256":"04638ac565af5c15fc0419e2ac9c1b040be58ab6f281b8598123fbbe22cee30d","git_blob":"7cc483d66683fd277e667b4dfe37c7b7b3e6bc5b"},{"repo_path":"tests/tls_taskpair_transport_v2_build_support.py","bytes":10938,"sha256":"f5ca958d3e01ac1a461b9b7721c0c740fb812dbcc998fe03448f6ddf4c5967db","git_blob":"e3e231a222c76735a15433bdfba898f6b24a525c"},{"repo_path":"tests/test_tls_taskpair_v2.py","bytes":53554,"sha256":"99db218e037984598afb8ab36a4d9da2d063c98da5ea9244437a378f29bf3ce8","git_blob":"1131de645cc14899c392c13a1afc76f8ee532c9f"},{"repo_path":"tests/fixtures/tls_taskpair_v2.S","bytes":26876,"sha256":"bda76233e837a9ea765ba69f59c8e1a39dbaf1a9f8e2c3a757fe2f05778435c8","git_blob":"36d90c48a0b88baef3891f14fb8c238b6b73fa24"},{"repo_path":"tests/fixtures/tls_taskpair_v2.ld","bytes":1142,"sha256":"2a9893da8f520abebf99992bb39eeaa1fb942636f194f7a50fc2c18b89b3bd85","git_blob":"82bb297910bbfd8251dc620d19d5d0e4f448e315"},{"repo_path":"docs/native-tls-taskpair-cpl3-v2.md","bytes":10525,"sha256":"3107c1faaf307bb702d5ab44cbf971ff3ee19f42915ef9cb635236f1fc48e3a2","git_blob":"cbc2ca8c930e10404f851db152039dfebebe812b"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/native-report.json.gz","bytes":34478,"sha256":"0d79bca60ccabab553edab595ec6da670cca53febb2b75d656f11e3f28c3a80a","git_blob":"d4b01f4b049198edc49e997188960eda3a20dc91"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/host-report.json.gz","bytes":23972,"sha256":"9ab89a9ee3dab3bd9e11cc3ba32c71afe558a10be1e02556b177bd03997d5e27","git_blob":"30a43ffc36c3d488e91ab4d51a3824978d0b90a5"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/transport-report.json.gz","bytes":25243,"sha256":"da3595e33371315cc4a04b9942d5b14669253b9c30b31ffb96e5f6d1ec42b8b2","git_blob":"79418f8e58a4e5716b8feaa0ab1c8f13e9a04752"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/guest-report.json.gz","bytes":57621,"sha256":"883ddb1508fb8c137f7edc84ed636836b4aa04af0c948ca3ec88b21c5d3b887c","git_blob":"6fd4d90c614f6279472543958a4fc7d0d9e6e3c0"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/independent-readback.json.gz","bytes":22183,"sha256":"1afa7b1a80af8801629a6a4b7f65686b0fb7f6d72b4a906b7acc21d0fa3efae9","git_blob":"d5bd7834bcb1494d0e82f0e439c22a80f758f792"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/calls.jsonl.gz","bytes":239007,"sha256":"750f3cc81f8e4ca17ada1e91d0d56743aaed333f6d95e3c9175925ad90e4b2c7","git_blob":"e168d9ba0e6c36c052fcf90d85d42579338d6545"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/pc-capture.bin.gz","bytes":125623,"sha256":"9243d03d4c3b8ce4f3ba428e14dc3572f82a65190445b3a0ce76eca39e7bd3c5","git_blob":"8193eabb15e66996e591243c814b9ef1d8f7c416"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/q35-capture.bin.gz","bytes":125623,"sha256":"9243d03d4c3b8ce4f3ba428e14dc3572f82a65190445b3a0ce76eca39e7bd3c5","git_blob":"8193eabb15e66996e591243c814b9ef1d8f7c416"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/complete-native-capsule.tar.xz","bytes":8077208,"sha256":"002ce8f2f8f56b5b4f99c26cfd69006fe9add6030468811e274a49c22d0e534e","git_blob":"082cfc0a07e6a2059af3eb10bcbf4b53c11b691d"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/capsule-manifest.json","bytes":1877104,"sha256":"2f71894ecb6f1df4be210823894c6b6c99f4808f27036fd0eb2630ffd82e3157","git_blob":"9555a82ac699cbd923af509a6b96f5bc20037371"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/capsule-readback.json","bytes":597,"sha256":"1ec185d0b31d14ffd50d099aef51d9513356d5b4414a21cdd32a584fcd40d031","git_blob":"d980ea7cde5e89cf8bdba827f861bb78b851dbb2"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/publication.json","bytes":14309,"sha256":"4e1d45504d136cf0037c866244715421b65958d0844c90ea60897ad1c4839b29","git_blob":"104beb91bcf973444a7f208d1f3d032a5b77b81d"},{"repo_path":"validation/tls-taskpair-cpl3-v2-20261221/README.md","bytes":4530,"sha256":"22888d9042ac936bab84314cdcc2918e9d32ffbf2ab434b08e485ab83a420f61","git_blob":"6560929c7df2273ffd67af6f7033fdc22be5f656"}]
report=dict(schema='heptakernel.tls-taskpair-v2-root-capsule-review.v1',status='FAIL',new_subject_calls=0,new_guest_executions=0,default_runtime_connected=False,full_linux_acceptance='HOLD',started_unix=time.time())
try:
 manifest=json.loads((pub/'upload-manifest.json').read_bytes());rows={r['repo_path']:r for r in manifest['files']};checked=[]
 assert len(rows)==len(expected_files)==24
 for e in expected_files:
  r=rows[e['repo_path']]
  assert {k:r[k] for k in e}==e
  p=Path(r['local_path']);b=p.read_bytes()
  assert len(b)==r['bytes'] and sha(b)==r['sha256'] and git(b)==r['git_blob'],e['repo_path']
  checked.append(dict(repo_path=r['repo_path'],git_blob=r['git_blob'],**identity(p)))
 inventory=json.loads((pub/'capsule-manifest.json').read_bytes());members={r['path']:r for r in inventory['members']}
 assert len(members)==len(inventory['members'])==5353
 archive=pub/'complete-native-capsule.tar.xz';a=archive.read_bytes();assert len(a)==8077208 and sha(a)=='002ce8f2f8f56b5b4f99c26cfd69006fe9add6030468811e274a49c22d0e534e'
 seen=set();total=0
 with tarfile.open(archive,'r:xz') as tf:
  for member in tf:
   assert member.isfile() and member.name not in seen and member.name in members
   seen.add(member.name);r=members[member.name];b=tf.extractfile(member).read()
   assert member.mode==r['mode'] and member.size==r['bytes']==len(b) and sha(b)==r['sha256'],member.name
   assert Path(r['original_path']).read_bytes()==b,member.name
   total+=len(b)
 assert seen==set(members) and total==133637745
 full={}
 for name in ('native-report.json.gz','host-report.json.gz','transport-report.json.gz','guest-report.json.gz','independent-readback.json.gz','pc-capture.bin.gz','q35-capture.bin.gz'):
  b=gzip.decompress((pub/name).read_bytes());matches=[r['original_path'] for r in members.values() if r['bytes']==len(b) and r['sha256']==sha(b)]
  assert matches,name;full[name]=dict(bytes=len(b),sha256=sha(b),matching_originals=matches)
 host=json.loads(gzip.decompress((pub/'host-report.json.gz').read_bytes()))
 assert (pub/'calls.jsonl.gz').read_bytes()==(Path(host['output'])/'calls.jsonl.gz').read_bytes()
 saved_path=base/'root-pair-saved-review-r1/report.json';saved_raw=saved_path.read_bytes();assert sha(saved_raw)=='de7ae2faca17683177a9a85c1769a9ba38652b27e268734d40bfa59118c943cb';saved=json.loads(saved_raw)
 assert saved['status']=='PASS' and saved['original_checks_completed']==5 and saved['new_subject_calls']==saved['new_guest_executions']==0
 for row in saved['reports'].values():assert identity(row['path'])==row
 for row in checked:assert identity(row['path'])=={k:row[k] for k in ('path','bytes','sha256')}
 report.update(status='PASS',files=checked,archive=identity(archive),archive_members=len(seen),archive_uncompressed_bytes=total,all_members_modes_and_originals_verified=True,full_reports=full,independent_original_verifier_receipt=identity(saved_path),original_saved_checks_completed=5,source_review='all nine handwritten source/doc files fully reviewed; generated HIA and ABI bound by deterministic original author check',current_guest_executions=2,earlier_experimental_guest_executions=4,current_guest_totals=saved['guest_totals'],guest_stack_required_bytes=saved['guest_stack_required_bytes'])
except BaseException as exc:report['error']=repr(exc);raise
finally:
 report['finished_unix']=time.time();(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ('files','full_reports')},sort_keys=True))
