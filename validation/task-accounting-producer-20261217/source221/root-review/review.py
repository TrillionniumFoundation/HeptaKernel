"""Passive independent binding review for the completed producer audit221."""
import hashlib,json,os,stat,tarfile,time
from pathlib import Path
BASE=Path('/workspace/scratch/284970d60e09');AUDIT=BASE/'task-producer-audit221';HERE=BASE/'producer221-root-review'
def need(value,label):
    if not value:raise RuntimeError(label)
def digest(kind,raw):return hashlib.sha1(kind.encode()+b' '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def ident(path):
    p=Path(path);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=digest('blob',b))
def read(path):return json.loads(Path(path).read_bytes())
def matches(path,row):
    actual=ident(path);need(all(actual[k]==row[k]for k in ('bytes','sha256','git_blob')),'identity '+str(path));return actual
def main():
    start=time.monotonic();handoff=read(AUDIT/'handoff.json');index=read(AUDIT/'archive-index.json');root=Path(index['original_root'])
    need(handoff['status']=='READ_ONLY_AUDIT_COMPLETE','audit complete')
    for name,row in handoff['artifacts'].items():matches(AUDIT/name,row)
    need(handoff['commit']=='e6f925e0efab844084e819a9f818eaf02622f811'and handoff['tree']=='b843fe0bffaaa67ef8768c40bb0c96a64dc1918d','fixed214 basis')
    rows={r['path']:r for r in index['members']};total=0
    with tarfile.open(AUDIT/'source-evidence.tar.xz','r:xz')as handle:
        members=handle.getmembers();need(len(members)==len(rows)==88,'88 complete archive members')
        need({m.name for m in members}==set(rows)and all(m.isfile()for m in members),'exact regular names')
        for member in members:
            row=rows[member.name];raw=handle.extractfile(member).read();p=root/member.name
            need(raw==p.read_bytes(),'archive/original '+member.name);matches(p,row['identity'])
            need(member.mode==int(row['local_mode'],8)==stat.S_IMODE(p.stat().st_mode),'complete mode '+member.name)
            if(AUDIT/member.name).is_file():need(raw==(AUDIT/member.name).read_bytes(),'durable audit copy '+member.name)
            total+=len(raw)
    need(total==3624134,'original archive byte total')
    def sdk(path):
        value=read(root/'sdk'/path);need(not value.get('isError'),'successful original GET '+path)
        return json.loads(value['structuredContent']['content'])
    commit=sdk('commit.json');need(commit['sha']==handoff['commit']and commit['tree']['sha']==handoff['tree'],'original commit')
    trees={}
    for path in (root/'sdk').glob('*tree*.json'):
        value=sdk(path.name)
        if'tree'in value:
            need(not value['truncated'],'complete tree '+path.name);entries=value['tree']
            need(len({e['path']for e in entries})==len(entries),'unique tree paths')
            ordered=sorted(entries,key=lambda e:e['path'].encode()+(b'/'if e['type']=='tree'else b''))
            raw=b''.join(e['mode'].lstrip('0').encode()+b' '+e['path'].encode()+b'\0'+bytes.fromhex(e['sha'])for e in ordered)
            need(digest('tree',raw)==value['sha'],'independent full tree hash '+path.name);trees[value['sha']]=value
    need(len(trees)==14 and handoff['tree']in trees,'14 original trees')
    identities=read(AUDIT/'source-identities.json');need(len(identities)==53,'53 selected files')
    source_bytes=0
    for row in identities:
        current=trees[handoff['tree']];parts=row['path'].split('/')
        for name in parts[:-1]:
            branch=next(e for e in current['tree']if e['path']==name);need(branch['type']=='tree','directory chain');current=trees[branch['sha']]
        leaf=next(e for e in current['tree']if e['path']==parts[-1]);matches(root/'source'/row['path'],row)
        need(leaf['type']=='blob'and leaf['mode']==row['mode']and leaf['sha']==row['git_blob']and leaf['size']==row['bytes'],'exact Git leaf '+row['path'])
        source_bytes+=row['bytes']
    need(source_bytes==769843,'selected complete bytes')
    check=read(AUDIT/'source-evidence-check.json')
    need(check['status']=='PASS_READ_ONLY_SOURCE_IDENTITY_AND_SELECTED_STRUCTURE'and check['selected_scheduler_provider_name_matches']==[],'actual source audit result')
    need(sum(len(r['functions'])for r in check['function_map'])==168,'recorded function index')
    need((root/'check-source-evidence.exit').read_bytes()==b'0\n'and(root/'check-source-evidence.stderr').read_bytes()==b'','original audit exit0')
    report=dict(schema='heptakernel.root-producer221-review.v1',status='PASS_COMPLETED_READ_ONLY_AUDIT_AND_ORIGINAL_BINDINGS',reviewer='/root',
        source_commit=handoff['commit'],source_tree=handoff['tree'],archive=ident(AUDIT/'source-evidence.tar.xz'),
        archive_members=88,archive_raw_bytes=total,selected_source_files=53,selected_source_bytes=source_bytes,
        complete_trees_independently_rehashed=14,all_selected_Git_path_mode_blob_chains_verified=True,
        source_audit_function_index_count=168,whole_program_or_runtime_proof_claimed=False,
        manually_reviewed=dict(full_audit_document=True,lifecycle_spawn_exit_writes=True,full_three_task_owner=True,
            composed_dispatch_commit_and_failure_blocks=True,terminal_dispatch_EOI_after_commit=True,
            fixture_departures_and_actual_switches_distinct=True,fixture_parked_task_block_and_wake=True),
        findings=dict(trusted_producer='MISSING_IN_INSPECTED_GRAPH',next_slice='FIXED_MEMBERSHIP_ORDINARY_OWNER_ONLY',
            new_runtime_identity_clock_event_or_syscall_authority_claimed=False),
        project_imports=0,model_runs=0,compiler_calls=0,native_calls=0,Git_mutations=0,blocking_publication_findings=[],
        elapsed_seconds=time.monotonic()-start,full_linux_acceptance='HOLD')
    with(HERE/'review-summary.json').open('x')as stream:json.dump(report,stream,indent=2,sort_keys=True);stream.write('\n');stream.flush();os.fsync(stream.fileno())
    print(json.dumps(dict(status=report['status'],review=ident(HERE/'review-summary.json')),sort_keys=True))
if __name__=='__main__':main()
