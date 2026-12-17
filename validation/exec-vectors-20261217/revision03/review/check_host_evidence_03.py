#!/usr/bin/env python3
"""Exercise only Python evidence retention; no HIA, ELF, native entry or guest."""
from pathlib import Path
import ast,collections,gzip,hashlib,importlib.util,json,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import test_disk_init_exec_vectors as host

OUT=ROOT/'review/evidence-faults-03'
def identity(path):
    path=Path(path).resolve();data=path.read_bytes()
    return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
def segment(raw,name):
    tree=ast.parse(raw)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
    return ast.get_source_segment(raw,node)
def run_case(name,mode,invocations=1):
    output=OUT/name;output.mkdir(parents=True,exist_ok=False);blobs=output/'blobs';blobs.mkdir()
    counts=collections.Counter();events=[];state=dict(returned=0)
    report=dict(schema='heptakernel.exec-vectors-nonnative-evidence-case.v1',status='RUNNING',
        native_entry_calls=0,HIA_compiler_invocations=0,guest_executions=0,
        counter_scope='Python injected callback only')
    def save():
        report['counts']=dict(counts);host.durable_json(output/'report.json',report)
    def retain(raw):
        raw=bytes(raw);p=blobs/(host.sha(raw)+'.bin')
        if not p.exists():
            with p.open('wb') as f:f.write(raw);host.flush_evidence(f)
        assert p.read_bytes()==raw
        return identity(p)
    class Watched(host.Guarded):
        def snapshot(self):
            if state['returned']:
                prior=json.loads((output/'report.json').read_bytes())
                events.append(dict(event='snapshot',expected_returns=state['returned'],
                    already_persisted_returns=prior.get('python_callback_calls',0)))
            return super().snapshot()
    class Intervals:
        @staticmethod
        def request(address,count,direction):return (address,count,direction)
        @staticmethod
        def model(request,owners,old):
            return dict(status=0,output=bytes(192),prefix=request[1])
    rejection=None;last=None;all_observations=[];current=[0]
    try:
        with (output/'attempts.jsonl').open('w') as journal,gzip.open(output/'observations.jsonl.gz','wt') as stream:
            for number in range(invocations):
                current[0]=number
                buffers=[Watched(bytes(n),i+1) for i,n in enumerate((96,65600,20864))]
                pages={0x40004000:Watched(b'A'*4096,10),0x40005000:Watched(b'B'*4096,11)}
                active=mode if number==invocations-1 else 'pass'
                def entry():
                    if active=='entry-exception':raise RuntimeError('injected entry did not return')
                    if active=='root-guard':
                        buffers[0].storage[0]=bytes([buffers[0].storage.raw[0]^1])
                        pages[0x40005000].storage[64]=b'Z'
                    if active=='user-guard':
                        pages[0x40004000].storage[-1]=bytes([pages[0x40004000].storage.raw[-1]^1])
                        pages[0x40005000].storage[65]=b'Y'
                    state['returned']+=1;return 0
                def trace():
                    if active=='trace-exception':raise RuntimeError('injected trace capture failure')
                    if active=='plan':
                        return dict(calls=1,rows=[dict(index=0,address=0x40004000,count=1,result=1,
                            plan=b'\x01'+bytes(191))],errors=[],complete=True)
                    return dict(calls=0,rows=[],errors=[],complete=True)
                observation=host.invoke_observed(entry,[],name=name+'-'+str(number),
                    lengths=[96,65600,20864],buffers=buffers,pages=pages,read_trace=trace,retain=retain,
                    counts=counts,report=report,journal=journal,stream=stream,save=save,
                    observation_dir=output/'case-observations',counter_prefix='python_callback')
                all_observations.append(observation);last=observation
                for b,raw in zip(buffers,observation['root_snapshots']):b.check(raw)
                for address,raw in observation['page_snapshots'].items():pages[address].check(raw)
                host.check_plans(Intervals,bytes(65600),observation)
    except (AssertionError,RuntimeError) as error:
        rejection=repr(error);report['error']=rejection;report['status']='EXPECTED_REJECTION'
    finally:
        report['python_callback_attempts']=counts['python_callback_attempts']
        report['python_callback_calls']=counts['python_callback_calls']
        report['observations']=identity(output/'observations.jsonl.gz')
        report['attempts']=identity(output/'attempts.jsonl')
        save()
    should_fail=mode!='pass'
    assert bool(rejection)==should_fail,(name,rejection)
    wanted_returns=invocations-(mode=='entry-exception')
    assert counts['python_callback_attempts']==invocations and counts['python_callback_calls']==wanted_returns
    persisted=json.loads((output/'report.json').read_bytes())
    assert persisted['native_entry_calls']==0 and persisted['python_callback_calls']==wanted_returns
    assert persisted['python_callback_attempts']==invocations
    assert all(e['already_persisted_returns']==e['expected_returns'] for e in events)
    with gzip.open(output/'observations.jsonl.gz','rt') as f:rows=[json.loads(x) for x in f]
    attempts=[json.loads(x) for x in (output/'attempts.jsonl').read_text().splitlines()]
    assert len(attempts)==invocations and all(a['state']=='about-to-call' and not a['returned'] for a in attempts)
    assert len(rows)==wanted_returns
    for row in rows:
        assert len(row['guarded_roots_after'])==3 and len(row['guarded_user_pages_after'])==2
        for item in [*row['guarded_roots_after'],*row['guarded_user_pages_after'].values()]:
            data=Path(item['complete']['path']).read_bytes()
            assert identity(item['complete']['path'])==item['complete']
            assert data[:64].hex()==item['left_guard_hex'] and data[-64:].hex()==item['right_guard_hex']
            assert Path(item['payload']['path']).read_bytes()==data[64:-64]
        assert identity(row['raw_plans']['path'])==row['raw_plans']
    if wanted_returns:
        obs=Path(persisted['last_observation']['record']['path'])
        assert identity(obs)==persisted['last_observation']['record']
        assert json.loads(obs.read_bytes())==rows[-1]
    if mode=='root-guard':
        r=rows[-1]
        assert r['guarded_roots_after'][0]['left_guard_hex']!=r['guarded_roots_after'][0]['expected_left_guard_hex']
        assert Path(r['guarded_user_pages_after'][str(0x40005000)]['payload']['path']).read_bytes()[0]==ord('Z')
    if mode=='user-guard':
        r=rows[-1];item=r['guarded_user_pages_after'][str(0x40004000)]
        assert item['right_guard_hex']!=item['expected_right_guard_hex']
        assert Path(r['guarded_user_pages_after'][str(0x40005000)]['payload']['path']).read_bytes()[1]==ord('Y')
    if mode=='plan':
        assert Path(rows[-1]['raw_plans']['path']).read_bytes()==b'\x01'+bytes(191)
        assert rows[-1]['trace'][0]['plan_bytes']==192
    if mode=='trace-exception':
        assert not rows[-1]['trace_capture_complete'] and rows[-1]['trace_capture_errors']
        assert wanted_returns==1 and persisted['last_observation']['state']=='persisted-before-validation'
    if mode=='entry-exception':
        assert not rows and persisted['last_attempt']['state']=='about-to-call'
    report.update(status='EXPECTED_REJECTION' if should_fail else 'PASS',
        assertions_passed=True,completed_count_persisted_before_snapshot=True,postcheck_rejection=rejection,
        observation_records=len(rows),snapshot_counter_checks=len(events),
        all_captured_roots_pages_guards_and_plans_reread=True)
    save()
    return dict(name=name,report=identity(output/'report.json'),
        python_attempts=invocations,python_returns=wanted_returns,expected_rejection=should_fail,
        observation_records=len(rows))

def main():
    OUT.mkdir(parents=True,exist_ok=False)
    watched=['src/disk_init_exec_vectors.hepta','compatibility/disk-init-exec-vectors-abi.json',
        'tools/author_disk_init_exec_vectors.py','tests/test_disk_init_exec_vectors.py',
        'tests/disk_init_exec_vectors_reference.py']
    before={p:identity(ROOT/p) for p in watched}
    old_host=(ROOT/'review/host-snapshot-02/tests/test_disk_init_exec_vectors.py').read_text()
    new_host=(ROOT/'tests/test_disk_init_exec_vectors.py').read_text()
    reused={}
    for name in ('prepare','identity','write_json'):
        a=segment(old_host,name);b=segment(new_host,name);assert a==b
        reused[name]=dict(bytes=len(a.encode()),sha256=hashlib.sha256(a.encode()).hexdigest(),byte_identical=True)
    assert identity(ROOT/'tests/disk_init_exec_vectors_reference.py')['sha256']=='3dff5914fd742c7d6868a3f2b05f6b0e94b0ce99059c6a8366b3c63984ae3db1'
    assert identity(ROOT/'review/prepared-02/report.json')['sha256']=='98ee45d485800364fc4b8d19ea7730aa6c4feab6af7786ec02219f119714ca47'
    assert identity(ROOT/'review/prepared-02/prepared-cases.jsonl.gz')['sha256']=='c8ea004c754275f0a5e2ee28236234d6551f3291bda430683f5d994badd3d57c'
    cases=[run_case('positive','pass'),run_case('root-guard-after-return','root-guard'),
        run_case('user-guard-after-return','user-guard'),run_case('plan-after-return','plan'),
        run_case('trace-observer-exception','trace-exception'),run_case('entry-did-not-return','entry-exception'),
        run_case('second-call-plan-failure','plan',2)]
    author_commands=[]
    for label,args,expected in [('author-verify',[sys.executable,'-B','tools/author_disk_init_exec_vectors.py'],0),
        ('author-optimized-verify',[sys.executable,'-O','-B','tools/author_disk_init_exec_vectors.py'],1),
        ('author-optimized-write',[sys.executable,'-O','-B','tools/author_disk_init_exec_vectors.py','--write'],1)]:
        p=subprocess.run(args,cwd=ROOT,capture_output=True)
        out=OUT/(label+'.stdout');err=OUT/(label+'.stderr');out.write_bytes(p.stdout);err.write_bytes(p.stderr)
        author_commands.append(dict(label=label,argv=args,returncode=p.returncode,stdout=identity(out),stderr=identity(err)))
        assert p.returncode==expected
        if expected:assert not p.stdout and b'requires assertions' in p.stderr
    for name in ('tests/test_disk_init_exec_vectors.py','tools/author_disk_init_exec_vectors.py'):
        raw=(ROOT/name).read_bytes();ast.parse(raw);compile(raw,name,'exec')
    assert before=={p:identity(ROOT/p) for p in watched}
    final=dict(schema='heptakernel.exec100-host-evidence-faults.v1',status='PASS',source_inputs=before,
        cases=cases,case_count=7,python_callback_attempts=sum(c['python_attempts'] for c in cases),
        python_callback_returns=sum(c['python_returns'] for c in cases),HIA_compiler_invocations=0,
        native_entry_calls=0,privileged_host_executions=0,guest_executions=0,
        scope='Python evidence machinery and deliberate post-call failure injection only.',
        prepared_02_reuse=dict(original_report=identity(ROOT/'review/prepared-02/report.json'),
            original_host_sha256='bc7341496db26a2dd760e21de62d309b841de6b66aa4b4ca09b533159319b0f2',
            original_oracle=identity(ROOT/'tests/disk_init_exec_vectors_reference.py'),
            exact_unchanged_functions=reused,original_report_not_rewritten=True,
            prepared_campaign_rerun=False),
        author_commands=author_commands,source_reread_after_tests=True,
        unchanged_HIA_and_ABI=True,full_linux_acceptance='HOLD',runtime_qualified=False)
    (OUT/'report.json').write_text(json.dumps(final,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',report=identity(OUT/'report.json'),cases=7,
        python_callback_attempts=final['python_callback_attempts'],
        python_callback_returns=final['python_callback_returns'],native_entry_calls=0)))
if __name__=='__main__':main()
