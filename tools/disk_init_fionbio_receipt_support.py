#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read saved106 evidence with explicit frozen-runtime and recorder roots.

This helper reads JSON, ELF and source files. It never runs a changed image,
loads a native library, changes an old verifier ROOT or rewrites a producer.
"""
from __future__ import annotations
import ast,copy,hashlib,json,os,re,shlex,stat,sys
from collections import Counter
from pathlib import Path,PurePosixPath

if sys.flags.optimize or not __debug__:
    raise SystemExit('Complete106 evidence requires assertions')

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path,*,resolve=True,git=False):
    path=Path(path);path=path.resolve() if resolve else path
    raw=path.read_bytes();item=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    if git:item['git_blob_sha1']=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    return item
def pairs(items):
    result={}
    for key,value in items:
        assert key not in result,('duplicate JSON key',key)
        result[key]=value
    return result
def load(path):return json.loads(Path(path).read_bytes(),object_pairs_hook=pairs)
def relative(name):
    assert type(name) is str and name
    path=PurePosixPath(name)
    assert not path.is_absolute() and path.as_posix()==name
    assert all(part not in ('','.','..') for part in path.parts)
    return path
def bound(item):
    assert type(item) is dict and set(item) in ({'path','bytes','sha256'},{'path','bytes','sha256','git_blob_sha1'})
    assert type(item['bytes']) is int and item['bytes']>=0
    assert re.fullmatch('[0-9a-f]{64}',item['sha256'])
    path=Path(item['path']);assert path.is_absolute() and path.is_file()
    assert identity(path,resolve=False,git='git_blob_sha1' in item)==item
    return path

def check_execution_python_records(build_execution,worker_commands,actual_make_python,
                                   current_invocation,current_python,original_workflow_python):
    """Keep the literal interpreter spelling pinned to the completed build."""
    assert build_execution['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED'
    assert build_execution['exit_code']==0
    assert original_workflow_python=='python3'
    invocation=build_execution['argv'][0]
    assert type(invocation) is str and Path(invocation).is_absolute()
    assert build_execution['independent_verify_command'][0]==invocation
    assert actual_make_python==current_invocation==invocation
    assert set(current_python)=={'path','bytes','sha256','git_blob_sha1'}
    assert current_python['path']==str(Path(invocation).resolve())
    assert type(current_python['bytes']) is int and current_python['bytes']>0
    assert re.fullmatch('[0-9a-f]{64}',current_python['sha256'])
    assert re.fullmatch('[0-9a-f]{40}',current_python['git_blob_sha1'])
    assert set(worker_commands)=={'original105','component'}
    projected={key:current_python[key] for key in ('path','bytes','sha256')}
    for command in worker_commands.values():
        assert command['returncode']==0
        assert command['argv'][0]==invocation
        assert command['python']==projected
    return invocation

def execution_python_binding(build_summary,build_execution,native,
                             actual_make_python,original_workflow_python):
    """Bind a Make interpreter override to saved build and closure originals."""
    assert load(bound(build_summary))==build_execution
    receipt=native['fionbio_usercopy_closure_report']
    closure=native['fionbio_usercopy_closure']
    assert load(bound(receipt))==closure
    assert closure['status']=='BOUND'
    commands={}
    for label in ('original105','component'):
        command=closure['input_verifications'][label]['command']
        assert load(Path(closure['output'])/('verify-'+label)/'command.json')==command
        commands[label]=command
    python=identity(sys.executable,git=True)
    invocation=check_execution_python_records(build_execution,commands,actual_make_python,
        sys.executable,python,original_workflow_python)
    return dict(invocation=invocation,python=python,native_build_summary=build_summary,
        closure_report=receipt,worker_argv0={label:command['argv'][0] for label,command in commands.items()},
        original_workflow_python=original_workflow_python,actual_make_python=actual_make_python)

class Context:
    def __init__(self,args):
        self.args=args;self.root=args.runtime_source_root.resolve()
        self.outputs=args.matrix_output_root.resolve()
        assert self.outputs.is_dir() and self.root.is_dir()
        assert re.fullmatch('[0-9a-f]{40}',args.source_commit)
        self.freeze_identity=identity(args.freeze_manifest,git=True)
        self.freeze=load(args.freeze_manifest)
        assert self.freeze['schema']=='heptakernel.exact-native-source-freeze.v1'
        assert self.freeze['source_commit']==args.source_commit and not self.freeze['problems']
        assert self.freeze['source_root']==str(self.root)
        assert self.freeze['source_kind'] in ('exact-Git-checkout-source-subset','exact-Git-API-bound-native-subset')
        assert type(self.freeze['git_metadata_verified']) is bool
        assert self.freeze['git_metadata_verified']==(self.freeze['source_kind']=='exact-Git-checkout-source-subset')
        assert re.fullmatch('[0-9a-f]{40}',self.freeze['source_tree'])
        assert self.freeze['staged_file_count']==len(self.freeze['all_files'])>0
        self.execution_identity=identity(args.execution_report,git=True)
        self.execution=load(args.execution_report)
        self.execution_root=args.execution_report.resolve().parent

    def verify_sources(self,built):
        assert identity(self.args.freeze_manifest,git=True)==self.freeze_identity
        rows=self.freeze['all_files'];seen={}
        for name,row in rows.items():
            relative(name);path=self.root/name
            assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(self.root),name
            actual=identity(path,resolve=False,git=True)
            assert row['absolute_path']==str(path)
            assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob_sha1')),name
            assert ('100755' if path.stat().st_mode&0o111 else '100644')==row['mode'],name
            seen[name]=actual
        bound_sets={}
        for label,sources in (('runtime',built['source_inputs']),('native',built['native']['source_inputs'])):
            assert type(sources) is dict and sources
            verified={}
            for name,item in sources.items():
                path=bound(item);assert path.resolve().is_relative_to(self.root),(label,name)
                logical=path.resolve().relative_to(self.root).as_posix()
                assert logical in seen and item['bytes']==seen[logical]['bytes'] and item['sha256']==seen[logical]['sha256']
                if Path(name).is_absolute():assert Path(name).resolve()==path.resolve()
                else:assert name==logical
                verified[name]=item
            bound_sets[label]=verified
        return dict(status='VERIFIED',manifest=self.freeze_identity,source_commit=self.args.source_commit,
            source_tree=self.freeze['source_tree'],frozen_file_count=len(rows),runtime_source_inputs=bound_sets['runtime'],
            native_source_inputs=bound_sets['native'],all_current_inputs_belong_to_frozen_sources=True,
            runtime_input_count=len(bound_sets['runtime']),native_input_count=len(bound_sets['native']),
            frozen_sources_modified=False,extra_tools_counted_as_runtime_sources=False)

    def current_runtime(self):
        cache=self.outputs/'disk-init-runtime';names=('report.json','kernel-multiboot.elf','kernel.elf')
        assert (cache/'current').is_symlink()
        assert (cache/'current').resolve().is_relative_to(cache/'revisions')
        assert all((cache/name).is_symlink() for name in names)
        return dict(current=os.readlink(cache/'current'),symlinks={name:os.readlink(cache/name) for name in names},
            files={name:identity(cache/name,git=True) for name in names},
            revisions=sorted(p.name for p in (cache/'revisions').iterdir()))

    def _command(self,row):
        assert type(row) is dict and row['exit_code']==0
        assert row['cwd']==str(self.root)
        assert row['argv'] and all(type(word) is str for word in row['argv'])
        assert type(row['started_unix_ns']) is int and type(row['finished_unix_ns']) is int
        assert row['finished_unix_ns']>=row['started_unix_ns'] and row['duration_seconds']>=0
        name=row['name'];assert re.fullmatch('[a-z0-9-]+',name)
        for stream in ('stdout','stderr'):
            path=bound(row[stream]);assert path==self.execution_root/(name+'.'+stream)
        command=load(self.execution_root/(name+'.command.json'))
        assert command=={key:row[key] for key in ('name','argv','cwd','started_unix_ns')}
        assert load(self.execution_root/(name+'.status.json'))==row

    def _plan(self,name,targets):
        path=self.execution_root/(name+'.expanded-recipes.json');plan=load(path)
        assert plan['exit_code']==0 and plan['requested_targets']==targets
        assert plan['requested_count']==len(targets) and set(plan['by_target'])==set(targets)
        raw=(self.execution_root/(name+'.stdout')).read_text();logical=[];buffer=''
        for line in raw.splitlines():
            buffer+=line
            if buffer.endswith('\\'):buffer=buffer[:-1]+' ';continue
            logical.append(buffer);buffer=''
        if buffer:logical.append(buffer)
        current=None;commands=[];by_target={target:[] for target in targets}
        for line in logical:
            marker=re.search(r": (?:update target|target) '([^']+)'",line)
            if marker:current=marker.group(1);continue
            if not line or line.startswith(('#','make[')):continue
            if current is not None:
                commands.append(dict(target=current,command=line))
                if current in by_target:by_target[current].append(line)
        assert commands==plan['commands'] and by_target==plan['by_target']
        assert all(by_target.values()),'a requested Make target has no actual expanded recipe'
        assert dict(Counter(row['command'] for row in commands))==plan['expanded_recipe_counter']
        return plan,identity(path,git=True)

    def verify_execution(self,receipt,built):
        report=self.execution
        assert report['schema']=='heptakernel.native106-original102-and-fionbio-execution.v1'
        assert report['status']=='NATIVE106_ORIGINAL102_AND_FIONBIO_GATES_PASS' and not report['blocked']
        assert (report['source_commit'],report['source_tree'])==(self.args.source_commit,self.freeze['source_tree'])
        assert report['source_freeze']==self.freeze_identity
        assert report['source_freeze_file_count']==len(self.freeze['all_files'])
        assert report['sources_unchanged'] is report['pinned_tools_unchanged'] is True
        for key in ('runtime_qualified_report_field_modified','original_producer_reports_modified',
                    'original_test_source_modified','original105_qualification_checkers_executed',
                    'original105_qualification_fields_claimed','full_hia_rewrite_complete'):
            assert report[key] is False
        assert report['full_linux_acceptance']=='HOLD'
        assert report['original_test_internal_timeouts_unchanged'] is True
        assert report['original102_make_passed'] is report['fionbio_eight_case_campaign_passed'] is True
        assert report['original102_execution_prerequisites']==dict(cache_exit_code=0,remaining101_exit_code=0,pio_provider_exit_code=0)
        assert report['fionbio_execution_prerequisites']==dict(additional_make_exit_code=0,saved_readback_exit_code=0)
        current=self.current_runtime()
        assert report['initial_runtime']==report['final_runtime']==current
        assert load(bound(current['files']['report.json']))==built
        assert Path(current['files']['report.json']['path'])==self.args.runtime_report.resolve()
        for key,filename in (('linked','kernel.elf'),('image','kernel-multiboot.elf')):
            assert bound(built['executable'][key])==Path(current['files'][filename]['path'])
        built_execution=load(bound(report['native_build_summary']))
        assert built_execution['status']=='BUILT_AND_INDEPENDENTLY_VERIFIED' and built_execution['exit_code']==0
        assert built_execution['source_commit']==self.args.source_commit
        assert built_execution['sources_unchanged'] is built_execution['pinned_tools_unchanged'] is True
        assert built_execution['runtime_report']==current['files']['report.json']
        reference_execution=load(bound(report['reference_summary']))
        assert reference_execution['status']=='FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS'
        assert reference_execution['source_inputs_unchanged'] is True
        # The reference may come from its separately bound original source root.
        # Its source commit is retained; it is never rewritten as this candidate.
        assert re.fullmatch('[0-9a-f]{40}',reference_execution['source_commit'])
        old=receipt['requested_runtime_targets'];cache='test-disk-init-runtime-cache'
        assert len(old)==len(set(old))==102 and old.count(cache)==1
        targets=[cache]+[name for name in old if name!=cache]
        assert report['requested_runtime_targets']==targets
        phases=['00-cache-plan','01-original-cache','02-original101-plan','03-original101-matrix',
            '04-original102-runtime-hash-check','05-fionbio-extra-plan',
            '06-fionbio-stack-transport-eight-hia-eight-pinned',
            '07-fionbio-eight-case-saved-readback','08-original-pio-providers']
        commands=report['commands'];assert [row['name'] for row in commands]==phases
        for row in commands:self._command(row)
        assert all(a['finished_unix_ns']<=b['started_unix_ns'] for a,b in zip(commands,commands[1:]))
        variables=report['actual_make_variables'];assert type(variables) is dict
        assert variables['DISK_INIT_RUNTIME_ENSURER']=='tools/ensure_disk_init_fionbio_runtime.py'
        assert variables['DISK_INIT_RUNTIME_OUTPUT']=='build/disk-init-runtime'
        assert self.outputs==self.root/'build'
        assert all(type(k) is str and type(v) is str for k,v in variables.items())
        workflow=self.root/'.github/workflows/native-hia-nonblock-default-matrix.yml'
        assert bound(report['original_workflow_identity'])==workflow
        anchor='      - name: Qualify actual boot memory admission and the standalone disk runtime\n'
        text=workflow.read_text();assert text.count(anchor)==1
        block=text.split(anchor,1)[1].split('      - name:',1)[0]
        function=block.split('run_runtime_make() {',1)[1].split('\n          }',1)[0]
        original={}
        for line in function.splitlines():
            line=line.strip()
            if line.endswith('\\'):line=line[:-1].rstrip()
            match=re.fullmatch(r'([A-Z][A-Z0-9_]*)=(.*)',line)
            if match:
                words=shlex.split(match.group(2));assert len(words)==1 and match.group(1) not in original
                original[match.group(1)]=words[0]
        assert original['PYTHON']=='python3' and report['original_make_variables']==original
        producer_keys={'HEPTA_COMPILER','HEPTA_KERNEL_COMPILER_DIR','HEPTA_LINK_VIEWS_COMPILER_DIR',
            'HEPTA_LINK_SUBVIEWS_COMPILER_DIR','HEPTA_LINK_DISJOINT_COMPILER_DIR','HEPTA_SYSCALL_CAPTURE_COMPILER_DIR',
            'HEPTA_USER_FRAME_COMPILER_DIR','HEPTA_IRQ_USER_COMPILER_DIR','HEPTA_VM_VIEWS_COMPILER_DIR',
            'HEPTA_USER_VIEWS_COMPILER_DIR','HEPTA_ANONCALL_COMPILER_DIR','HEPTA_BOOTCALL_COMPILER_DIR',
            'HEPTA_TLS_SNAPSHOT_COMPILER','HEPTA_KERNEL_TLS_COMPILER_REPORT','HEPTA_TLSCALL_COMPILER_DIR'}
        assert len(producer_keys)==15 and producer_keys<=set(original)
        python_binding=execution_python_binding(report['native_build_summary'],built_execution,built['native'],
            variables['PYTHON'],original['PYTHON'])
        assert report['execution_python_binding']==python_binding
        allowed=producer_keys|{'QEMU','QEMU_BINARY','DISK_INIT_RUNTIME_ENSURER','PYTHON'}
        assert set(variables)==set(original)
        assert all(variables[key]==value for key,value in original.items() if key not in allowed)
        if report.get('execution_environment')=='github-actions':
            assert report['original15_producer_arguments_unchanged'] is True
            assert all(variables[key]==original[key] for key in producer_keys)
            current_compiler=bound(report['original_ci_bootcall_compiler'])
            assert identity(current_compiler)==built['native']['compiler_identities']['bootcall']
        assert type(report['make_workers']) is int and 1<=report['make_workers']<=4
        def make(goals,workers,selected=variables):
            return ['make','--no-print-directory','--output-sync=target','--keep-going','--jobs='+str(workers),
                *goals,*[key+'='+value for key,value in selected.items()]]
        # JSON dictionaries are sorted on disk; compare exact assignments as a
        # unique mapping while keeping Make options and target order exact.
        for row,goals,workers in ((commands[1],targets[:1],1),(commands[3],targets[1:],report['make_workers'])):
            expected=make(goals,workers);prefix=expected[:5+len(goals)]
            assert row['argv'][:len(prefix)]==prefix
            assignments=row['argv'][len(prefix):]
            assert len(assignments)==len(variables) and all('=' in word for word in assignments)
            assert pairs(word.split('=',1) for word in assignments)==variables
        for plan,actual in ((commands[0],commands[1]),(commands[2],commands[3])):
            assert actual['argv'].count('--output-sync=target')==1
            assert plan['argv']==['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',
                *[word for word in actual['argv'][1:] if word!='--output-sync=target']]
        cache_plan,cache_plan_id=self._plan(phases[0],targets[:1])
        matrix_plan,matrix_plan_id=self._plan(phases[2],targets[1:])
        extras=['test-disk-init-fionbio-stack','test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime']
        extra_variables=dict(variables,DISK_INIT_FIONBIO_RUNTIME_OUTPUT='build/disk-init-runtime',
            DISK_INIT_FIONBIO_STACK_TEST_OUTPUT='build/disk-init-fionbio-runtime106-stack',
            DISK_INIT_FIONBIO_TRANSPORT_TEST_OUTPUT='build/disk-init-fionbio-runtime106-transport',
            DISK_INIT_FIONBIO_GUEST_TEST_OUTPUT='build/disk-init-fionbio-runtime106-guest',
            DISK_INIT_FIONBIO_LINUX_REFERENCE='build/linux-ofd-nonblock-reference105/report.json',
            DISK_INIT_FIONBIO_TEST_JOBS=str(report['make_workers']))
        assert report['actual_extra_make_variables']==extra_variables
        for row,goals,workers in ((commands[6],extras,min(3,report['make_workers'])),
                                 (commands[7],['verify-disk-init-fionbio-runtime'],1)):
            prefix=make(goals,workers,extra_variables)[:5+len(goals)]
            assert row['argv'][:len(prefix)]==prefix
            assignments=row['argv'][len(prefix):]
            assert len(assignments)==len(extra_variables)
            assert pairs(word.split('=',1) for word in assignments)==extra_variables
        assert commands[6]['argv'].count('--output-sync=target')==1
        assert commands[5]['argv']==['/usr/bin/env','LC_ALL=C','make','--dry-run','--trace','--no-print-directory',
            *[word for word in commands[6]['argv'][1:] if word!='--output-sync=target']]
        extra_plan,extra_plan_id=self._plan(phases[5],extras)
        assert commands[4]['argv']==['sha256sum','--check','--strict',str(self.outputs/'disk-init-runtime-cache-test/ci-runtime-before.sha256')]
        pio_argv=commands[8]['argv']
        assert Path(pio_argv[0]).resolve()==bound(built['syscall_exit_stack_proof']['interpreter']).resolve()
        assert pio_argv[1:]==['-B',str(self.root/'tests/test_disk_init_pio_providers.py'),
            '--provider-report',built['native']['usercopy_providers_report']['path'],
            '--output',str(self.outputs/'disk-init-pio-providers-host')]
        expected_hashes=''.join(current['files'][name]['sha256']+'  build/disk-init-runtime/'+name+'\n'
            for name in ('report.json','kernel-multiboot.elf','kernel.elf'))
        cache_dir=self.outputs/'disk-init-runtime-cache-test'
        assert (cache_dir/'ci-runtime-before.sha256').read_text()==expected_hashes
        expected_ok=''.join('build/disk-init-runtime/'+name+': OK\n' for name in ('report.json','kernel-multiboot.elf','kernel.elf'))
        assert (self.execution_root/'04-original102-runtime-hash-check.stdout').read_text()==expected_ok
        assert (cache_dir/'ci-runtime-after-check.log').read_text()==expected_ok
        assert (cache_dir/'ci-current-before.txt').read_text()==(cache_dir/'ci-current-after.txt').read_text()==current['current']+'\n'
        recipes={**cache_plan['by_target'],**matrix_plan['by_target']}
        assert set(report['target_reports'])==set(targets)
        verified={};stdout_only=[]
        observed_fields=('guest_boots','actual_syscalls','completed_returns','host_transport_calls',
            'fionbio_guest_qualified','pinned_linux_boots','same_input_pinned_histories',
            'actual_hia_syscalls','runtime_target_count')
        for target in targets:
            wanted=[]
            for command in recipes[target]:
                try:words=shlex.split(command)
                except ValueError:continue
                for index,word in enumerate(words[:-1]):
                    if word!='--output':continue
                    path=Path(words[index+1]);path=path if path.is_absolute() else self.root/path
                    path=path if path.suffix=='.json' else path/'report.json'
                    if path.is_relative_to(self.outputs) and path not in wanted:wanted.append(path)
            entries=report['target_reports'][target]
            assert [row['path'] for row in entries]==[str(path) for path in wanted]
            observations=[]
            for row,path in zip(entries,wanted,strict=True):
                item=load(path)
                assert item['status'] in ('PASS','COMPILED','BUILT','BOUND'),(target,path,item.get('status'))
                assert not item.get('error'),(target,path,item.get('error'))
                current_item=dict(identity=identity(path,resolve=False,git=True),status=item.get('status'),schema=item.get('schema'))
                for key in observed_fields:
                    if key in item:current_item[key]=item[key]
                assert row['observation']==current_item
                observations.append(current_item)
            if not wanted:stdout_only.append(target)
            verified[target]=dict(expanded_recipes=recipes[target],reports=observations)
        cache_report=load(self.outputs/'disk-init-runtime-cache-test/report.json')
        cache_readback=verify_cache(cache_report,built,current,self.outputs,self.root)
        for name,item in report['full_source_entrypoint_identities'].items():
            relative(name);assert bound(item)==self.root/name
            assert name in self.freeze['all_files'] and item['sha256']==self.freeze['all_files'][name]['sha256']
        if 'compiler_alias' in report:
            alias=report['compiler_alias'];assert alias['original_producer_directory_modified'] is False
            assert Path(alias['path']).is_symlink() and os.readlink(alias['path'])==alias['target']
            bound(alias['compiler']);bound(alias['report'])
        assert identity(self.args.execution_report,git=True)==self.execution_identity
        assert self.current_runtime()==current
        sources=self.verify_sources(built)
        return dict(status='VERIFIED',report=self.execution_identity,source_commit=self.args.source_commit,
            execution_environment=report.get('execution_environment','qualified-operator-desktop'),
            command_count=9,all_exit_codes_zero=True,requested_runtime_targets=targets,
            target_count=102,target_readbacks=verified,stdout_only_targets=stdout_only,
            cache_expanded_plan=cache_plan_id,matrix_expanded_plan=matrix_plan_id,
            additional_expanded_plan=extra_plan_id,all_original_make_assignments_bound=True,
            original_make_variables=original,actual_make_variables=variables,actual_extra_make_variables=extra_variables,
            execution_python_binding=python_binding,
            current_runtime=current,cache=cache_readback,source_freeze=sources,
            native_build_execution=report['native_build_summary'],reference_execution=report['reference_summary'],
            reference_source_commit=reference_execution['source_commit'],new_native_executions=0,new_guest_executions=0)

def verify_cache(report,built,current,outputs,runtime_root):
    import build_disk_init_fionbio_runtime as runtime
    assert report['schema']=='heptakernel.disk-init-build-cache-test.v1' and report['status']=='PASS'
    assert report['runtime_qualified'] is report['failure_injection_qualified'] is report['power_loss_durability_qualified'] is False
    assert report['qemu_boots']==0
    assert report['selected_profile_schema']==built['schema'] and report['selected_profile_objects']==106
    for key in ('selected_revision_unchanged','no_new_build_revision','complete_reports_and_images_unchanged',
                'boot_stack_proof_recomputed','same_process_positive_readback','complete_metadata_profile_authentication_required'):
        assert report[key] is True
    directory=outputs/'disk-init-runtime-cache-test';cache=outputs/'disk-init-runtime'
    assert Path(report['output'])==directory and load(directory/'report.json')==report
    assert Path(report['selected_build_report']).resolve()==Path(current['files']['report.json']['path'])
    assert report['revisions']==current['revisions']
    assert report['stable_symlinks']==dict(current=current['current'],**current['symlinks'])
    assert report['image']==built['executable']['image']
    for name,item in current['files'].items():
        expected=bound(item).read_bytes()
        assert (directory/('before-'+name)).read_bytes()==expected
        assert (directory/('after-'+name)).read_bytes()==expected
        assert report['identities'][name]==dict(bytes=len(expected),sha256=sha(expected))
    proof_names=['missing-proof','altered-proof-bound','candidate-proof','missing-policy-input']
    assert [row['name'] for row in report['proof_readback_controls']]==proof_names
    assert all(row['status']=='REJECT' and row['exception_type'] in ('AssertionError','KeyError') for row in report['proof_readback_controls'])
    names=['unknown-build-schema','wrong-native-schema','wrong-native-count','raw-prefix-order','raw-tail-omitted',
        'authentic105-report-over106-image','authentic104-report-over106-image',
        'authentic105-native-cannot-claim106','missing106-inventory','altered106-inventory-receipt']
    controls=report['profile_readback_controls'];assert [row['name'] for row in controls]==names
    prefix105=runtime.native.read_preserved_runtime(built['native'])
    prefix104=runtime.native.base.read_preserved_runtime(prefix105)
    for name,row in zip(names,controls,strict=True):
        assert row['status']=='REJECT' and row['changed_images_executed']==0 and row['qualification_claimed'] is False
        assert row['exception_type'] in ('AssertionError','KeyError','ValueError')
        changed=copy.deepcopy(built)
        if name=='unknown-build-schema':changed['schema']='heptakernel.disk-init-unknown-runtime-build.v1'
        elif name=='wrong-native-schema':changed['native']['schema']+='.unrecognized'
        elif name=='wrong-native-count':changed['native']['linked_object_count']+=1
        elif name=='raw-prefix-order':
            for key in ('object_paths','object_sha256'):
                changed['native'][key][0],changed['native'][key][1]=changed['native'][key][1],changed['native'][key][0]
        elif name=='raw-tail-omitted':
            for key in ('object_paths','object_sha256'):changed['native'][key].pop()
        elif name in ('authentic105-report-over106-image','authentic105-native-cannot-claim106'):
            changed['native']=prefix105
            if name=='authentic105-report-over106-image':
                changed['schema']='heptakernel.disk-init-nonblock-runtime-build.v1';changed['native_linked_object_count']=105
        elif name=='authentic104-report-over106-image':
            changed['native']=prefix104;changed['schema']='heptakernel.disk-init-runtime-build.v1';changed['native_linked_object_count']=104
        elif name=='missing106-inventory':del changed['executable']['fionbio_metadata_inventory']
        else:
            assert name=='altered106-inventory-receipt'
            changed['executable']['fionbio_metadata_inventory']['sha256']='0'*64
        assert load(directory/('profile-control-'+name+'.json'))==changed
    source_roots=report['source_roots']
    assert Path(source_roots['runtime']).resolve()==runtime_root
    additional=Path(source_roots['additional_tests']).resolve()
    assert report['separate_test_source_root']==(runtime_root!=additional)
    assert report['frozen_runtime_sources_modified'] is False
    wanted={runtime_root/'tools/build_disk_init_runtime.py',Path(runtime.__file__).resolve(),Path(runtime.WRAPPER).resolve(),additional/'tests/test_disk_init_build_cache.py'}
    if additional!=runtime_root:wanted.add(runtime_root/'tests/test_disk_init_build_cache.py')
    source_paths={}
    for label,digest in report['source_inputs'].items():
        relative(label)
        if label.startswith('additional-tests/'):
            path=additional/label[len('additional-tests/'):]
            assert additional!=runtime_root and path==additional/'tests/test_disk_init_build_cache.py'
        else:path=runtime_root/label
        assert path.resolve() in wanted and sha(path.read_bytes())==digest
        assert (directory/'inputs'/label).read_bytes()==path.read_bytes()
        source_paths[path.resolve()]=identity(path)
    assert set(source_paths)==wanted
    commands=[]
    for name,script in (('repeat-build',Path(runtime.WRAPPER).resolve()),('stable-report',Path(runtime.__file__).resolve())):
        argv=load(directory/(name+'.command.json'))
        assert type(argv) is list and argv[1]=='-B' and Path(argv[2]).resolve()==script
        assert load(directory/(name+'.status.json'))==dict(exit_code=0)
        if name=='stable-report':assert argv[3:]==['--verify-only',str(cache/'report.json')]
        else:assert argv[-2:]==['--output',str(cache)]
        commands.append(dict(name=name,argv=argv,exit_code=0,
            stdout=identity(directory/(name+'.stdout')),stderr=identity(directory/(name+'.stderr'))))
    return dict(status='VERIFIED',report=identity(directory/'report.json'),profile_controls=10,
        proof_controls=4,all_ten_saved_profile_inputs_reconstructed=True,complete_cached_bytes_reread=True,
        current=current,commands=commands,source_inputs={str(path):item for path,item in source_paths.items()},
        new_native_executions=0,new_guest_executions=0)

def verify_fionbio_native(built,prefix105,runtime_root):
    import build_disk_init_fionbio_runtime as runtime
    import test_disk_init_fionbio_runtime as guest
    guest.require_candidate(built)
    assert Path(runtime.__file__).resolve()==runtime_root/'tools/build_disk_init_fionbio_runtime.py'
    native=built['native'];part=native['fionbio'];caller=part['native']
    assert prefix105==runtime.native.read_preserved_runtime(native)
    assert native['object_paths']==prefix105['object_paths']+[caller['path']]
    assert native['object_sha256']==prefix105['object_sha256']+[caller['object_sha256']]
    assert native['ordinary_graph_sizes']==prefix105['ordinary_graph_sizes']
    assert native['fionbio_owner_object_index']==native['fionbio_retained_current_prefix_objects']==105
    assert native['fionbio_root_bytes']==[160,8192,122880] and native['fionbio_sidecar']==[119040,119200]
    assert (native['fionbio_syscall_number'],native['fionbio_command'],native['fionbio_argument_bytes'])==(16,0x5421,4)
    assert (native['fionbio_user_view_contract'],native['fionbio_metadata_records'],native['fionbio_external_provider_count'])==(4,5,2)
    assert native['fionbio_private_decline_u32']==0xffffffa1
    for key in ('fionbio_shared_status_update_owned_by_hia','fionbio_original_fifteen_provider_sources_unchanged',
                'fionbio_original_nonblock_owner_unchanged','fionbio_full_callback_proof_separately_required'):
        assert native[key] is True
    assert native['fionbio_whole_runtime_gate_claimed'] is native['fionbio_new_mixed_native_gate_executed'] is False
    assert native['fionbio_closed_provider_object_count']==4
    assert load(bound(native['fionbio_report']))==part
    assert part['schema']=='heptakernel.disk-init-fionbio-native-build.v1' and part['status']=='COMPILED'
    assert part['runtime_qualified'] is part['native_prelink_gate'] is part['physical_ownership_proved'] is False
    assert part['actual_privileged_calls']==part['guest_executions']==0
    source=bound(part['binding']['source']);abi_path=bound(part['binding']['abi']);abi=load(abi_path)
    assert source==runtime_root/'src/disk_init_fionbio.hepta'
    assert part['binding']['source']['sha256']=='3f3590de18753c6da098afccc6248eaceaf4a33a78f41625353af8f1ad16aa63'
    assert abi_path==runtime_root/'compatibility/disk-init-fionbio-abi.json'
    assert part['binding']['abi']['sha256']=='0f27e38d1615d6c1d5892c1fcd2ad76a0c8ff77d3111d574cd862054ffcd8d03'
    assert abi==part['binding']['contract']
    exports={'native_disk_init_fionbio_frame':([7,7,7],3,30,6),
        'native_disk_init_fionbio_preflight':([6,7],1,10,4),
        'native_disk_init_fionbio_commit':([6,7,1,3],1,14,6)}
    assert native['fionbio_entry_exports']==part['exports']==list(exports)
    for name,signature in exports.items():
        row=abi['exports'][name]
        assert (row['parameter_types'],row['result_type'],row['effect_mask'],row['machine_argument_words'])==signature
    assert set(abi['exports'])==set(exports)
    imports={'native_disk_init_usercopy_plan':([6,6,7],1,14,1),'native_disk_init_usercopy':([6,6,7],1,30,1)}
    assert part['imports']==list(imports) and set(abi['imports'])==set(imports)
    for name,signature in imports.items():
        row=abi['imports'][name];assert (row['parameters'],row['result'],row['effects'],row['call_sites'])==signature
    assert abi['frame']['return_domain']==[0,1,2,3,4,5,6,17,0xffffffa1]
    assert abi['frame']['terminal_status16_and18_never_returned'] is True
    assert abi['frame']['exact_root_bytes']==[160,8192,122880]
    assert caller['identical_native_compiles']==caller['empty_PATH_compiles']==2
    assert sha(Path(caller['path']).read_bytes())==caller['object_sha256']
    assert len(caller['contract']['records'])==5 and len(caller['contract']['relocations'])==2
    executable=built['executable'];linked=executable['executable_binding']
    inventory=runtime.native.read_metadata_inventory(bound(executable['fionbio_metadata_inventory']))
    assert inventory==runtime.native.metadata_inventory(native)
    assert linked['fionbio_complete_added_text_bound'] is linked['fionbio_complete_added_metadata_bound'] is True
    assert linked['fionbio_whole_runtime_gate_claimed'] is False
    for row in linked['images']:
        assert len(row['native'])==106 and row['native'][105]==linked['fionbio_owner_native_text']
    callback=built['native_fionbio_callback_binding'];assert callback['native_exports']==[
        'native_disk_init_nonblock_begin','native_disk_init_fionbio_frame',
        'native_disk_init_usercopy_frame','native_disk_init_nonblock_end']
    assert callback['provider_machine_words']==6 and (callback['terminal_status'],callback['normal_status'])==(16,0)
    for key in ('raw_frame_reloaded_before_each_call','all_argument_roots_reloaded',
                'successful_begin_always_reconciled','private_decline_only_delegation',
                'other_full_u64_end_status_fatal','two_complete_legacy_pages'):
        assert callback[key] is True
    closure=native['fionbio_usercopy_closure'];assert load(bound(native['fionbio_usercopy_closure_report']))==closure
    assert closure['status']=='BOUND' and closure['new_mixed_native_gate_executed'] is False
    assert closure['closure']['new_mixed_native_gate_executed'] is False
    assert (closure['closure']['object_count'],closure['closure']['typed_metadata_record_count'],closure['closure']['external_relocation_count'])==(4,8,3)
    originals=dict(zip(native['object_paths'],native['object_sha256'],strict=True))
    assert len(closure['objects'])==4
    for row in closure['objects']:
        assert originals[row['path']]==row['object_sha256']==sha(Path(row['path']).read_bytes())
    bound(closure['linked'])
    proof=built['syscall_exit_stack_proof']
    assert set(proof['fionbio_entries'])==set(exports)
    for name,row in proof['fionbio_entries'].items():
        assert row['bytes']>0 and row['with_callback_debt_bytes']==224+8+row['bytes']
        assert proof['component_bounds'][name]==row['with_callback_debt_bytes']
    assert proof['maximum_stack_bytes']==max(proof['component_bounds'].values())
    assert proof['fionbio_complete_inventory_binding']['fionbio']==linked['fionbio_binding']
    assert proof['fionbio_complete_inventory_binding']['complete_metadata']==linked['fionbio_complete_metadata_inventory']
    return dict(status='VERIFIED',component=native['fionbio_report'],closure=native['fionbio_usercopy_closure_report'],
        source=part['binding']['source'],abi=part['binding']['abi'],object=identity(caller['path']),
        native_objects=106,preserved_prefix_objects=105,new_objects=1,typed_exports=3,typed_imports=2,
        copied_argument_bytes=4,legacy_backing_bytes=8192,callback_bytes=172,
        all_source_and_metadata_policy_in_original_HIA=True,new_mixed_native_gate_executed=False,
        new_native_executions=0,new_guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')

def verify_history_execution(path,context,identities,reports,built):
    """Retain exact operator and GitHub Actions execution formats separately."""
    path=Path(path).resolve();before=identity(path,git=True);report=load(path);directory=path.parent
    assert report['source_commit']==context.args.source_commit and report['source_tree']==context.freeze['source_tree']
    assert not report['blocked'] and report['sources_unchanged'] is True
    assert report['full_linux_acceptance']=='HOLD'
    frozen=bound(report['source_freeze'])
    assert frozen==context.args.freeze_manifest.resolve() and load(frozen)==context.freeze
    current=context.current_runtime()
    assert report['initial_runtime']==report['final_runtime']
    actual=report['initial_runtime'];assert set(actual)==set(current)
    assert {key:actual[key] for key in ('current','symlinks','revisions')}=={key:current[key] for key in ('current','symlinks','revisions')}
    assert set(actual['files'])==set(current['files'])
    for name,item in actual['files'].items():
        bound(item)
        assert {key:item[key] for key in ('path','bytes','sha256')}=={key:current['files'][name][key] for key in ('path','bytes','sha256')}
    schema=report['schema'];commands=report['commands']
    if schema=='heptakernel.native106-original-nonblock-histories-execution.v1':
        assert report['status']=='ORIGINAL_NONBLOCK_HISTORIES_ON106_PASS'
        assert report['execution_python_binding']==context.execution['execution_python_binding']
        assert all(row['argv'][0]==report['execution_python_binding']['invocation'] for row in commands)
        assert report['additional_test_sources_unchanged'] is report['original105_histories_preserved'] is True
        assert report['original_runtime_reports_modified'] is report['full_runtime_qualification_claimed'] is False
        assert report['original_internal_timeouts_unchanged'] is True
        assert (report['heptakernel_guest_executions'],report['pinned_linux_guest_executions'],
            report['actual_hia_syscalls'],report['actual_completed_hia_returns'],report['actual_host_history_syscalls'],
            report['actual_pinned_history_syscalls'])==(6,6,240,234,240,240)
        assert len(commands)==3 and {row['name'] for row in commands}=={'ordinary','dupfd','pinned'}
        by_name={row['name']:row for row in commands}
        assert by_name['pinned']['started_unix_ns']>=by_name['ordinary']['finished_unix_ns']
        assert report['planned_commands']=={row['name']:row['argv'] for row in commands}
        assert report['runtime_report']==identities['runtime'] and report['runtime_image']==built['executable']['image']
        assert report['selected_reference']==identities['linux_reference']
        assert report['test_sources_in_frozen_candidate'] is True and report['additional_test_source_count']==5
        assert len(report['additional_test_sources'])==5
        for name,row in report['additional_test_sources'].items():
            assert row['included_in_frozen_candidate'] is True
            assert row['source_commit']==context.args.source_commit and row['source_tree']==context.freeze['source_tree']
            assert row['identity']==context.freeze['all_files'][name]
        mapping={'guest':'nonblock_guest','pinned-history':'nonblock_pinned','dupfd':'nonblock_dupfd'}
        assert set(report['reports'])==set(mapping)
        for key,label in mapping.items():
            observed=report['reports'][key];assert observed['identity']==identities[label]
            assert all(reports[label][name]==value for name,value in observed.items() if name!='identity')
    else:
        assert schema=='heptakernel.fionbio106-ci-phase.v1'
        assert report['phase']=='histories' and report['execution_environment']=='github-actions'
        assert report['status']=='NONBLOCK106_ADDITIONAL_HISTORIES_PASS'
        assert report['complete_default106_qualification_claimed'] is False
        assert report['pinned_tools_unchanged'] is True
        assert report['original102_execution']==context.execution_identity
        names=['01-preserved140-transport-readback','02-preserved-four-hia-histories',
            '03-exact-four-pinned-histories','04-preserved-two-dupfd-hia-and-pinned']
        assert [row['name'] for row in commands]==names
        assert report['execution_exit_codes']==dict(transport_readback=0,nonblock_guest=0,nonblock_pinned=0,nonblock_dupfd=0)
        assert all(a['finished_unix_ns']<=b['started_unix_ns'] for a,b in zip(commands,commands[1:]))
        for dirname,label in (('disk-init-nonblock-runtime106-transport','transport_readback'),
            ('disk-init-nonblock-runtime106-guest','nonblock_guest'),
            ('disk-init-nonblock-runtime106-pinned-history','nonblock_pinned'),
            ('disk-init-nonblock-runtime106-dupfd','nonblock_dupfd')):
            item=report['final_reports'][dirname];bound(item['identity'])
            assert {k:item['identity'][k] for k in ('path','bytes','sha256')}==identities[label]
            assert all(reports[label][k]==v for k,v in item.items() if k!='identity')
    command_readbacks=[]
    for row in commands:
        assert row['exit_code']==0 and row['cwd']==str(context.root)
        assert row['finished_unix_ns']>=row['started_unix_ns'] and row['duration_seconds']>=0
        assert row['argv'] and all(type(word) is str for word in row['argv'])
        name=row['name'];assert re.fullmatch('[a-z0-9-]+',name)
        assert load(directory/(name+'.command.json'))=={key:row[key] for key in ('name','argv','cwd','started_unix_ns')}
        assert load(directory/(name+'.status.json'))==row
        for stream in ('stdout','stderr'):assert bound(row[stream])==directory/(name+'.'+stream)
        command_readbacks.append(row)
    assert context.current_runtime()==current and identity(path,git=True)==before
    return dict(status='VERIFIED',report=before,original_execution_schema=schema,
        source_commit=context.args.source_commit,commands=command_readbacks,
        current_runtime=current,original_runtime_snapshot=actual,all_guest_reports_bound_to_same_runtime=True,
        retained_HIA_boots=6,retained_pinned_boots=6,retained_target_syscalls=240,
        retained_return_frames=234,new_guest_executions=0,new_host_executions=0)


def _control106(control, output, artifacts, original_objects):
    import check_disk_init_nonblock_saved_components as saved
    _relative,_identity,_json,_bound,_elf_text,_sha=(saved._relative,saved._identity,saved._json,saved._bound,saved._elf_text,saved._sha)
    name = control['name']
    assert _relative(name).parts == (name,)
    directory = output / name
    assert artifacts[name + '/result.json'] == _identity(directory / 'result.json')
    assert _json(directory / 'result.json') == control
    assert control['status'] == 'REJECT'
    assert control['changed_images_executed'] == control['guest_executions'] == 0
    assert isinstance(control['reason'], str)
    if control['stage'] in ('policy', 'nonblock_policy', 'fionbio_policy'):
        assert set(control) == {'name', 'status', 'stage', 'reason', 'changed_images_executed',
                                'guest_executions', 'policy'}
        _bound(control['policy'], directory / 'policy.json')
        assert control['policy'] == artifacts[name + '/policy.json']
        return
    fields = {'name', 'status', 'stage', 'reason', 'expected_callback_kind', 'expected_exit_kind',
        'expected_finish_kind', 'expected_stop_kind', 'expected_tls_kind',
        'image_identities_and_loaded_native_hashes_refreshed',
        'copied_raw_object_and_original_text_hash_refreshed', 'changed_images_executed',
        'guest_executions', 'low_level_control_has_no_runtime_admission_credit', 'images',
        'executable', 'physical', 'patches', 'symbols', 'raw_object_updates'}
    assert set(control) == fields
    assert control['stage'] in ('complete_proof', 'capture_entry', 'capture_return',
        'tls_callback', 'tls_physical', 'tls_graph', 'get_graph', 'nonblock_callback',
        'nonblock_physical', 'nonblock_inventory', 'nonblock_graph',
        'fionbio_transport', 'fionbio_physical', 'fionbio_inventory', 'fionbio_graph', 'fionbio_tls_guard')
    assert control['image_identities_and_loaded_native_hashes_refreshed'] is True
    assert control['low_level_control_has_no_runtime_admission_credit'] is True
    files = dict(executable='executable.json', physical='physical-binding.json',
                 patches='patches.json', symbols='symbol-changes.json',
                 raw_object_updates='raw-object-updates.json')
    for key, filename in files.items():
        _bound(control[key], directory / filename)
        assert control[key] == artifacts[name + '/' + filename]
    executable = _json(directory / 'executable.json')
    _bound(executable['fionbio_metadata_inventory'], directory / 'complete106-metadata-inventory.json')
    assert executable['fionbio_metadata_inventory'] == artifacts[name + '/complete106-metadata-inventory.json']
    assert set(control['images']) == {'linked', 'image'}
    for key in ('linked', 'image'):
        item = control['images'][key]
        _bound(item, directory / (key + '.elf'))
        assert item == artifacts[name + '/' + key + '.elf'] == executable[key]
    patches = _json(directory / 'patches.json')
    assert isinstance(patches, list)
    for patch in patches:
        assert set(patch) == {'address', 'before', 'after'} and type(patch['address']) is int
        before, after = bytes.fromhex(patch['before']), bytes.fromhex(patch['after'])
        assert len(before) == len(after) > 0 and before != after
    updates = _json(directory / 'raw-object-updates.json')
    assert isinstance(updates, dict)
    copied = control['copied_raw_object_and_original_text_hash_refreshed']
    assert type(copied) is bool and len(updates) == (1 if copied else 0)
    if control['stage'] in ('tls_graph', 'get_graph', 'nonblock_graph', 'fionbio_graph'):
        assert copied is True
    for original, item in updates.items():
        assert original in original_objects
        assert set(item) == {'path', 'object_sha256', 'original_text_sha256'}
        path = Path(item['path'])
        assert path.parent == directory and path.name == 'native-0.o'
        assert artifacts[name + '/' + path.name] == _identity(path)
        assert item['object_sha256'] == artifacts[name + '/' + path.name]['sha256']
        assert item['original_text_sha256'] == _sha(_elf_text(path.read_bytes()))

def fionbio_control_names():
    names=['raw-slot-address-not-pointer','raw-slot-displaced','raw-pointer-narrowed','raw-root-length',
        'legacy-backing-displaced','legacy-backing-dereferenced','legacy-window-truncated-to-one-page',
        'legacy-backing-wrong-register','context-root-displaced','context-length','context-root-wrong-register',
        'call-mid-function','call-original-provider','private-decline-value','private-decline-wrong-register',
        'handled-branch-reversed','handled-target-mid-reconcile','handled-bypasses-reconcile',
        'fallback-frame-address-not-pointer','fallback-frame-slot-displaced',
        'delegate-near-JE-replaced-by-short','delegate-skips-nonblock-begin','old31-byte-TLS-frontier',
        'owned-GET-near-JMP-replaced-by-short','physical-raw-length','physical-legacy-one-page',
        'physical-legacy-base','physical-context-length','physical-resident-window-truncated',
        'physical-second-page-not-contiguous','physical-raw-capture-shifted','physical-legacy-aliases-context']
    names+=['inventory-'+name for name in ('kind-downgrade105','tail-object-omitted','typed-owner-omitted',
        'tail-object-duplicated','exact-tail-order','undeclared-field','caller-object-hash','source-identity',
        'ABI-identity','frame-root-type','frame-effects-widened')]
    names+=['policy-'+name for name in ('roots','private-decline','provider-width','reservation',
        'privileged-allowlist','owner-index','source')]
    names+=['native-'+name for name in ('insufficient-margin','reservation-exhausted','call-alignment','recursion','indirect-call')]
    assert len(names)==len(set(names))==55
    return ['fionbio-'+name for name in names]

def assertion_conservation(original,checker):
    """Verify every ordered old1432 predicate or its reviewed exact replacement."""
    assert len(original.encode())==182506
    assert sha(original.encode())=='dc1c4f0028ed291d1cbeb44db231c6125b017548199bd67395ef7cb5e0e4a8b5'
    checker=Path(checker);before=identity(checker);source=checker.read_text()
    pattern=r'^    # NONBLOCK105 ADDITION BEGIN ([^\n]+)\n.*?^    # NONBLOCK105 ADDITION END \1\n'
    stripped,blocks=re.subn(pattern,'',source,flags=re.M|re.S)
    assert blocks==6,('unexpected retained addition blocks',blocks)
    def assertions(value):
        return sorted((node for node in ast.walk(ast.parse(value)) if isinstance(node,ast.Assert)),key=lambda node:node.lineno)
    def predicate_dump(node):
        # CPython3.13 hides empty list fields by default. Keep the reviewed3.12
        # encoding, including empty keywords/ifs, without changing a predicate.
        options=dict(include_attributes=False)
        if sys.version_info >= (3,13):options['show_empty']=True
        return ast.dump(node,**options)
    old,new=assertions(original),assertions(stripped)
    assert len(old)==len(new)==1432
    rows=[];observed={}
    for index,(a,b) in enumerate(zip(old,new,strict=True),1):
        aa,bb=predicate_dump(a),predicate_dump(b)
        if aa!=bb:
            pair=(sha(aa.encode()),sha(bb.encode()));observed[index]=pair
            rows.append(dict(index=index,original=ast.unparse(a),current=ast.unparse(b),original_ast_sha256=pair[0],current_ast_sha256=pair[1]))
    assert observed==EXPECTED_ASSERTION_MAPPING
    assert len(observed)==59 and identity(checker)==before
    return dict(status='VERIFIED',original_assertions=1432,mapped_assertions=59,unchanged_assertions=1373,
        mapping=rows,each_mapping_matches_reviewed_exact_ast=True,removed_original_assertions=0,
        original_assertion_order_preserved=True,checker=before,
        original_python_sha256=sha(original.encode()),historical105_mapped_assertions=44,
        historical105_unchanged_assertions=1388)

def verify_syscall_controls(report,built,runtime_root):
    """Recheck all278 results and files without running their changed images."""
    import test_disk_init_fionbio_runtime_binding as producer
    import check_disk_init_nonblock_saved_components as saved
    import test_disk_init_fionbio_runtime as guest
    guest.require_candidate(built)
    assert report['schema']==producer.SCHEMA=='heptakernel.disk-init-fionbio-runtime-binding-controls.v1'
    assert report['status']=='PASS' and report['runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD'
    assert report['guest_executions']==report['changed_images_executed']==0
    assert report['original_runtime_verified'] is report['complete_runtime_verification_performed'] is True
    assert report['static_image_campaign_only'] is False
    assert (report['rejection_controls'],report['preserved_full_NONBLOCK_rejection_controls'],
        report['preserved_full_TLS_GET_rejection_controls'],report['nonblock_binding_and_graph_controls'],
        report['fionbio_binding_and_graph_controls'])==(278,223,179,44,55)
    assert (report['native_object_count'],report['native_call_count'],report['native_export_count'])==(106,44,34)
    assert (report['preserved_current_native_object_count'],report['preserved_current_call_count'],
        report['preserved_current_export_count'])==(105,43,33)
    output,report_identity=saved._report_file(report)
    assert load(saved._bound(report['runtime_report']))==built
    proof=built['syscall_exit_stack_proof'];assert proof['complete106_authenticated'] is True
    assert proof['original105_prefix_reused_without_count_relaxation'] is True
    assert load(saved._bound(report['proof'],output/'proof.json'))==proof
    manifest_path=saved._bound(report['artifact_manifest'],output/'artifacts.json')
    artifacts=load(manifest_path);assert type(artifacts) is dict and artifacts
    before=saved._files(output)
    assert set(before)-{'report.json','artifacts.json'}==set(artifacts)
    for name,item in artifacts.items():
        relative(name);saved._bound(item,output/name);assert before[name]==item
    assert artifacts['proof.json']==report['proof']
    assert Path(producer.RUNTIME_ROOT).resolve()==runtime_root
    assert report['source_roots']=={name:str(path) for name,path in producer.source_roots().items()}
    expected_inputs={producer.source_label(path):identity(path) for path in producer.source_paths()}
    assert report['source_inputs']==expected_inputs and len(expected_inputs)==len(producer.source_paths())
    for name,item in expected_inputs.items():
        relative(name);path=saved._bound(item)
        assert (output/'inputs'/name).read_bytes()==path.read_bytes()
    assert set(report['tools'])=={'objdump','python'}
    for item in report['tools'].values():saved._bound(item)
    assert report['tools']['objdump']==proof['decoder'] and report['tools']['python']==proof['interpreter']
    controls=report['controls'];assert len(controls)==len({row['name'] for row in controls})==278
    assert all(not row['name'].startswith(('nonblock-','fionbio-')) for row in controls[:179])
    assert [row['name'] for row in controls[179:223]]==saved._nonblock_names()
    assert [row['name'] for row in controls[223:]]==fionbio_control_names()
    assert Counter(row['stage'] for row in controls[179:223])=={
        'nonblock_callback':21,'nonblock_physical':6,'nonblock_inventory':7,'nonblock_policy':5,'nonblock_graph':5}
    assert Counter(row['stage'] for row in controls[223:])=={
        'fionbio_transport':20,'fionbio_tls_guard':4,'fionbio_physical':8,
        'fionbio_inventory':11,'fionbio_policy':7,'fionbio_graph':5}
    names={row['name'] for row in controls}
    assert {name.split('/')[0] for name in artifacts if '/' in name and not name.startswith('inputs/')}==names
    assert {name for name in artifacts if name.endswith('/result.json') and not name.startswith('inputs/')}=={name+'/result.json' for name in names}
    objects=proof['complete_raw_object_binding'];assert len(objects)==106
    original_objects={row['object']['path'] for row in objects}
    for row in objects:saved._bound(row['object'])
    for control in controls:_control106(control,output,artifacts,original_objects)
    fields=dict(preserved_rejection_controls=80,preserved_pre_tls_rejection_controls=93,
        tls_argument_authority_dispatch_physical_and_native_controls=41,
        get_dispatch_work_guard_and_shared_graph_controls=45,stop_argument_alignment_restore_controls=13,
        finish_argument_guard_and_restore_controls=15,native_return_instruction_controls=7,
        observer_argument_and_guard_controls=9,reserved_stack_bytes=262144)
    for key,value in fields.items():assert report[key]==value
    for key in ('tls_graph','get_graph','stop_binding','initial_stack_bytes','bridge_transitive_bound_bytes',
        'publisher_transitive_bound_bytes','observer_transitive_bound_bytes','finish_transitive_bound_bytes',
        'maximum_stack_bytes','required_stack_bytes','fionbio_kind','fionbio_entries','fionbio_physical_binding',
        'fionbio_transport_binding','fionbio_complete_inventory_binding','complete106_authenticated'):
        assert report[key]==proof[key]
    for name in ('exit','callback','finish','tls'):
        assert report['expected_'+name+'_kind']==proof['expected_'+name+'_kind']
        assert report['actual_'+name+'_kind']==proof['actual_'+name+'_kind']
    assert report['expected_stop_kind']==proof['expected_stop_kind'] and report['fatal_path_kind']==proof['fatal_path_kind']
    for key in ('original_images_and_objects_unchanged','all_inputs_reread',
        'actual_entry_debt_and_architectural_transport_controls',
        'meaningful_native_capacity_alignment_recursion_and_indirect_controls',
        'copied_native_mutations_have_no_runtime_admission_credit'):
        assert report[key] is True
    assert saved._files(output)==before and identity(output/'report.json')==report_identity
    return dict(status='VERIFIED',schema='heptakernel.fionbio106-binding-saved-readback.v1',
        report=report_identity,runtime_report=report['runtime_report'],artifact_manifest=report['artifact_manifest'],
        proof=report['proof'],artifact_files=len(artifacts),artifact_bytes=sum(row['bytes'] for row in artifacts.values()),
        controls=278,preserved_controls=223,nonblock_controls=44,fionbio_controls=55,
        source_inputs=expected_inputs,complete_artifact_set_reread=True,every_control_result_reread=True,
        proof_equals_strictly_verified_complete106=True,complete_runtime_preverified_by_original_producer=True,
        changed_control_executions=0,native_executions=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')


EXPECTED_ASSERTION_MAPPING = {5: ('f544c882c2d33a62f0e795d62b01f5136dc28cb45e815ed227c4ac7ea5a1035e', '323fad9ae6c8a1fedda6e719142e26b1b604085d90f760913e89a085ad16a8b9'), 6: ('399fd56a8b1dcbe6a4d81d5f406bd4dd2b17618d919be585376c8b28b734c1a8', '5daef9d88e64a0c3d1b8f5565952d018b46fb9cba6addbb946f00162431408ab'), 24: ('3ab30e73d9f046d01f3eeae68044e17a56e9bbf7ee1f47805dba551d13f0429e', '3b064976431bdaf70db1d78e124a911e5f965c397d429b9d27644725f5fde64b'), 28: ('41bc3ba32c8a095c2f6d29ecee90a141d64fe78c7ac6ea8c7cd9b4a2c75f5eea', '777930f8941fb23c708b2c96e8de0efc2c8f6a9047fad0d5374ffd7bcdc3f4ed'), 50: ('3f0e50c2b2648e54423ef48f7e0bd2d978cb4c872500c874c225cc229d24bdd0', '0a9c4b88f2aeddbdee5fe62e529ed3eda0fab6287497f596a9b0c8a1f25d977a'), 66: ('73e7d035647cb3b151604b0f9ba0f08f73837e243f6b6bebf417ab13ec16863e', '3e550a8f0f33c9a075fad74bc4941423631019db4a3b0cae68ad6a06dd3eaa40'), 81: ('97949c1ffcd5559a101444aa4120dc83bc709120293134578c2b7634c7391391', '376518231399a88e9873b8ad975a3266ab5107455e3c785d91ed13910bf7d0dc'), 99: ('061dff57c49aad817a922668ab576320a9ed0fa4d977c2ee58cfebb3e77f52b0', '720902d97da8189980c2bf76f3cd1b68d606d06aa139f660221d116e06a7907b'), 117: ('8f4bac796ca67d4cba62e563f8a6a71e87d5dd8cb8f9fa68b7488f69c7d373eb', 'b38659d77ea62c5f748bd88680022764d71cca787d85f51c49558e573cccbac5'), 155: ('d92589c69e4ba38b10367686b9b313fd561fe98ab48be109bef9e01e59d53a55', '060c02d5bc2333a64b5899fc0ef48dc1ee9152cd12f098f9cc9555f094e9fe59'), 172: ('4f07f7ae168b0f2d151e80a04e04a7a59e7a2c334764f800fd4279c46de60901', '3a4b866acd5665508bf741a29a64926c0ebb495c51ed351a604b701dd8e26a89'), 174: ('aa784051ca8e9cf44130de27ebd2c454b463bcf8947d62b3f2883152b3b50eef', 'a669f00a5ac72dab97f5cb256d9b72917202e69c25f7b9d32317300f19329f1b'), 187: ('31fbeb34ea4de7440706a8be5e706e4c4243779aad635892cc2c72be1a6543ae', '27ef080c534b00a7fa5f9d3524439546ac640d5899c4ec42fdd8b56d53335226'), 291: ('5e0d6f0e0597b5a4347ad5a5eaa28fbb1fc6a101fc80ad4c364d56058cea63a5', 'b27863b89a67644eb36ace5bba5bd61e078a0818cf61ed08ef1dd878f849df0d'), 317: ('1fd7014a118b66adb02b2469b07b2a00f5a79908261c9a075eaf20e1b2c81105', '56ba2acce4c5f0b2c0709b6f46f318795274944e969eebc4c86f97a116e4d4f6'), 319: ('f47f8ebe10e704aa4e472874590bb5eab59de69775a6b7b185ffaf040e865d70', 'c7f93d2fd2ccf6696e47741bc4be96f2f8ad8e92a382c3ddeb60bf054adc3247'), 394: ('e73edd67b10b8bede17db35b8ef1e932c568262d7c546d3c602d22e4cdf9cf63', '59fc1d90906bfeacd46f8bd7aaa943fffd20f069d1f6f58b49bb5316e29f13ee'), 421: ('dd22e4212af7ea46873521346fe02b8f3018cd1ebfc0fd5aa55aa075dcf07dac', 'ffec74cae0fdae84623ee9cff7b153a2eba94ace75cc4ee2fb75314857cd2f59'), 504: ('6afdcbf49a58ad60cac9464f7e65e4f0d0514729157551d3037aa54380202d1a', '122092d6c142c5f61ade948b02d0a5b7869ed722ef6717d68a8344aaf9e41e83'), 528: ('013aa76cbacf83fb38320a66df18efda043aba12c2aa16df71c19ddb40db4e9a', 'fb90fdd47b80f048efa42a5f34484dcb1ce763d47fe71133751b005ab64e4d19'), 595: ('924221f82e6b837924fba12fa9284cba4a21346f560e49467bf3368399b25b51', 'da236ee105f9323400d67999a06e9d9c4aa2edb1018e914bab86db1134d7045b'), 640: ('0099e8ac6b313996e205cf2fd7b5ef78bcf0f184e6b2811d57233e0eb5d81f96', '71a3d76c4d472f0735b1616f599a72a5ddec3920671fce5e004a737f6a9e31bd'), 642: ('d5b25af307cc54429504570b24f71dc9526801f5c92f2e9193189bfdc577ce82', '82065c92750eda104e076d0060df374d53cfb10cd660f8c0ae0fa4ba90fbedc1'), 679: ('b8b971bc2de3aa611ccbd7bf9e9766a13abccb94fbfc2d38f3bb638fa9377423', '337cd568f75be60fd969775d652b228a827fd34a5c2e40a2d1da79e282b3be32'), 832: ('2011d73a6c08b23aa71342d6247a9b12fc0d9f364cc6335531d42c75cb71389d', 'b9cd51835e5ca358c812671b9628d661c709ad9d5eb7edc14ea47016d429acbd'), 835: ('52fa9e4d8f45709cc28da9f49f3bfc0af56202d488701594ddbdbcb0f59ec3cb', '1303510cc8a571d835150b73ece44f92dacd78be1766b19d87a9b7ed4f2f6e44'), 882: ('f3de01d15bd8caf343891e513290a2698fd498d7cade80037f8586af0ec49eff', '50768fa7f606816ba1f9c0fade1305877d7651bdcdee6bdb465508940027a040'), 947: ('33e96e49b9b8fac8bcb92ff7b782f89edc0843795c9ffeb88f38121b16e48c05', '80e45a1c7ead3eb9100f49f73b42e6d992aeb1b13a9ce155cb47f4d65313619d'), 969: ('ae0cc4e33809e85f8a6128f96cbf9bfdebf03fdcf1e548aec03a0ec4b0f00e6e', '91dc6bfcc3116c7ef380636b6afef52f8cf481c6c616dfb8eca3049565d7c6d8'), 1005: ('63aa01b7cada70689c832facc50d36c0c118043b94586badbf8cb2c04984e99c', 'c5e75d2efc75244a552f985ddf7e3311474e4239d12344c99e24ccbda75df2e2'), 1011: ('aa962e873ffd971d65154c7d3aa7088779604aeaafd5ec97b7a09c910169aff9', 'c85bb1ec037e022c88062eb3a459fed7a490915658a473f37edbfbe735ce8bd1'), 1028: ('b797e21fdaa4b2c284ffcb1bf580f823a1d9211c4e911e28edeefe186c61e83f', '01136816759082f49b7bdf4fd58a84b486e398e67f63bfa5026cae8a6a4c4a0f'), 1072: ('1e8ec33b73bf4c53332840fef3075b9af9d09293c19b5816b6f7d31419c7930a', 'aace0927537d7009f437521cbf943e5532410d7b9c88c4d373a410597c807663'), 1107: ('de4593765e501dae52f27e921c5a2b8513d875414ea6b5676c6927912a21d318', '20b75addf6a0bb9ec17c242eb33d3c29033186b5810205c187bb196b8b45f7e9'), 1109: ('ea1dbe7d7220f6f4280f124f68d8b20ab46d9b8355e51dd7243871c43c476d66', '0aecad26ce947c70641b0cfaaf0a0f6bc0925ae3304b8840514c7cced3a88d81'), 1173: ('45db3264907c8b30fc3a3441918be15cf5d52a4b01154c1a3caa5b4c10cb7d94', '2aeab552c01aa02851f9da5a5e8be3f5ab2b04745e396d5d4687f5252344cdb2'), 1182: ('5ec2e0b2fbbfed03c7078a72463816e3f849b324f21310333a02585304246076', '463e67c7ad966ff8dbfc63199671978d0f79f84f89f42991a8e10d41f37200c8'), 1186: ('c068a583802cf34f771b6260a1b31afbad4d6c9435ed58d771a857f0adc653ad', 'a6b80cd75e1213682cbb0ee11a5a7f269c73877d532d156734a89fe054c39aa4'), 1194: ('e9a5681d4d696a9bd1e186202252d4b7088c94366db47d765a504ed70e6b714b', '4888a6a6259357129d5890f619bf406e95d8de157ae22f033d8c5d5300dab80d'), 1222: ('d09ec2946a191f6f6b5c23af322d5a547d3eca926fd4ec5dc5bfd73bf7e33f31', '7226907165b97d304ab1ea6de0ad71112f3e2db998c55494643c52eeb6be463b'), 1225: ('07578ffc659bffebcdcf089b1f765bb929a86d0d6566e6063c1f1c8686a2a325', '67a906b5865db00ce3780b2f3fb51fa794a6ea60692be2d7fe1d9dc862c64406'), 1227: ('d8e585cbc05fa81518a6840a59b369a2abbbbcabde442ba334774ac66fffbd7c', '9c539b25ec189eacb4ad4435449a0b6b38da16f0f607148f1f331a5aea3e9c30'), 1234: ('a81d07a9580ac67a520afc2c1d1aae4fbdffaa0f6fcb768d5d3f9242ad3073fd', 'e5687acd52423b452dfcab869825412eb0db70d2e18784428f3cf05059d97f96'), 1289: ('8f2a868bfb32e1412ef5edf7c7b9398602186496af1acb7b53f77017914782af', 'cfab4e179b3b61bc5fe197ed1951d20448c99b9d007dc4f6822d878887eed5bd'), 1291: ('a69dc2b408969b820941570f5af20494e3d3aa7b9d60108dafdedf77e8165ee9', '7c5a9abfa454ae47a454d82a9bd49cd4379e7796d05339a40d80989101a58b5d'), 1292: ('3c1df0362f9c0cfd44727dcae7ed7421467a07bec0c29bdc289202048ebce996', '5af73715cba2106a6c781f8baaf72203ee7aa42fbae8d14e959d7177a1477f2f'), 1293: ('1aad92359365443d00ec1eef4857b20d0f636bf8aac07aea316c131ede95229b', 'b3231e6b31d9c7be20612e37b6d0b389cd833b5cce2ba281257e06d848abdbd2'), 1294: ('908e920ae8127d4b83d76edd932e47e2c914e8297fae6aaf27ea62018c2bf5f9', 'b0dc5ef8e674c8ed730e8c88dbd5af7c3662659376778106550dcb916b724401'), 1295: ('2a641f4397e4cc7690e156038e872894a59362145d42269dacd1d5f1a94a7ab9', 'a4cbd7c6f63bf4ad25abac655b9f8408bde89216320f86a979e607b980ab9778'), 1296: ('2c5ee5891d25db669c5be143a5225f54a4df60039e7bed252b27822bc9d25c75', '4b07480aff916365dac5104d50e84a659f1fcb9a0819592b0dbfeb9c803f68bb'), 1297: ('2279542da521af6f7e50613ad6c5cc7595cf145efec6cf1a68779aa047f8622e', '993989ebbe6049a4d89eb799dac305f6ef201b632ce3654279729532b9a1505b'), 1299: ('1623440aed8229533fd190875bb244eb5ae5b56f7f42c7cc094c9dbde546cf5a', '56aba42c33cf2f36fa99034f7880b8ee0d1e34a4faa42aadc516809dec1faf78'), 1310: ('bca63bc0a46b5ce432ced88a13f7d6627a1da3d37ff1de38018240a2b9d2bb86', '2b03e7290d535a2cdacef9621977d3b164b99cdb23b5454ab09ba3d160a3ef39'), 1352: ('3ae5b1c1fa98ed81009f949c24cf6dbf99540ca75eae241859117ac6d1d79fa7', '5a8b0e7ea7ddd9ef651d95d2d503f5b6d70b17067f42ede7ad3b96daa482f0a3'), 1354: ('de9d45d0cbbc5dd12d13552ec174f803a6e5bc9b69e427187efd03ca62dc93fa', '703f8be06176952b470c1fee372aa001f50db7937477084669a282b6329ad530'), 1355: ('b8e124eb82e7a18fa67d275e5dc6c36b05dcbf89d79f185ec032c1a77e32e6bc', 'bf3c789a5bccaf257e93a5731753e1d482d1cc7d3b8991f36c56b2137aa2c93c'), 1361: ('1fb8a6b987188f50e613071c162b34c36f29242ce2a77df609803d35452e6615', 'd692ccbd79eda9de5fa9e8f68dd52bc388a540296c78fed7716571b7fda6682b'), 1364: ('4495cc0c2f8367eedcfa974769616e5c84a76b4635464957f344719ceafbe221', 'b2f932d8f425d01cdc479edda84b7bc8d39f4c6b42c0d1c27d6ce32249a288b2'), 1394: ('3c74eb6f9a73012f646351fac53d7a588f040f5ee9ca0ea5668d073c4394a00a', '723d37fe9ed7e798de52178a3c6400600e48fc1e2f44393b3834d4f9b24c691c')}
