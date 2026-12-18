#!/usr/bin/env python3
"""Stdlib data-only audit. No project import, compiler, native entry or saved replay."""
import collections, gzip, hashlib, io, json, pathlib, stat, struct, tarfile, zipfile, zlib
HERE=pathlib.Path(__file__).resolve().parent
ZIP=HERE/'formatter-f2a2ea74-run50251835781.zip'
OUT=HERE/'audit126'; OUT.mkdir(exist_ok=True)
CIROOT='/__w/HeptaKernel/HeptaKernel/'
PREFIX='build/task-waitid-siginfo-normal-'
HEAD='f2a2ea741c1fc3ddc97ec0345dc35a5eb216203c'
EXPECTED_SHA='79c6634ec2ff87815ee827c7412196cc3dedbd4c79fab5d35e2e993b97aa5edd'
SHA=lambda b:hashlib.sha256(b).hexdigest()
GIT=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def write(name,obj): (OUT/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
def need(ok,*why):
    if not ok: raise AssertionError(why)
def api(name):
    x=json.loads((HERE/name).read_bytes())
    if 'structuredContent' in x:
        x=x['structuredContent'];return json.loads(x['content']) if 'content' in x else x
    return x
def sections(data):
    need(data[:6]==b'\x7fELF\x02\x01','ELF64 little endian')
    off=struct.unpack_from('<Q',data,40)[0];size,count,strings=struct.unpack_from('<HHH',data,58)
    need(size==64 and 0<strings<count,'ELF sections')
    rows=[struct.unpack_from('<IIQQQQIIQQ',data,off+i*size) for i in range(count)]
    h=rows[strings];names=data[h[4]:h[4]+h[5]];out={}
    for h in rows:
        n=names[h[0]:].split(b'\0',1)[0].decode('ascii')
        need(h[1]==8 or h[4]+h[5]<=len(data),'section bound',n)
        out[n]={'size':h[5],'data':b'' if h[1]==8 else data[h[4]:h[4]+h[5]]}
    return out
def main():
    whole=ZIP.read_bytes();need(len(whole)==18984895 and SHA(whole)==EXPECTED_SHA,'whole ZIP')
    with zipfile.ZipFile(ZIP) as z:
        entries={};bysha=collections.defaultdict(list)
        for info in z.infolist():
            p=pathlib.PurePosixPath(info.filename)
            need(not p.is_absolute() and '..' not in p.parts and '\\' not in info.filename,'unsafe ZIP name',info.filename)
            need(info.filename not in entries and not info.is_dir(),'duplicate/directory',info.filename)
            mode=info.external_attr>>16;need(not stat.S_ISLNK(mode),'symlink',info.filename)
            b=z.read(info);need(len(b)==info.file_size and zlib.crc32(b)==info.CRC,'member CRC',info.filename)
            r={'path':info.filename,'bytes':len(b),'sha256':SHA(b),'git_blob':GIT(b),'crc32':f'{info.CRC:08x}','zip_mode':mode,'compressed_bytes':info.compress_size}
            entries[info.filename]=r;bysha[r['sha256']].append(info.filename)
        need(len(entries)==3797 and sum(r['bytes'] for r in entries.values())==103249639,'ZIP inventory')
        write('zip-member-index.json',{'schema':'heptakernel.original-ci-zip-members.v1','zip_bytes':len(whole),'zip_sha256':SHA(whole),'members':entries,'unique_contents':len(bysha),'unique_content_bytes':sum(entries[a[0]]['bytes'] for a in bysha.values())})
        js=lambda n:json.loads(z.read(n))
        source=js(PREFIX+'source-state/report.json');final=js(PREFIX+'source-state/final-observation.json')
        prepared=js(PREFIX+'prepared/report.json');native=js(PREFIX+'native/report.json')
        host=js(PREFIX+'host/report.json');ci=js(PREFIX+'ci/report.json')
        reports={PREFIX+n+'/report.json':v for n,v in [('source-state',source),('prepared',prepared),('native',native),('host',host),('ci',ci)]}
        reports[PREFIX+'source-state/final-observation.json']=final
        controls={}
        for name in host['source_control_reports']:
            p=PREFIX+'host/source-controls/'+name+'/report.json';reports[p]=controls[name]=js(p)
        for n in ('build/link-disjoint-compiler/report.json','build/kernel-compiler/report.json'):reports[n]=js(n)
        tree=json.loads((HERE/'source-tree-parsed-prior-api.json').read_bytes())['tree'];commit=api('source-commit-api-original.json')
        need(commit['sha']==HEAD and commit['tree']['sha']==tree['sha'] and tree['truncated'] is False,'fresh commit / prior full tree')
        gitpaths={r['path']:r for r in tree['tree'] if r['type']=='blob'}
        need(source['source_commit']==ci['source_commit']==final['source_commit']==HEAD,'source HEAD')
        need(source['actual_dependency_count']==ci['actual_dependency_count']==187,'dependencies187')
        need(len(source['source_files'])==191 and len(prepared['source_inputs'])==187,'source counts')
        need(prepared['source_inputs']==native['source_inputs']==host['source_inputs'],'three source maps')
        need(source['source_files']==final['source_files_after'],'source after unchanged')
        sourcechecks=[]
        for rel,row in source['source_files'].items():
            need(row['path']==CIROOT+rel and row['git_blob']==gitpaths[rel]['sha'],'Git source record',rel)
            names=[n for n in (rel,PREFIX+'source-state/inputs/'+rel,PREFIX+'prepared/inputs/'+rel,PREFIX+'native/inputs/'+rel,PREFIX+'host/inputs/'+rel) if n in entries]
            need(names,'source absent',rel)
            for n in names:need(all(entries[n][k]==row[k] for k in ('bytes','sha256','git_blob')),'source copy',n)
            if rel in prepared['source_inputs']:
                for stage in ('prepared','native','host'):need(PREFIX+stage+'/inputs/'+rel in names,'missing independent source copy',stage,rel)
                need({k:row[k] for k in ('path','bytes','sha256')}==prepared['source_inputs'][rel],'source identity',rel)
            sourcechecks.append({'relative_path':rel,'git_blob':row['git_blob'],'sha256':row['sha256'],'bytes':row['bytes'],'zip_copies':names})
        write('source-binding-checks.json',{'source_commit':HEAD,'tree':tree['sha'],'full_tree_entries':len(tree['tree']),'git_bound_files':len(sourcechecks),'dependency_files':187,'checks':sourcechecks,'method':'Original records / archived copies hashed against immutable Git tree. No project code imported.'})
        checks=[];external={};unresolved=[];primarychecks=[]
        primaryfiles={'kernel/exit.c':HERE/'linux-primary-originals/kernel-exit.c','include/uapi/asm-generic/siginfo.h':HERE/'linux-primary-originals/siginfo.h'}
        def scan(v,loc):
            if isinstance(v,dict):
                if isinstance(v.get('path'),str) and isinstance(v.get('sha256'),str) and isinstance(v.get('bytes'),int):
                    path=v['path'];rel=path[len(CIROOT):] if path.startswith(CIROOT) else path;names=[];method='exact-original-path'
                    if rel in entries:names=[rel]
                    elif not rel.startswith('/'):
                        names=[n for n in (PREFIX+'source-state/inputs/'+rel,PREFIX+'prepared/inputs/'+rel,PREFIX+'native/inputs/'+rel,PREFIX+'host/inputs/'+rel) if n in entries];method='archived-source-copies'
                    if not names and v['sha256'] in bysha:names=bysha[v['sha256']];method='content-equivalent-member-only'
                    if names:
                        for n in names:
                            need(entries[n]['bytes']==v['bytes'] and entries[n]['sha256']==v['sha256'],'report identity',loc,n)
                            if 'git_blob' in v:need(entries[n]['git_blob']==v['git_blob'],'report Git blob',loc,n)
                        checks.append({'location':loc,'original_path':path,'bytes':v['bytes'],'sha256':v['sha256'],'method':method,'zip_members':names})
                    elif path in primaryfiles:
                        raw=primaryfiles[path].read_bytes()
                        need(len(raw)==v['bytes'] and SHA(raw)==v['sha256'] and GIT(raw)==v['git_blob'],'pinned Linux primary original',path)
                        primarychecks.append({'location':loc,'identity':v,'method':'Exact gregkh/linux blob fresh official GET; original not a ZIP member','local_file':str(primaryfiles[path])})
                    elif path.startswith(('/usr/','/opt/')):external[path]=v
                    else:unresolved.append({'location':loc,'identity':v})
                for k,w in v.items():scan(w,loc+'/'+str(k))
            elif isinstance(v,list):
                for i,w in enumerate(v):scan(w,loc+'/'+str(i))
        for n,r in reports.items():scan(r,n)
        write('report-identity-checks.json',{'checked_occurrences':len(checks),'checks':checks,'external_CI_tools_recorded_only_not_locally_rehashed':external,'pinned_Linux_primary_references_checked_by_exact_official_blob_GET':primarychecks,'unresolved_archive_identities':unresolved})
        need(not unresolved,'unresolved non-system identities',unresolved[:3])
        need(source['status']=='SOURCE_BOUND' and final['status']=='SOURCE_UNCHANGED','source lifecycle',final['status'])
        need(final['errors']==[] and final['host_tools_unchanged'] and final['python_unchanged'] and final['toolchain_sources_unchanged'],'final identities')
        need(source['toolchain_sources']==final['toolchain_sources_after']==ci['toolchain_sources'],'toolchain pins')
        need(prepared['status']=='PREPARED' and native['status']=='COMPILED' and host['status']==ci['status']=='PASS','original statuses')
        need(source['source_binding']==prepared['source_binding']==native['binding']==host['source_binding'],'component binding')
        need(host['original_graph']==native['graph'] and host['original_native_stack']==native['stack'] and host['original_native_text_binding']==native['native_text_binding'],'native host binding')
        need(source['host_tools']==ci['host_tools'] and source['python']==ci['python'],'CI setup host tools binding')
        need(host['tools']['python']=={k:ci['python']['executable'][k] for k in ('path','bytes','sha256')},'executed host Python identity')
        need(ci['frozen_formatter_source_origin']=='76fa80e31ca04d70252a16e4bed831bb9a3bd861','frozen origin')
        need(all(host['tools'][k]==native['compilers'][k] for k in ('core','disjoint')),'compiler binding')
        for name,c in controls.items():
            need(c['name']==name and c['status']=='COMPILED_CONTROL','control status',name)
            need(c['compiler_invocations']==2 and c['compiled_object_count']==1,'control compiles',name)
            need(c['original_native_report']==host['native_report'] and c['compilers']==native['compilers'],'control original binding',name)
            need(c['source_binding']==native['binding'] and c['runtime_qualified'] is False and c['full_linux_acceptance']=='HOLD','control scope',name)
        need(len(controls)==host['compiled_source_controls']==host['rejected_source_controls']==24,'24 controls')
        need(host['completed_control_compiler_invocations']==ci['control_compiler_invocations']==48,'48 compiles')
        need(ci['production_identical_compiler_invocations']==2,'production compile pair')
        for n,r in native['compile_files'].items():
            if n.endswith('.stdout'):need(r['sha256']==native['native_text_binding']['object_sha256'],'production identical object')
        objsections=sections(z.read(PREFIX+'native/objects/waitid-siginfo-normal.o'))
        libsections=sections(z.read(native['shared_library']['path'][len(CIROOT):]));textbind=native['native_text_binding']
        need(objsections['.text']['data']==libsections['.text']['data'],'whole linked text unchanged')
        need(SHA(objsections['.text']['data'])==textbind['text_sha256'] and len(objsections['.text']['data'])==textbind['text_bytes']==ci['text_bytes']==10214,'ELF complete text')
        meta=[(n,v) for n,v in libsections.items() if v['size']==textbind['metadata']['bytes'] and SHA(v['data'])==textbind['metadata']['sha256']]
        need(len(meta)==1 and meta[0][1]['size']==ci['metadata_bytes']==352,'metadata bytes')
        need(ci['native_objects']==native['native_object_count']==native['graph']['prelink']['objects']==1 and ci['ABI_records']==native['graph']['prelink']['records']==len(textbind['abi_records'])==1 and ci['external_relocations']==native['graph']['prelink']['relocations']==len(textbind['relocations'])==0 and ci['ordinary_exports']==native['ordinary_export_count']==len(textbind['exports'])==1,'one-object graph')
        stack=native['stack'];need(stack['complete_export_graph_analyzed'] and stack['standalone_only'] and stack['actual_syscall_stack_not_proved_here'] and stack['full_runtime_stack_proof_required'],'stack scope')
        sv=[]
        for export,row in stack['exports'].items():
            need(row['with_one_call_return_bytes']==row['export_stack_bytes']+8,'stack return',export)
            need(row['required_stack_bytes']==3*row['with_one_call_return_bytes']+4096<=stack['fixed_stack_bytes']==65536,'stack arithmetic',export);sv.append(row['required_stack_bytes'])
        need(max(sv)==ci['actual_required_stack_bytes']==21136,'stack value')
        commandnames=('source','author','prepare','core','kernel','disjoint','native','native-saved','host','saved','finalize','acceptance');commands={}
        for n in commandnames:
            p=PREFIX+'commands/'+n;need(z.read(p+'.started')==b'STARTED\n' and z.read(p+'.exit')==b'0\n','command lifecycle',n)
            need(z.read(p+'.stderr')==b'','command stderr',n)
            commands[n]={s:entries[p+'.'+s] for s in ('started','stdout','stderr','exit')}
        need(js(PREFIX+'commands/source.stdout')==source,'source stdout')
        need(js(PREFIX+'commands/finalize.stdout')==final,'finalize stdout')
        need(js(PREFIX+'commands/saved.stdout')==host['complete_readback']==ci['complete_readback'],'saved stdout')
        need(js(PREFIX+'commands/native.stdout')==js(PREFIX+'commands/native-saved.stdout'),'native verify stdout')
        hs=js(PREFIX+'commands/host.stdout');need(hs['native_entry_attempts']==hs['native_entry_returns']==1400 and hs['status']=='PASS','host stdout')
        ac=z.read(PREFIX+'commands/acceptance.stdout').decode();begin='HEPTAKERNEL_TASK_WAITID_SIGINFO_NORMAL_RECEIPT_BEGIN\n';end='\nHEPTAKERNEL_TASK_WAITID_SIGINFO_NORMAL_RECEIPT_END\n'
        need(ac.startswith(begin) and ac.endswith(end) and json.loads(ac[len(begin):-len(end)])==ci,'acceptance receipt')
        need(set(ci['command_receipts'])==set(commandnames)-{'acceptance'},'CI predecessor receipts')
        write('command-receipt-checks.json',{'command_count':12,'all_started_and_exit_zero':True,'all_stderr_empty':True,'report_stdout_relationships_match':True,'commands':commands})
        # Independent complete data audit; original model/saved verifier is not executed.
        inv=js(PREFIX+'host/case-inventory.json')
        need(inv==host['planned']==js(PREFIX+'prepared/case-inventory.json'),'inventories')
        need(prepared['planned_entries']==inv['entry_count'] and prepared['planned_categories']==inv['categories'] and prepared['planned_root_reuses']==inv['actual_address_reuse_obligations'],'prepared planning')
        need(z.read(PREFIX+'host/seed.bin')==z.read(PREFIX+'prepared/seed.bin'),'same seed')
        need(z.read(PREFIX+'host/oracle-controls.json')==z.read(PREFIX+'prepared/oracle-controls.json'),'same oracle controls')
        traces=[json.loads(s) for s in gzip.decompress(z.read(PREFIX+'host/calls.jsonl.gz')).splitlines()]
        journal=[json.loads(s) for s in z.read(PREFIX+'host/attempts.jsonl').splitlines()]
        need(len(traces)==len(inv['entries'])==1400 and len(journal)==2800,'complete trace count')
        states={};addresses={};intervals={};categories=collections.Counter();results=collections.Counter()
        reuse=destreuse=refresh=payload=guards=distinguished=0;controldiff={}
        for index,(record,spec) in enumerate(zip(traces,inv['entries'],strict=True)):
            for field in ('index','label','kind','lengths','allocation_bytes','root_ids','reset_slots','model'):need(record[field]==spec[field],'trace inventory',index,field)
            need(type(record['result']) is int and 0<=record['result']<1<<64,'result u64',index)
            need(record['saved_linux'] is None,'no external Linux comparison',index)
            control=record['control'];need((control is None)==(record['kind']=='model'),'control kind',index)
            key='original' if control is None else 'control:'+control
            need(key in host['loaded_entry_addresses'] and record['entry_address']==host['loaded_entry_addresses'][key],'recorded entry address',index)
            need(len(record['addresses'])==len(record['before'])==len(record['after'])==3,'three roots')
            before=[];after=[];replacements=[]
            for slot,(rootid,size,address) in enumerate(zip(record['root_ids'],record['allocation_bytes'],record['addresses'],strict=True)):
                need(type(address) is int and 64<address<(1<<64)-size-64,'pointer range',index,slot)
                rawb=bytes.fromhex(record['before'][slot]);rawa=bytes.fromhex(record['after'][slot])
                for raw in (rawb,rawa):need(len(raw)==size+128 and raw[:64]==b'\x69'*64 and raw[-64:]==b'\xb7'*64,'full guards',index,slot)
                b=rawb[64:-64];a=rawa[64:-64];need(SHA(b)==spec['before_sha256'][slot],'full before payload',index,slot)
                if rootid in states:
                    reuse+=1;need(address==addresses[rootid],'actual retained address',index,slot)
                    if slot==2:destreuse+=1;need(slot not in record['reset_slots'],'destination not reset',index)
                    if slot in record['reset_slots']:
                        need(slot in (0,1),'read-root refresh only');refresh+=1
                        replacements.append({'slot':slot,'root_id':rootid,'before':(b'\x69'*64+states[rootid]+b'\xb7'*64).hex(),'after':rawb.hex()})
                    else:need(b==states[rootid],'cross-entry complete byte continuity',index,slot)
                else:
                    need(slot not in record['reset_slots'],'no refresh for new root')
                    interval=(address-64,address+size+64)
                    need(all(interval[1]<=lo or hi<=interval[0] for lo,hi in intervals.values()),'retained roots disjoint',index,slot)
                    addresses[rootid]=address;intervals[rootid]=interval
                states[rootid]=a;before.append(b);after.append(a);payload+=size;guards+=128
            need(record['host_input_replacements']==replacements,'exact read refreshes',index)
            common={k:record[k] for k in ('index','label','kind','control','root_ids','addresses','entry_address')}
            attempt=dict(common,event='ATTEMPT',attempt_number=index+1,**{k:record[k] for k in ('lengths','allocation_bytes','reset_slots','host_input_replacements','before','saved_linux')})
            returned=dict(common,event='RETURN',return_number=index+1,result=record['result'])
            need(journal[2*index]==attempt and journal[2*index+1]==returned,'exact journal before and return',index)
            diff=[] if record['result']==spec['expected_result'] else ['return']
            diff.extend('complete-buffer-'+str(i) for i,a in enumerate(after) if SHA(a)!=spec['expected_after_sha256'][i])
            need(after[:2]==before[:2] and after[2][128:]==before[2][128:],'read roots and destination tail preserved',index)
            if control is None:
                need(not diff,'baseline exact result and full payloads',index)
                if record['model']['written_bytes']==24:
                    allowed={off+j for off in (0,4,8,16,20,24) for j in range(4)}
                    need(all(after[2][i]==before[2][i] for i in range(128) if i not in allowed),'104 preserved bytes',index)
                    need([struct.unpack_from('<I',after[2],off)[0] for off in (0,4,8,16,20,24)]==record['model']['siginfo_fields'],'six recorded u32 values',index)
                else:need(after[2]==before[2],'refusal complete destination unchanged',index)
            else:
                need(control in controls and diff,'control distinguished',index);distinguished+=1;controldiff[control]=diff
            categories[record['kind']]+=1;results[str(record['result'])]+=1
        rb=host['complete_readback']
        need(dict(categories)==inv['categories']==host['attempted_categories']==host['returned_categories']==host['verified_categories']=={'model':1376,'source-control':24},'categories')
        need(reuse==inv['actual_address_reuse_obligations']==host['actual_root_reuses']==ci['actual_root_reuses']==rb['actual_root_reuses']==480,'actual reuse')
        need(destreuse==inv['destination_root_reuses_without_host_reset']==ci['destination_reuses_without_reset']==160,'destination continuity')
        need(refresh==inv['explicit_read_input_refreshes']==ci['explicit_read_input_refreshes']==320,'explicit refresh')
        need(len(states)==inv['unique_root_allocations']==host['retained_root_allocations']==ci['retained_root_allocations']==3720,'retained roots')
        need(payload==inv['payload_bytes']==rb['complete_payload_bytes']==537600 and guards==inv['guard_bytes']==rb['complete_guard_bytes']==537600,'all observed bytes')
        need(distinguished==len(controldiff)==24,'unique distinguished controls')
        need(host['native_entry_attempts']==host['native_entry_returns']==host['verified_entries']==ci['actual_formatter_attempts']==ci['actual_formatter_returns']==ci['verified_formatter_entries']==1400,'complete counters')
        trace={'trace_entries':1400,'journal_rows':2800,'categories':dict(categories),'actual_root_reuses':reuse,'destination_reuses_without_reset':destreuse,'explicit_read_input_refreshes':refresh,'retained_allocations':len(states),'payload_bytes_per_side':payload,'guard_bytes_per_side':guards,'full_before_and_after_payload_bytes':payload*2,'distinguished_control_count':distinguished,'control_differences':controldiff,'actual_return_distribution':dict(results),'all_full_guards_read_roots_and_tails_match':True,'all_baseline_results_and_full_payload_hashes_match':True,'all_journal_records_match_trace':True,'all_retained_address_intervals_disjoint_and_reuse_continuous':True,'method':'Independent stdlib data audit against archived inventory; original model generator and saved verifier were not executed.'}
        write('trace-coherence-checks.json',trace)
        for report in (native,host,ci):
            need(report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD','runtime scope')
            for key in ('default_waitid_qualified','default_x32_waitid_qualified','uid_authority_qualified','usercopy_qualified'):need(report[key] is False,'unqualified scope',key)
        need(ci['Linux_wait_syscalls_added']==ci['original_step_entries_added']==ci['guest_executions']==0 and ci['pinned_kernel_executed'] is False and ci['optional_saved_Linux_comparison'] is False,'ordinary formatter only')
        # Content-addressed retention keeps exact original report paths and bytes.
        selected=[n for n in entries if n.startswith(PREFIX)]
        for n in ('build/core-compiler/native-compiler','build/link-disjoint-compiler/compiler-seed','build/link-disjoint-compiler/compiler','build/link-disjoint-compiler/compiler-rebuilt-1','build/link-disjoint-compiler/compiler-rebuilt-2','build/link-disjoint-compiler/candidate/candidate-seed.hepta','build/link-disjoint-compiler/candidate/candidate-self.hepta','build/link-disjoint-compiler/report.json','build/kernel-compiler/report.json'):
            need(n in entries,'retention original input',n);selected.append(n)
        selected.extend(n for n in entries if not n.startswith('build/'));selected=sorted(set(selected))
        retention={'schema':'heptakernel.original-ci-content-retention.v1','source_zip_sha256':EXPECTED_SHA,'run_id':50251835781,'artifact_id':17211077531,'source_commit':HEAD,'members':{n:dict(entries[n],content_member='content/sha256/'+entries[n]['sha256']) for n in selected},'notes':'Original bytes only. Mapping does not rewrite reports. No signed URL or local execution/qualification claim.'}
        write('retention-index.json',retention);bundle=OUT/'original-formatter-ci-evidence.tar.xz';seen=set()
        with tarfile.open(bundle,'w:xz',preset=6) as tar:
            for n in selected:
                r=entries[n]
                if r['sha256'] in seen:continue
                seen.add(r['sha256']);data=z.read(n);item=tarfile.TarInfo('content/sha256/'+r['sha256']);item.size=len(data);item.mode=0o600;item.mtime=0;tar.addfile(item,io.BytesIO(data))
        reread={}
        with tarfile.open(bundle,'r:xz') as tar:
            for item in tar:
                data=tar.extractfile(item).read();need(item.name=='content/sha256/'+SHA(data),'bundle content');reread[SHA(data)]=len(data)
        need(set(reread)==seen and all(reread[entries[n]['sha256']]==entries[n]['bytes'] for n in selected),'all retained members reread')
        summary={'schema':'heptakernel.independent-original-ci-artifact-audit.v1','status':'ORIGINAL_CI_ARTIFACT_DATA_AUDIT_PASS','original_CI_status':'PASS','run_id':50251835781,'job_id':154988824784,'artifact_id':17211077531,'source_commit':HEAD,'source_tree':tree['sha'],'zip_bytes':len(whole),'zip_sha256':SHA(whole),'zip_members_fully_CRC_SHA256_Git_blob_checked':len(entries),'zip_uncompressed_bytes':sum(r['bytes'] for r in entries.values()),'source_gate_Git_bound_files':191,'dependencies_each_in_three_archived_copies':187,'report_identity_occurrences_checked':len(checks),'report_count_checked':len(reports),'external_CI_system_tools_recorded_not_locally_reverified':external,'unresolved_non_system_identities':unresolved,'command_exit_zero_count':12,'native_objects':1,'ABI_records':1,'external_relocations':0,'ordinary_exports':1,'metadata_bytes':352,'object_sha256':textbind['object_sha256'],'whole_linked_text_sha256':textbind['text_sha256'],'text_bytes':textbind['text_bytes'],'original_full_export_stack_required_bytes':21136,'trace':trace,'original_execution_host_uname':ci['execution_host_uname'],'source_toolchain_pins':source['toolchain_sources'],'native_compiler_CI_saved_verifier_executions_by_this_audit':0,'project_module_imports_by_this_audit':0,'local_formatter113_execution02_state':'UNKNOWN_AFTER_ENVIRONMENT_REPLACEMENT','local_formatter113_execution02_is_not_this_CI':True,'desktop_reference105_state':'UNKNOWN_INDEPENDENT','runtime_qualified':False,'default_waitid_qualified':False,'full_linux_acceptance':'HOLD','ordinary_owned_buffers_only':True,'original_reports_or_paths_modified':False,'retention':{'path':str(bundle),'bytes':bundle.stat().st_size,'sha256':SHA(bundle.read_bytes()),'index':'retention-index.json','selected_original_members':len(selected),'unique_content_members':len(seen),'all_retained_contents_reread_and_hashed':True},'limitations':['Data audit does not execute the original saved verifier locally.','External system-tool binaries are absent; their recorded CI identities are preserved only.','No Linux wait semantics, runtime/default route, usercopy, guest, or pinned-kernel qualification is added.']}
        write('summary.json',summary)
        print(json.dumps({k:summary[k] for k in ('status','zip_members_fully_CRC_SHA256_Git_blob_checked','report_identity_occurrences_checked','command_exit_zero_count','retention')}))
if __name__=='__main__':
    try:main()
    except Exception as error:
        import traceback
        write('audit-failure.json',{'status':'AUDIT_INCOMPLETE','error_type':type(error).__name__,'error':str(error),'traceback':traceback.format_exc(),'native_compiler_CI_executions':0})
        raise
