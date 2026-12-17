from __future__ import annotations
import ast,copy,hashlib,importlib.util,json,os,shutil,subprocess,sys,tarfile,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
OUTPUT=TASK/'output';OUTPUT.mkdir()
OLD_ROOT=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c/source')
OLD_REPORT=OLD_ROOT/'build/disk-init-runtime/revisions/20261217T215652Z-8bf58ae3cfd1/build/native/report.json'
PART_REPORT=Path('/data/heptakernel-284970-build/fionbio-component-03/native/report.json')
SOURCE=TASK/'source'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def raw_copy(path,target):
    path=Path(path).resolve();raw=path.read_bytes();target=Path(target)
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    assert target.read_bytes()==raw
    return identity(path)
def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
commands=[]
def run(name,argv,pass_fds=()):
    record=dict(name=name,argv=[str(x) for x in argv],started_ns=time.monotonic_ns())
    process=subprocess.run(record['argv'],capture_output=True,timeout=120,pass_fds=tuple(pass_fds))
    record.update(returncode=process.returncode,finished_ns=time.monotonic_ns())
    for stream,raw in (('stdout',process.stdout),('stderr',process.stderr)):
        path=OUTPUT/(name+'.'+stream);path.write_bytes(raw);record[stream]=identity(path)
    commands.append(record);save(OUTPUT/'commands.json',commands)
    assert process.returncode==0,record
    return process.stdout
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
    return module
report=dict(schema='heptakernel.fionbio106-real-object-binding-components.v1',status='FAIL',
    authored_base='5ba92e3d10f85f6f65f676f2131f12514fc946ec',
    candidate_commit='eba0b32e19f1f2c87b65deeacf354790a440ac59',
    source_root=str(SOURCE),old_runtime_source=str(OLD_ROOT),
    new_hia_compiler_executions=0,guest_executions=0,privileged_host_executions=0,
    runtime_qualified=False,full_linux_acceptance='HOLD',
    full_runtime_source_and_compiler_admission_claimed=False,
    scope='Real105+1 objects; standalone fresh105/106 links and structural binders only',
    report_path_rewriting=False,source_constant_overrides=False,old_trees_modified=False)
try:
    original_raw=OLD_REPORT.read_bytes();original=json.loads(original_raw)
    assert original['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1'
    assert original['status']=='COMPILED' and original['linked_object_count']==105
    assert len(original['object_paths'])==len(original['object_sha256'])==105
    part_raw=PART_REPORT.read_bytes();part=json.loads(part_raw)
    assert len(part_raw)==45563 and sha(part_raw)=='0d8c42f2d921c36060b504b82a2a7074c067b3e344edfed0ab39fae94dbb83c9'
    assert part['schema']=='heptakernel.disk-init-fionbio-native-build.v1' and part['status']=='COMPILED'
    assert part['native']['object_sha256']=='c44a0dab22be22b53289f612504540300bfc2a2da672ff9b75a468cf9aa573ba'
    report['original_reports']={'nonblock105':raw_copy(OLD_REPORT,OUTPUT/'original-native105-report.json'),
        'fionbio_component':raw_copy(PART_REPORT,OUTPUT/'original-fionbio-component-report.json')}
    sys.path[:0]=[str(OLD_ROOT/'tests'),str(OLD_ROOT/'tools')]
    import disk_init_nonblock_runtime_build_support as native
    import disk_init_nonblock_inventory_codec as old_codec
    import disk_init_tls_runtime_binding_support as old_tls
    import disk_init_bootcall_runtime_binding_support as old_bootcall
    old_inventory=native.metadata_inventory(original)
    assert old_inventory['kind']==old_tls.NONBLOCK_KIND and len(old_inventory['object_paths'])==105
    assert old_inventory['object_paths']==original['object_paths']
    # Each symlink resolves to its real original source identity; no original
    # report, module ROOT or source constant is rewritten for this component.
    for directory in ('src','compatibility','tests','tools'):
        (SOURCE/directory).mkdir(exist_ok=True)
    aliases={
        'src/disk_init_nonblock.hepta':old_inventory['nonblock']['binding']['source']['path'],
        'compatibility/disk-init-nonblock-abi.json':old_inventory['nonblock']['binding']['abi']['path'],
        'src/disk_init_fionbio.hepta':part['binding']['source']['path'],
        'compatibility/disk-init-fionbio-abi.json':part['binding']['abi']['path'],
        'tests/hia_link_scalar_support.py':str(OLD_ROOT/'tests/hia_link_scalar_support.py'),
        'tests/virtio_blk_legacy_support.py':str(OLD_ROOT/'tests/virtio_blk_legacy_support.py')}
    for relative,target in aliases.items():
        path=SOURCE/relative;assert not path.exists();path.symlink_to(target)
    codec=load('disk_init_fionbio_inventory_codec',SOURCE/'tests/disk_init_fionbio_inventory_codec.py')
    new_tls=load('disk_init_tls_runtime_binding_support',SOURCE/'tests/disk_init_tls_runtime_binding_support.py')
    new_bootcall=load('disk_init_bootcall_runtime_binding_support',SOURCE/'tests/disk_init_bootcall_runtime_binding_support.py')
    for name,row in json.loads((TASK/'candidate-sources.json').read_bytes()).items():
        path=SOURCE/name;assert git_blob(path.read_bytes())==row['blob']
        compile(ast.parse(path.read_bytes(),filename=str(path)),str(path),'exec')
    assert codec.FIONBIO_KIND==new_tls.FIONBIO_KIND==new_bootcall.FIONBIO_KIND
    inventory=dict(old_inventory,kind=codec.FIONBIO_KIND,fionbio=part,
        object_paths=old_inventory['object_paths']+[part['native']['path']],
        object_sha256=old_inventory['object_sha256']+[part['native']['object_sha256']])
    save(OUTPUT/'inventory106.json',codec.to_json_inventory(inventory))
    assert codec.loads_inventory((OUTPUT/'inventory106.json').read_bytes())==inventory
    save(OUTPUT/'inventory105.json',old_codec.to_json_inventory(old_inventory))
    object_paths=inventory['object_paths'];digests=inventory['object_sha256']
    raw_objects=[]
    for index,(path,digest) in enumerate(zip(object_paths,digests,strict=True)):
        raw=Path(path).read_bytes();assert sha(raw)==digest
        (OUTPUT/'raw-objects').mkdir(exist_ok=True)
        (OUTPUT/'raw-objects'/('%03d.o'%index)).write_bytes(raw);raw_objects.append(raw)
    assert len(raw_objects[105])==38600
    source_paths=set(new_bootcall.source_paths(fionbio=True))
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.suffix=='.py' and (path.is_relative_to(OLD_ROOT) or path.is_relative_to(SOURCE)):
                source_paths.add(path)
    source_paths.update({Path(part['binding']['source']['path']),Path(part['binding']['abi']['path']),
        SOURCE/'arch/x86_64/disk_init_fionbio_boot.S',OLD_ROOT/'arch/x86_64/disk_init_nonblock_boot.S',
        OLD_ROOT/'arch/x86_64/disk_init_boot.ld',Path(__file__).resolve()})
    frozen_sources={str(path.resolve()):identity(path) for path in sorted(source_paths)}
    report['source_inputs']=frozen_sources
    report['source_aliases']={str(SOURCE/relative):dict(target=target,identity=identity(SOURCE/relative))
        for relative,target in aliases.items()}
    for index,(name,row) in enumerate(frozen_sources.items()):
        raw_copy(name,OUTPUT/'source-snapshots'/('%03d'%index))
    save(OUTPUT/'source-inputs.json',frozen_sources)
    for label,component in (('original105',original),('component106',part)):
        for name,row in component['source_inputs'].items():assert identity(name)==row
        report.setdefault('original_source_identity_counts',{})[label]=len(component['source_inputs'])
    tools={}
    for name in ('ld','nm','objcopy'):
        row=original['tools'][name];actual=identity(row['path'])
        assert actual['sha256']==row['sha256'] and actual['path']==str(Path(row['path']).resolve())
        if 'bytes' in row:assert actual['bytes']==row['bytes']
        tools[name]=actual
    cc=shutil.which('cc');assert cc
    tools['cc']=identity(cc);report['tools']=tools
    linker=OLD_ROOT/'arch/x86_64/disk_init_boot.ld';report['linker']=identity(linker)
    def linked(prefix,boot_source,paths,hashes):
        boot=OUTPUT/(prefix+'-boot.o');elf=OUTPUT/(prefix+'.elf');elf32=OUTPUT/(prefix+'32.elf')
        run(prefix+'-assemble',[cc,'-m64','-c','-nostdlib','-fno-pie',boot_source,'-o',boot])
        with native.sealed_objects([boot],[identity(boot)['sha256']]) as sealed_boot, \
                native.sealed_objects(paths,hashes) as sealed:
            run(prefix+'-link',[tools['ld']['path'],'-nostdlib','-z','noexecstack',
                '-z','max-page-size=0x1000','-T',linker,'-o',elf,
                *sealed_boot['paths'],*sealed['paths']],
                pass_fds=sealed_boot['descriptors']+sealed['descriptors'])
            native.verify_originals([boot],sealed_boot['payloads'])
            native.verify_originals(paths,sealed['payloads'])
            seal_receipt=dict(objects=len(paths),object_sha256=sealed['sha256'],
                seals=sealed['seals'],observer_seals=sealed_boot['seals'])
        assert not run(prefix+'-undefined',[tools['nm']['path'],'-u',elf]).strip()
        run(prefix+'-convert',[tools['objcopy']['path'],'-O','elf32-i386',elf,elf32])
        return dict(boot=identity(boot),elf=identity(elf),elf32=identity(elf32),seals=seal_receipt)
    original_link=linked('retained105',OLD_ROOT/'arch/x86_64/disk_init_nonblock_boot.S',
        old_inventory['object_paths'],old_inventory['object_sha256'])
    fresh_link=linked('fionbio106',SOURCE/'arch/x86_64/disk_init_fionbio_boot.S',object_paths,digests)
    report['links']={'retained105':original_link,'fionbio106':fresh_link}
    positives=[];proofs={};complete_images=[]
    for bit,field in ((64,'elf'),(32,'elf32')):
        old_final=native.image_elf(Path(original_link[field]['path']).read_bytes())
        before=old_tls.bind_inventory(old_final,old_inventory)
        after=new_tls.bind_inventory(old_final,old_inventory);assert before==after
        sys.modules['disk_init_tls_runtime_binding_support']=old_tls
        old_boot=old_bootcall.bind_inventory(old_final,old_inventory)
        sys.modules['disk_init_tls_runtime_binding_support']=new_tls
        new_boot=new_bootcall.bind_inventory(old_final,old_inventory);assert old_boot==new_boot
        final=native.image_elf(Path(fresh_link[field]['path']).read_bytes())
        proof=new_tls.bind_inventory(final,inventory)
        boot_proof=new_bootcall.bind_inventory(final,inventory)
        uv=new_tls.bind_userviews_inventory(final,inventory)
        assert uv==proof['userviews_binding']==boot_proof['userviews_binding']
        assert proof['metadata_inventory']==boot_proof['complete_runtime_metadata_inventory']
        assert proof['fionbio_object']==boot_proof['fionbio_object']
        assert proof['fionbio_binding']==boot_proof['fionbio_binding']
        assert proof['native_object_count']==boot_proof['native_object_count']==106
        assert uv['owner_object_indices']==[75,103,105] and uv['metadata_offsets']==[0,6432,7744]
        assert uv['metadata_member_bytes']==[6432,1312,1632] and uv['metadata_bytes']==9376
        assert uv['record_counts']==[20,4,5] and uv['caller_external_call_counts']==[35,3,2]
        assert proof==json.loads(json.dumps(proof)) and boot_proof==json.loads(json.dumps(boot_proof))
        proofs[str(bit)]={'tls':proof,'bootcall':boot_proof,'userviews':uv,'retained105_exact_equal':True}
        save(OUTPUT/('proofs-'+str(bit)+'.json'),proofs[str(bit)])
        assert json.loads((OUTPUT/('proofs-'+str(bit)+'.json')).read_bytes())==proofs[str(bit)]
        parsed=[native.object_elf(raw) for raw in raw_objects]
        definitions={name:path for path,obj in zip(object_paths,parsed,strict=True)
            for name,row in obj['symbols'].items()
            if row['info']==18 and row['section']==obj['sections']['.text']['index']}
        complete=[new_tls._bind_text(path,digest,obj,final,definitions)
            for path,digest,obj in zip(object_paths,digests,parsed,strict=True)]
        assert len(complete)==106
        save(OUTPUT/('complete-native-rows-'+str(bit)+'.json'),complete)
        save(OUTPUT/('symbols-'+str(bit)+'.json'),final['symbols'])
        complete_images.append(dict(bits=bit,native=complete,image=fresh_link[field]))
        positives.append(dict(bits=bit,original105_tls_exact_equal=True,original105_bootcall_exact_equal=True,
            full106_tls=True,full106_bootcall=True,full106_userviews=True))
    assert proofs['64']['tls']==proofs['32']['tls']
    assert proofs['64']['bootcall']==proofs['32']['bootcall']
    save(OUTPUT/'executable-binding.json',dict(linked=fresh_link['elf'],image=fresh_link['elf32'],
        observer=fresh_link['boot'],linker=report['linker'],sealed_inputs=fresh_link['seals'],
        fionbio_metadata_inventory=identity(OUTPUT/'inventory106.json'),
        executable_binding=dict(images=complete_images,total_native_object_count=106),
        qualification_scope=report['scope'],runtime_qualified=False))
    report['positive_bindings']=positives
    report['actual_bind_calls']=dict(original105=4,candidate105=4,candidate106=6)
    controls=[]
    image_raw=Path(fresh_link['elf']['path']).read_bytes();final=native.image_elf(image_raw)
    def refuse(label,operation):
        try:operation()
        except (AssertionError,KeyError,ValueError,TypeError) as error:
            controls.append(dict(name=label,error=type(error).__name__,message=str(error)))
            save(OUTPUT/'negative-controls.json',controls);return
        raise AssertionError('accepted altered full image/inventory: '+label)
    for name,binder in (('tls',new_tls.bind_inventory),('bootcall',new_bootcall.bind_inventory)):
        refuse(name+'-105-inventory-on106-image',lambda binder=binder:binder(final,old_inventory))
        wrong=copy.deepcopy(inventory);wrong['object_paths']=wrong['object_paths'][:105];wrong['object_sha256']=wrong['object_sha256'][:105]
        refuse(name+'-missing106-tail',lambda binder=binder,wrong=wrong:binder(final,wrong))
        wrong=copy.deepcopy(inventory);wrong['kind']='unrecognized-106'
        refuse(name+'-unknown-kind',lambda binder=binder,wrong=wrong:binder(final,wrong))
        wrong=copy.deepcopy(inventory);wrong['unexpected']=True
        refuse(name+'-unknown-inventory-key',lambda binder=binder,wrong=wrong:binder(final,wrong))
    refuse('old105-binder-refuses106-kind',lambda:old_tls.bind_inventory(final,inventory))
    wrong=copy.deepcopy(inventory);wrong['fionbio']['native']['path']=object_paths[104]
    refuse('fionbio-component-substitution',lambda:new_tls.bind_inventory(final,wrong))
    wrong=copy.deepcopy(inventory);wrong['object_sha256'][105]='0'*64
    refuse('fionbio-raw-digest-mismatch',lambda:new_tls.bind_inventory(final,wrong))
    wrong=copy.deepcopy(inventory);wrong['callers'][1]['imports']['native_disk_init_idt_activate']=([1],1,28,1)
    refuse('bootcall-typed-signature-change',lambda:new_bootcall.bind_inventory(final,wrong))
    for name,offset in (
            ('uabi-third-member-byte',final['sections']['.hia.uabi']['offset']+7744+40),
            ('fionbio-complete-text-byte',final['sections']['.text']['offset']+
                proofs['64']['tls']['fionbio_object']['text_base']-final['sections']['.text']['address']),
            ('fionbio-import-rel32-byte',final['sections']['.text']['offset']+
                proofs['64']['tls']['fionbio_object']['text_base']-final['sections']['.text']['address']+
                proofs['64']['tls']['fionbio_object']['relocations'][0]['offset'])):
        altered=bytearray(image_raw);altered[offset]^=1
        target=OUTPUT/(name+'.elf');target.write_bytes(altered)
        refuse(name,lambda target=target:new_tls.bind_inventory(target,inventory))
    assert len(controls)==15
    report['negative_controls']=controls
    for name,row in frozen_sources.items():assert identity(name)==row
    for alias,row in report['source_aliases'].items():
        assert os.readlink(alias)==row['target'] and identity(alias)==row['identity']
    for label,component in (('original105',original),('component106',part)):
        for name,row in component['source_inputs'].items():assert identity(name)==row
    for path,raw in zip(object_paths,raw_objects,strict=True):assert Path(path).read_bytes()==raw
    assert OLD_REPORT.read_bytes()==original_raw and PART_REPORT.read_bytes()==part_raw
    for row in tools.values():assert identity(row['path'])==row
    assert identity(linker)==report['linker']
    report.update(status='PASS',all106_original_object_bytes_unchanged=True,
        original105_outputs_exactly_equal=True,full106_binders_json_stable=True,
        complete_metadata_sections_bound=True,unknown_tail_and_metadata_mutations_rejected=True,
        saved_proofs_reread=True,source_tools_objects_reports_reread=True)
except BaseException as error:
    report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
    raise
finally:
    save(OUTPUT/'report.json',report)
    files={str(path.relative_to(TASK)):identity(path) for path in sorted(TASK.rglob('*'))
        if path.is_file() and not path.is_symlink() and path.name not in
            ('artifact-manifest.json','artifacts.tar.gz','archive-index.json')}
    save(TASK/'artifact-manifest.json',dict(schema='heptakernel.fionbio106-binding-artifacts.v1',files=files))
    archive=TASK/'artifacts.tar.gz'
    with tarfile.open(archive,'w:gz') as tar:
        for relative in files:tar.add(TASK/relative,arcname=relative,recursive=False)
        tar.add(TASK/'artifact-manifest.json',arcname='artifact-manifest.json',recursive=False)
    archive_index=dict(status=report['status'],report=identity(OUTPUT/'report.json'),
        artifact_manifest=identity(TASK/'artifact-manifest.json'),archive=identity(archive),
        files=len(files),guest_executions=0,runtime_qualified=False,
        full_runtime_source_and_compiler_admission_claimed=False)
    save(TASK/'archive-index.json',archive_index)
    print(json.dumps(archive_index,sort_keys=True),flush=True)
