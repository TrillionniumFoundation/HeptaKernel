#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact full-root observations for the new eight-object ordinary retirement graph."""
from __future__ import annotations
import ast,copy,ctypes as C,errno,fcntl,hashlib,json,os,struct,sys,types,zlib
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Native observations require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_claim_retirement_build_support as native
import directory_workspace327_claim_retirement_cases as cases
import directory_workspace327_claim_retirement_reference as model
import author_directory_workspace327_claim_retirement_reference as model_author
import author_directory_workspace327_claim_retirement_runtime as adapter_author
import directory_workspace327_runtime_support as component
sha,identity,write_json=native.sha,native.identity,native.write_json
GUARD=4096
MAX_BUFFER=2*1024*1024
EXPECTED_ENTRIES={'check':1125,'prepare':493,'validate':749,'claim':34}
EXPECTED_CASES=2401
_ALIASES=dict(native=native,cases=cases,model=model,model_author=model_author,adapter_author=adapter_author,component=component)
_MODULES=(native,cases,model,model_author,native.owner_v2,native.author,*component._MODULES)
_BINDINGS={module.__name__:{name:(value,value.__code__) if isinstance(value,types.FunctionType) else (value,None)
 for name,value in vars(module).items() if isinstance(value,(types.FunctionType,types.ModuleType))}
 for module in _MODULES}
CONTROL_PLANS=(
 ('retirement-last-leaf','retirement/retained-prepare',1,model.CANDIDATE_OFFSETS[1]+1894*8,bytes(8)),
 ('retirement-snapshot-alias','retirement/retained-prepare',1,model.SNAPSHOT_AT+model.CURRENT_OFFSETS[0]+1552*8,struct.pack('<Q',1)),
 ('claim-tail-not-zero','claim/retained-first',2,cases.fixture.LOGICAL_BYTES,b'\x7f'))

def function_bindings():
    for name,original in _ALIASES.items():
        assert globals()[name] is original,('module-alias',name)
    result={}
    for module in _MODULES:
        observed={}
        for name,(original,code) in _BINDINGS[module.__name__].items():
            actual=getattr(module,name)
            assert actual is original,(module.__name__,name,'identity')
            if code is not None:
                assert actual.__code__ is code,(module.__name__,name,'code')
                assert actual.__globals__ is vars(sys.modules[actual.__module__])
                observed[name]=dict(module=actual.__module__,name=actual.__name__,
                    filename=actual.__code__.co_filename,first_line=actual.__code__.co_firstlineno)
        result[module.__name__]=observed
    assert cases.model is model and cases.fixture is component.cases
    assert model.mapping_model is component.mapping_model
    assert (model.WORKSPACE_FIRST,model.WORKSPACE_AFTER,model.GUARD_WORDS)==(1568,1895,(1567,1895))
    assert (model.INPUT_MAGIC,model.RECORD_MAGIC)==(3551430469906352968,3553963744696748872)
    assert cases.SIZES=={**model.SIZES,'claim':(16384,24640,1339392)}
    return result

def source_binding():
    return dict(schema='heptakernel.directory-workspace327-claim-retirement-observer-source.v1',
        model_derivation=model_author.check(),adapter_derivation=adapter_author.check(),
        original327_models=component.source_binding(),new_graph=native.source_binding(),
        live_function_bindings=function_bindings(),
        independent_python_model=True,hia_not_interpreted_for_expectations=True,
        current_word_controls_selected_boundaries=True,all327_leaf_ad_words_tested_both_roots=True,
        every_current_and_candidate_word_individually_mutated=False,
        subject_entry_calls=0,privileged_calls=0,guest_executions=0)

def source_paths():
    paths=set(native.source_paths())|set(component.source_paths())|{
        ROOT/'tests/test_directory_workspace327_claim_retirement.py',
        ROOT/'tests/test_directory_workspace327_claim_retirement_source.py',
        ROOT/'tests/directory_workspace327_claim_retirement_source_audit.py',
        Path(__file__).resolve(),Path(cases.__file__).resolve(),Path(model.__file__).resolve(),
        Path(model_author.__file__).resolve(),Path(adapter_author.__file__).resolve(),model_author.ORIGINAL}
    pending=list(paths);seen=set()
    while pending:
        p=pending.pop().resolve()
        assert p.is_relative_to(ROOT) and p.is_file(),p
        if p in seen:continue
        seen.add(p)
        if p.suffix!='.py':continue
        for node in ast.walk(ast.parse(p.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:names=[node.module,*[node.module+'.'+a.name for a in node.names]]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(seen)

def snapshot_sources(output):
    result={}
    for path in source_paths():
        raw=path.read_bytes();name=str(path.relative_to(ROOT))
        row=dict(path=str(path),bytes=len(raw),sha256=sha(raw))
        destination=output/'inputs'/name;destination.parent.mkdir(parents=True,exist_ok=True)
        destination.write_bytes(raw)
        assert destination.read_bytes()==path.read_bytes()==raw
        result[name]=row
    return result

def verify_sources(result):
    out=Path(result['output'])
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        raw=(out/'inputs'/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and raw==(ROOT/name).read_bytes()

class CAS:
    def __init__(self,output,*,create=False):
        self.output=Path(output);self.root=self.output/'cas';self.seen={}
        if create:self.root.mkdir()
        assert self.root.is_dir() and not self.root.is_symlink()
    def put(self,raw):
        assert isinstance(raw,bytes) and len(raw)<=MAX_BUFFER
        digest=sha(raw)
        if digest in self.seen:return dict(self.seen[digest])
        path=self.root/(digest+'.zlib');packed=zlib.compress(raw,6)
        if path.exists():assert path.read_bytes()==packed
        else:
            with path.open('xb') as f:f.write(packed)
        row=dict(path='cas/'+path.name,bytes=len(raw),sha256=digest,
            compressed_bytes=len(packed),compressed_sha256=sha(packed))
        assert self.get(row)==raw;self.seen[digest]=row
        return dict(row)
    def get(self,row):
        assert set(row)=={'path','bytes','sha256','compressed_bytes','compressed_sha256'}
        assert type(row['bytes']) is int and 0<=row['bytes']<=MAX_BUFFER
        digest=row['sha256'];assert len(digest)==64 and all(c in '0123456789abcdef' for c in digest)
        assert row['path']=='cas/'+digest+'.zlib'
        path=self.output/row['path'];assert path.is_file() and not path.is_symlink()
        packed=path.read_bytes()
        assert len(packed)==row['compressed_bytes']<=MAX_BUFFER+65536 and sha(packed)==row['compressed_sha256']
        decoder=zlib.decompressobj();raw=decoder.decompress(packed,row['bytes']+1)
        assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
        assert len(raw)==row['bytes'] and sha(raw)==digest
        return raw

class Root:
    def __init__(self,raw,index):
        self.size=len(raw);self.index=index
        self.left=cases.pattern(GUARD,(index*7+19)%255)
        self.right=cases.pattern(GUARD,(index*11+53)%255)
        initial=self.left+raw+self.right
        self.array=C.create_string_buffer(initial,len(initial));self.address=C.addressof(self.array)+GUARD
    def bytes(self):return C.string_at(self.address,self.size)
    def guards(self):
        return C.string_at(self.address-GUARD,GUARD),C.string_at(self.address+self.size,GUARD)
    def check(self):
        assert self.guards()==(self.left,self.right)

class FrozenLibrary:
    """Keep the sealed descriptor alive through every call and full-text reread."""
    def __init__(self,receipt,built):
        self.fd=None;self.closed=False
        path=Path(receipt['path']);assert identity(path)==receipt
        raw=path.read_bytes();parsed=native.elf(raw)
        assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
        try:
            self.fd=os.memfd_create('directory-workspace327-claim-retirement-subject',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
            offset=0
            while offset<len(raw):
                count=os.write(self.fd,raw[offset:]);assert count>0;offset+=count
            seals=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
            assert seals==15
            fcntl.fcntl(self.fd,fcntl.F_ADD_SEALS,seals)
            assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==seals
            assert os.pread(self.fd,len(raw)+1,0)==raw and os.fstat(self.fd).st_size==len(raw)
            rejected=[]
            for name,operation in (
                ('write-existing',lambda:os.pwrite(self.fd,b'X',0)),
                ('grow',lambda:os.ftruncate(self.fd,len(raw)+1)),
                ('shrink',lambda:os.ftruncate(self.fd,len(raw)-1))):
                try:operation()
                except OSError as error:
                    assert error.errno==errno.EPERM,(name,error.errno)
                    rejected.append(dict(operation=name,errno=error.errno,actual_system_call_rejected=True))
                else:raise AssertionError(('sealed fd accepted mutation',name))
            assert os.pread(self.fd,len(raw)+1,0)==raw
            self.library=C.CDLL('/proc/self/fd/'+str(self.fd),mode=os.RTLD_NOW|os.RTLD_LOCAL)
            self.functions={}
            bases=set()
            for entry,name in cases.EXPORTS.items():
                fn=getattr(self.library,name)
                fn.argtypes=[C.c_void_p,C.c_size_t]*len(cases.SIZES[entry]);fn.restype=C.c_uint64
                self.functions[entry]=fn
                bases.add(C.cast(fn,C.c_void_p).value-parsed['symbols'][name]['value'])
            assert len(bases)==1;self.base=bases.pop();self.section=parsed['sections']['.text']
            for name in native.EXPORTS:
                assert C.cast(getattr(self.library,name),C.c_void_p).value==self.base+parsed['symbols'][name]['value']
            self.raw=raw;self.path=path;self.receipt=receipt
            self.readback_count=0
            self.proof=dict(schema='heptakernel.directory-workspace327-claim-retirement-sealed-library.v1',
                file=receipt,linux_memfd_seals=seals,full_sealed_file_sha256=sha(raw),
                actual_mutation_refusals=rejected,descriptor_retained_for_complete_campaign=True,
                loaded_text_bytes=self.section['size'],loaded_text_sha256=sha(self.section['data']),
                linked_text_binding=built['native_text_binding'],
                load_base_hex=hex(self.base),function_addresses={entry:hex(C.cast(fn,C.c_void_p).value) for entry,fn in self.functions.items()})
            self.reread()
        except BaseException:
            if self.fd is not None:os.close(self.fd);self.fd=None
            raise
    def reread(self):
        assert not self.closed and self.fd is not None
        assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15
        assert os.pread(self.fd,len(self.raw)+1,0)==self.raw
        assert self.path.read_bytes()==self.raw and identity(self.path)==self.receipt
        assert C.string_at(self.base+self.section['address'],self.section['size'])==self.section['data']
        self.readback_count+=1
    def close(self):
        if not self.closed:
            self.reread();self.functions.clear()
            os.close(self.fd);self.fd=None;self.closed=True

def observation_matches(case,row,cas):
    assert row['schema']=='heptakernel.directory-workspace327-claim-retirement-native-observation.v1'
    assert row['name']==case['name'] and row['entry']==case['entry'] and row['category']==case['category']
    assert row['lengths_decimal']==[str(n) for n in case['lengths']]
    before=tuple(cas.get(ref) for ref in row['before'])
    assert before==case['roots'],case['name']
    code,after,info=cases.expected(case)
    assert row['return_u64_decimal']==str(code),(case['name'],'return',row['return_u64_decimal'],code)
    observed=tuple(cas.get(ref) for ref in row['after'])
    assert observed==after,(case['name'],'complete after roots')
    assert len(row['guards_before'])==len(row['guards_after'])==len(before)
    assert len(row['allocation_indices'])==len(row['addresses_hex'])==len(before)
    ranges=[]
    for index,raw,address,guards_before,guards_after in zip(row['allocation_indices'],before,row['addresses_hex'],row['guards_before'],row['guards_after'],strict=True):
        assert type(index) is int and index>0
        a=int(address,16);assert address==hex(a) and GUARD<a<(1<<64)-len(raw)-GUARD
        ranges.append((a-GUARD,a+len(raw)+GUARD))
        actual_before=tuple(cas.get(ref) for ref in guards_before)
        actual_after=tuple(cas.get(ref) for ref in guards_after)
        expected=(cases.pattern(GUARD,(index*7+19)%255),cases.pattern(GUARD,(index*11+53)%255))
        assert actual_before==actual_after==expected,(case['name'],'full allocation guards')
    ranges.sort();assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
    assert row['normal_return_observed'] is True
    assert row['physical_address_authority_inferred'] is False
    return code,after,info

def gate_controls(built,output):
    output.mkdir();paths=[Path(built[role]['path']) for role in native.LINK_ORDER]
    hashes=[built[role]['object_sha256'] for role in native.LINK_ORDER]
    library,gate,receipt=native.unified.load_unified_gate(output,Path(built['compilers']['core']['path']))
    assert receipt['object_capacity']==24 and receipt['output_bytes']==256
    indexes=(
        ('missing-mapping',tuple(i for i,role in enumerate(native.LINK_ORDER) if role!='mapping')),
        ('missing-domain-owner',tuple(i for i,role in enumerate(native.LINK_ORDER) if role!='domain_owner')),
        ('duplicate-e820',(*range(8),6)))
    result=dict(schema='heptakernel.directory-workspace327-claim-retirement-negative-gates.v1',status='FAIL',
        native_gate=receipt,actual_hia_compiler_processes=1,actual_native_gate_calls=0,subject_entry_calls=0,cases=[])
    write_json(output/'report.json',result)
    try:
        with native.unified.sealed_objects(paths,hashes) as snapshot:
            for name,indices in indexes:
                payload=native.unified.bundle([snapshot['payloads'][i] for i in indices])
                (output/(name+'.bundle.bin')).write_bytes(payload)
                code,answer,workspace=native.unified.gate_call(gate,payload)
                result['actual_native_gate_calls']+=1
                (output/(name+'.output.bin')).write_bytes(answer);(output/(name+'.workspace.bin')).write_bytes(workspace)
                row=dict(name=name,indices=list(indices),return_code_decimal=str(code),
                    bundle=identity(output/(name+'.bundle.bin')),output=identity(output/(name+'.output.bin')),
                    workspace=identity(output/(name+'.workspace.bin')),rejected=code!=0)
                result['cases'].append(row);write_json(output/'report.json',result)
                assert code!=0,(name,code)
            native.unified.verify_originals(paths,snapshot['payloads'])
        result['status']='PASS'
    finally:write_json(output/'report.json',result)
    return result

def verify_gate_controls(result,built,output):
    assert result['schema']=='heptakernel.directory-workspace327-claim-retirement-negative-gates.v1' and result['status']=='PASS'
    assert (result['actual_hia_compiler_processes'],result['actual_native_gate_calls'],result['subject_entry_calls'])==(1,3,0)
    lock=json.loads(native.unified.UNIFIED_GATE_LOCK.read_bytes());receipt=result['native_gate']
    assert receipt['lock_sha256']==sha(native.unified.UNIFIED_GATE_LOCK.read_bytes())
    assert receipt['compiler_sha256']==built['compilers']['core']['sha256']==lock['compiler_sha256']
    assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
    assert receipt['loaded_complete_text_unchanged'] is True
    source=(output/'gate.hepta').read_bytes();obj=(output/'gate.o').read_bytes()
    assert source==native.unified.UNIFIED_GATE_SOURCE.read_bytes() and sha(source)==receipt['source_sha256']==lock['source_sha256']
    assert (output/'gate.stdout').read_bytes()==obj and sha(obj)==receipt['object_sha256']==lock['object_sha256']
    text=native.elf(obj)['sections']['.text']['data']
    assert native.elf((output/'gate.so').read_bytes())['sections']['.text']['data']==text
    assert sha(text)==receipt['loaded_complete_text_sha256']==lock['text_sha256']
    assert len(result['cases'])==3
    plans=(('missing-mapping',[0,1,3,4,5,6,7]),('missing-domain-owner',[0,1,2,3,4,6,7]),('duplicate-e820',[0,1,2,3,4,5,6,7,6]))
    rows=[built[role] for role in native.LINK_ORDER]
    for item,(name,indices) in zip(result['cases'],plans,strict=True):
        assert item['name']==name and item['indices']==indices
        assert item['return_code_decimal']==str(int(item['return_code_decimal'])) and int(item['return_code_decimal'])!=0
        assert item['rejected'] is True
        for key,suffix in (('bundle','bundle.bin'),('output','output.bin'),('workspace','workspace.bin')):
            path=output/(name+'.'+suffix);assert item[key]==identity(path)
        assert (output/(name+'.bundle.bin')).read_bytes()==native.unified.bundle([Path(rows[i]['path']).read_bytes() for i in indices])
        assert (output/(name+'.output.bin')).stat().st_size==256
        assert (output/(name+'.workspace.bin')).stat().st_size==65536
    assert json.loads((output/'report.json').read_bytes())==result

def observation_controls(samples,cas,output):
    result=[]
    for name,base_name,index,offset,replacement in CONTROL_PLANS:
        case,baseline=samples[base_name]
        observation_matches(case,baseline,cas)
        altered=copy.deepcopy(baseline);raw=bytearray(cas.get(altered['after'][index]))
        assert raw[offset:offset+len(replacement)]!=replacement
        raw[offset:offset+len(replacement)]=replacement
        altered['after'][index]=cas.put(bytes(raw))
        rejected=False;error=None
        try:observation_matches(case,altered,cas)
        except AssertionError as e:rejected=True;error=repr(e)
        assert rejected,name
        row=dict(name=name,base_name=base_name,root_index=index,offset=offset,replacement_hex=replacement.hex(),
            observation=altered,rejected=True,actual_native_calls=0,actual_hia_compiler_processes=0,
            synthetic_observation_control=True,error=error)
        result.append(row)
    write_json(output/'observation-controls.json',result)
    return result

def verify_observation_controls(result,samples,cas):
    assert len(result)==len(CONTROL_PLANS)
    for row,(name,base_name,index,offset,replacement) in zip(result,CONTROL_PLANS,strict=True):
        case,baseline=samples[base_name]
        assert (row['name'],row['base_name'],row['root_index'],row['offset'],row['replacement_hex'])==(name,base_name,index,offset,replacement.hex())
        assert row['synthetic_observation_control'] is row['rejected'] is True
        assert row['actual_native_calls']==row['actual_hia_compiler_processes']==0
        expected=bytearray(cas.get(baseline['after'][index]));expected[offset:offset+len(replacement)]=replacement
        changed=copy.deepcopy(baseline);changed['after'][index]=row['observation']['after'][index]
        assert changed==row['observation'] and cas.get(changed['after'][index])==bytes(expected)
        try:observation_matches(case,changed,cas)
        except AssertionError as error:assert repr(error)==row['error']
        else:raise AssertionError(('saved observer accepted mutation',name))

def output_files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def verify_output_files(result):
    output=Path(result['output']);assert set(result['output_files'])==set(output_files(output))
    for row in result['output_files'].values():assert identity(row['path'])==row

