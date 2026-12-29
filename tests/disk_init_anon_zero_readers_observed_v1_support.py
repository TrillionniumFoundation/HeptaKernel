#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure bindings and exact original schedule for ordinary zero-reader observations."""
from __future__ import annotations
import ast,copy,gzip,hashlib,json,random,re,struct,types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SCHEMA='heptakernel.anon-zero-readers-observed.v1'
SYMBOL='native_anon_zero_readers'
PIN={
 'original_test':'bfa24fe1083f6bc7d5609953b8307b7979375016cf3b1d2f8da8f959d33f69ce',
 'original_support':'a79617ae6b994dd892220803ab8bb8e86066049511282467882a25269d11fbe4',
 'original_elf':'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7',
 'original_report':'be4a1c808d68a7c34bbe9980d7d1fe033b117168cac61f216e9427e240bd88d0',
 'owner_source':'c7b800acb3d6c2d7272868778cb3c58096d25b1047b13021b523f3486e054e56',
 'helper_source':'2c9171bf7e47c881016aa8eef14ae00ecfcf3175c7433a9b509617b892b9c329',
 'helper_native':'bd831c0498f6e46c626822fed77ce3bca35ec30ef03cb745e7f7d61f4fb3109f',
 'helper_object':'59e92ed74d6e68dae893db38390a6e4f4cf3866b1a64042ae35951ec4928d838',
 'helper_library':'5332fae8d9762ae9e80c602e6217da499dcfe753bdef2746954874f33d7c1f7c',
}
COUNTS=dict(native_helper_calls=32580,byte_calls=16304,word_calls=16276,
            capacity_endpoint_calls=15968,root_bytes_compared=132471936,canary_bytes_compared=2085120)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def require(condition,message):
    if not condition:raise AssertionError(message)
def same(a,b,message):require(a==b,message)
def json_bytes(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):Path(path).write_bytes(json_bytes(value))

def unique_function(raw,name):
    functions=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(functions)==1,'One selected original Python function: '+name)
    return functions[0]

def original_tools(material):
    for name,digest in PIN.items():
        same(sha(material[name]),digest,'Pinned original bytes: '+name)
    support_node=unique_function(material['original_support'],'_function')
    env={'re':re}
    exec(compile(ast.Module(body=[support_node],type_ignores=[]),'<frozen _function>','exec'),env)
    source_tree=ast.parse(material['original_support'])
    profile=[node.value for node in source_tree.body if isinstance(node,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=='PROFILE' for t in node.targets)]
    require(len(profile)==1,'Original helper profile')
    provider=types.SimpleNamespace(PROFILE=ast.literal_eval(profile[0]),_function=env['_function'])
    helper_env={'re':re,'support':provider}
    helper_node=unique_function(material['original_test'],'helper_source')
    exec(compile(ast.Module(body=[helper_node],type_ignores=[]),'<frozen helper_source>','exec'),helper_env)
    same(helper_env['helper_source'](material['owner_source']),material['helper_source'],'Exact original helper source')
    elf_env={'struct':struct}
    elf_node=unique_function(material['original_elf'],'elf')
    exec(compile(ast.Module(body=[elf_node],type_ignores=[]),'<frozen ELF parser>','exec'),elf_env)
    return elf_env['elf']

def schedule_node(raw):
    same(sha(raw),PIN['original_test'],'Original schedule source identity')
    main=unique_function(raw,'main')
    counters=[n for n in main.body if isinstance(n,ast.Assign) and
              any(isinstance(t,ast.Name) and t.id=='counts' for t in n.targets)]
    tries=[n for n in main.body if isinstance(n,ast.Try)]
    require(len(counters)==len(tries)==1,'Original counters/try selection')
    body=tries[0].body
    starts=[i for i,n in enumerate(body) if isinstance(n,ast.Assign) and
            any(isinstance(t,ast.Name) and t.id=='rng' for t in n.targets)]
    require(len(starts)==1,'Original schedule beginning')
    selected=body[starts[0]:starts[0]+5]
    same([type(n).__name__ for n in selected],['Assign','Assign','Assign','For','Assert'],'Exact original schedule statements')
    require(isinstance(selected[3].target,ast.Tuple) and
        [n.id for n in selected[3].target.elts]==['pattern_index','pattern'],'Original outer loop')
    same(ast.unparse(selected[-1]),"assert counts['native_helper_calls'] == 32580",'Original final count assertion')
    function=ast.FunctionDef(name='run_original_schedule',
        args=ast.arguments(posonlyargs=[],args=[ast.arg(arg='function')],vararg=None,
            kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),
        body=copy.deepcopy(counters+selected)+[ast.Return(value=ast.Tuple(
            elts=[ast.Name(id='counts',ctx=ast.Load()),ast.Name(id='cases',ctx=ast.Load())],ctx=ast.Load()))],
        decorator_list=[])
    return ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[]))

def schedule_binding(raw):
    tree=schedule_node(raw)
    return dict(original_test_sha256=sha(raw),
        selected_ast_sha256=sha(ast.dump(tree,include_attributes=False).encode()),
        original_loop_and_execute_body_unchanged=True,python_only_extraction=True,
        original_native_main_not_executed=True,expected_counts=COUNTS)

def run_schedule(raw,transport,function):
    module=schedule_node(raw);env={'C':transport,'random':random}
    exec(compile(module,'<frozen original zero-reader schedule>','exec'),env)
    return env['run_original_schedule'](function)

def helper_binding(material):
    elf=original_tools(material)
    original=json.loads(material['original_report'])
    require(original['status']=='PASS' and original['helper_only'] is True,'Original ordinary helper report')
    same(original['counts'],COUNTS,'Original aggregate counts')
    for name in ('complete_zero_entry_calls','page_zero_operations','control_register_or_msr_accesses','actual_guest_executions'):
        require(original[name]==0,'Original scope: '+name)
    native=elf(material['helper_native']);obj=elf(material['helper_object']);lib=elf(material['helper_library'])
    original_text=native['sections']['.text']['data']
    same(original_text,obj['sections']['.text']['data'],'Rename preserves native bytes')
    same(original_text,lib['sections']['.text']['data'],'Complete linked helper text')
    require(len(original_text)==1427 and sha(original_text)=='cfa671f3a1941ea3abbf9581409af384f88546f9bd6cddee426a1ff9e6b3dad6','Pinned helper text')
    for parsed in (native,obj,lib):
        require(not {'.hia.abi','.hia.vabi','.init','.fini','.init_array','.fini_array','.preinit_array'} &
                parsed['sections'].keys(),'No view ABI or initialization hooks')
        require(all(not row['size'] for name,row in parsed['sections'].items() if name.startswith(('.rel.','.rela.'))),
                'Closed relocation-free helper')
        require(not [r for r in parsed['records'] if r['section']==0 and r['name'] and r['info']>>4],
                'No external imports')
    names={name for name,row in obj['symbols'].items() if row['info']==18 and row['section']==obj['sections']['.text']['index']}
    same(names,{SYMBOL},'Only ordinary helper public entry')
    require('native_disk_init_anon_zero' not in lib['symbols'],'Complete zero owner is absent from helper library')
    if '.dynamic' in lib['sections']:
        tags=[tag for tag,value in struct.iter_unpack('<qQ',lib['sections']['.dynamic']['data'])]
        require(not set(tags)&{1,12,13,25,26,32},'No needed library or constructor/destructor tags')
    symbol=lib['symbols'][SYMBOL];entry=obj['symbols'][SYMBOL]
    require(entry['value']==1358 and symbol['value']-lib['sections']['.text']['address']==entry['value'],'Helper entry binding')
    same(original['helper_compile']['object_sha256'],sha(material['helper_object']),'Original helper object receipt')
    same(original['shared_library']['sha256'],sha(material['helper_library']),'Original helper shared receipt')
    same(original['helper_compile']['native']['sha256'],sha(material['helper_native']),'Original native object receipt')
    same(original['helper_compile']['source']['sha256'],sha(material['helper_source']),'Original HIA input receipt')
    return dict(helper_source_sha256=sha(material['helper_source']),object_sha256=sha(material['helper_object']),
        library_sha256=sha(material['helper_library']),native_text_sha256=sha(original_text),
        native_text_bytes=len(original_text),entry_offset=entry['value'],library_entry=symbol['value'],
        library_text_address=lib['sections']['.text']['address'],export=SYMBOL,
        exact_original_av_byte_and_av_load64=True,external_imports=0,external_relocations=0,
        constructor_hooks=0,complete_zero_owner_present=False,existing_helper_only=True),lib

def split_allocation(raw,capacity):
    require(len(raw)==capacity+64,'Complete backing allocation extent')
    return dict(root=raw[32:32+capacity],prefix=raw[:32],suffix=raw[32+capacity:],allocation=raw)

def check_row(row,context,before,after,returned):
    require(type(row['index']) is int and row['index']>=0,'Call ordinal')
    capacity=context['capacity'];size=context['size'];offset=context['offset'];endpoint=context['endpoint']
    expected=dict(pattern=context['pattern_index'],capacity=capacity,offset=offset,size=size,
                  kind=0 if size==1 else 1,endpoint=bool(endpoint),
                  logical_used=offset+size if endpoint else None)
    same(row['case'],expected,'Exact original schedule/case')
    alloc=row['allocation'];base=alloc['base'];pointer=alloc['pointer']
    require(type(base) is int and 0<base<1<<64 and pointer==base+32 and pointer%8==0,'Actual host root geometry')
    require(alloc['bytes']==capacity+64 and alloc['root_bytes']==capacity and alloc['guard_bytes_each']==32,'Backing geometry')
    same(row['arguments'],[pointer,offset,expected['kind']],'Actual scalar arguments')
    require(type(returned) is int and 0<=returned<1<<64,'Full-width saved native return')
    same(row['return_u64'],returned,'Actual saved return')
    require(0<=offset<=capacity-size and size in (1,8),'Original valid reader range')
    require(all(0<=i&~3 and (i&~3)+4<=capacity for i in range(offset,offset+size)),'Aligned read32 within backing')
    same(before,context['before'],'Observed before allocation')
    same(after,before,'Readonly root and resident guards')
    same(returned,int.from_bytes(context['payload'][offset:offset+size],'little'),'Original little-endian oracle')
    require(before[:32]==b'\xa5'*32 and before[-32:]==b'\x5a'*32,'Actual original resident canaries')

def capture_material(original_report):
    original_report=Path(original_report).resolve();raw=original_report.read_bytes()
    same(sha(raw),PIN['original_report'],'Original aggregate report')
    report=json.loads(raw);h=report['helper_compile']
    paths=dict(original_report=original_report,
        original_test=ROOT/'tests/test_disk_init_anon_zero_readers.py',
        original_support=ROOT/'tests/disk_init_anon_privileged_build_support.py',
        original_elf=ROOT/'tests/hia_link_scalar_support.py',
        owner_source=Path(report['complete_owner_compile']['source']['path']),
        helper_source=Path(h['source']['path']),helper_native=Path(h['native']['path']),
        helper_object=Path(h['path']),helper_library=Path(report['shared_library']['path']))
    material={name:path.read_bytes() for name,path in paths.items()}
    for name,raw in material.items():same(sha(raw),PIN[name],'Original selected input '+name)
    same((ROOT/'src/disk_init_arena_anon_zero.hepta').read_bytes(),material['owner_source'],'Frozen current owner source')
    return material,paths

def relative_name(name):
    path=Path(name)
    require(isinstance(name,str) and path.parts and not path.is_absolute() and
            '..' not in path.parts and path.as_posix()==name,'Canonical relative file')
    return path

def file_manifest(directory):
    directory=Path(directory).resolve();rows={}
    for path in sorted(directory.rglob('*')):
        if not path.is_file():continue
        require(not path.is_symlink() and path.resolve()==path,'Regular nonsymlink evidence')
        if path==directory/'report.json':continue
        raw=path.read_bytes();name=path.relative_to(directory).as_posix()
        rows[name]=dict(bytes=len(raw),sha256=sha(raw))
    return rows

def verify_files(directory,report):
    directory=Path(directory).resolve();expected=report['files']
    same(file_manifest(directory),expected,'Complete exact evidence file inventory and bytes')
    for name in expected:relative_name(name)
    return dict(files=len(expected),complete_manifest_bytes_checked=True,
                total_file_bytes=sum(row['bytes'] for row in expected.values()))

def read_material(directory,report):
    result={}
    for name,relative in report['material'].items():
        relative_name(relative);raw=(Path(directory)/relative).read_bytes()
        same(sha(raw),PIN[name],'Retained selected input '+name);result[name]=raw
    same(set(result),set(PIN),'Exact ordinary helper material closure')
    return result

def validate_scope(report):
    require(report['schema']==SCHEMA and report['status']=='PASS','Complete ordinary-reader run')
    require(report['existing_helper_only'] is True,'Existing ordinary helper only')
    for name in ('complete_zero_entry_calls','page_zero_operations','control_register_or_msr_accesses',
                 'actual_guest_executions','new_HIA_compilations','new_native_links'):
        require(report[name]==0,'Scope '+name)
    require(report['host_physical_provenance_claimed'] is False and
            report['runtime_qualified'] is report['default_runtime_adopted'] is False,'Qualification boundary')
    require(report['full_linux_acceptance']=='HOLD','Full Linux boundary')
    same(report['original_schedule_counts'],COUNTS,'Original complete schedule counters')
    require(report['actual_native_calls']==report['per_call_records']==32580,'All actual calls retained')
    require(report['saved_before_root_bytes']==report['saved_after_root_bytes']==132471936,'Complete root observations')
    require(report['saved_before_guard_bytes']==report['saved_after_guard_bytes']==2085120,'Actual resident guards')
    require(report['original_schedule_and_oracle_unchanged'] is True,'Original loop/oracle')

class PayloadReader:
    def __init__(self,directory,report):
        self.directory=Path(directory);self.rows=report['payloads'];self.values={};self.used=set()
        for digest,row in self.rows.items():
            require(row['sha256']==digest and row['path']=='payloads/'+digest+'.bin.gz','Payload identity/name')
            raw=gzip.decompress((self.directory/row['path']).read_bytes())
            require(len(raw)==row['bytes'] and sha(raw)==digest,'Complete payload bytes')
            self.values[digest]=raw
    def get(self,digest):
        require(digest in self.values,'Referenced payload exists')
        self.used.add(digest);return self.values[digest]
    def allocation(self,row,capacity):
        same(set(row),{'root','prefix','suffix','allocation'},'Complete allocation components')
        pieces={k:self.get(v) for k,v in row.items()}
        same(pieces,split_allocation(pieces['allocation'],capacity),'Root/guard slices from actual backing')
        return pieces['allocation']
