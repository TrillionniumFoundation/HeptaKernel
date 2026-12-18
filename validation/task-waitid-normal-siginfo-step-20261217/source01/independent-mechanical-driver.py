"""Independent local source checks; never imports the project or executes HIA."""
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'source-original'
WORKSPACE=ROOT.parent
ORIGINAL_NORMAL=WORKSPACE/'wait-family-100/caller-sources'
ORIGINAL_FORMATTER=WORKSPACE/'wait-family-100/publication105/files'


def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def function(text,name):
    match=re.search(r'^fn '+re.escape(name)+r'\(.*?^end\n',text,re.M|re.S)
    assert match,name
    return match.group(0)


def parameters(raw):
    return [tuple(part.split(':')) for part in raw.split(',')] if raw else []


packet=json.loads((ROOT/'source-packet-original.json').read_bytes())
assert packet['status']=='SOURCE_CANDIDATE_NOT_COMPILED'
current=WORKSPACE/'waitid-composition107'
assert (current/'source-packet.json').read_bytes()==(ROOT/'source-packet-original.json').read_bytes()
files={}
for relative,row in packet['files'].items():
    actual=identity(SOURCE/relative)
    assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob'))
    assert Path(row['path']).read_bytes()==(SOURCE/relative).read_bytes()
    files[relative]=actual

text=(SOURCE/'src/task_waitid_normal_siginfo_step.hepta').read_text()
abi=json.loads((SOURCE/'compatibility/task-waitid-normal-siginfo-step-abi.json').read_bytes())
normal_text=(ORIGINAL_NORMAL/'src/task_waitid_normal_step.hepta').read_text()
normal=json.loads((ORIGINAL_NORMAL/'compatibility/task-waitid-normal-step-abi.json').read_bytes())
formatter=json.loads((ORIGINAL_FORMATTER/'compatibility/task-waitid-siginfo-normal-abi.json').read_bytes())
providers={}
for name,row in packet['provider_pins'].items():
    path=(ORIGINAL_NORMAL if name.startswith('normal_') else ORIGINAL_FORMATTER)/row['path']
    actual=identity(path)
    assert all(actual[key]==row[key] for key in ('bytes','sha256','git_blob'))
    providers[name]=actual
assert abi['provider_pins']==packet['provider_pins']
transitive={}
old_native_path=WORKSPACE/'recovery108/blobs/normal-native-report.raw'
assert identity(old_native_path)['sha256']=='401324535076f91b4a0e6b8c6228eb54c5d98a395eed31905e9f9ad607204a53'
old_native=json.loads(old_native_path.read_bytes())
tree_path=WORKSPACE/'recovery108/owner-tree-get-original.json'
tree_wrapper=json.loads(tree_path.read_bytes())
assert not tree_wrapper['isError']
tree=json.loads(tree_wrapper['original_content'])
assert tree['sha']=='4b1d50f707d5dbec910c290035652e3a0d422979' and tree['truncated'] is False
leaf_map={row['path']:row for row in tree['tree'] if row['type']!='tree'}
for name,row in abi['transitive_provider_pins'].items():
    if not isinstance(row,dict):
        continue
    for kind in ('source','abi'):
        relative=row[kind]
        original=old_native['source_inputs'][relative]
        actual=dict(repository_path=relative,bytes=original['bytes'],sha256=original['sha256'],
            git_blob=leaf_map[relative]['sha'],full_source_reread_in_this_review=False,
            binding='original normal-native input manifest plus immutable published tree; source-only provider identity check')
        assert actual['git_blob']==row[kind+'_git_blob']
        assert actual['sha256']==row[kind+'_sha256']
        transitive[name+'_'+kind]=actual

assert abi['source_sha256']==files['src/task_waitid_normal_siginfo_step.hepta']['sha256']
assert abi['exports']==[dict(name='native_task_waitid_normal_siginfo_step',
    parameters=['readbuf','mutbuf','mutbuf'],root_bytes=[96,128,1088],register_words=6,
    result='u64',effects=['read','write','trap'])]
for declared,provider in zip(abi['imports'],(normal,formatter),strict=True):
    exported=provider['exports'][0]
    assert declared['direct_call_sites']==1
    for key in ('name','parameters','root_bytes','result','effects'):
        assert declared[key]==exported[key]
    assert text.count('{"function":"'+declared['name']+'"}')==1
assert abi['request']['bytes']==96
assert abi['request']['normal_request_range']==[0,64]
assert abi['request']['normal_request_words']==normal['raw_request']['words']
assert abi['request']['normal_request_offsets']==normal['raw_request']['offsets']
assert abi['request']['composition_tail']==dict(version_1=64,child_uid_u64=72,reserved0=80,reserved1=88)
assert abi['request']['child_uid_full_u64_range']==[0,2**32-1]
assert abi['request']['prior_component_status_supplied_by_caller'] is False
for key,value in normal['public_result'].items():
    assert abi['normal_result'][key]==value,key
for key,value in formatter['output'].items():
    assert abi['siginfo'][key]==value,key

author=(SOURCE/'tools/author_task_waitid_normal_siginfo_step.py').read_text()
author_ast=ast.parse(author)
literal=[node for node in author_ast.body if isinstance(node,ast.Assign)
    and any(isinstance(target,ast.Name) and target.id=='HIA_SOURCE' for target in node.targets)]
assert len(literal)==1 and ast.literal_eval(literal[0].value)==text
hash_assignment=[node for node in author_ast.body if isinstance(node,ast.Assign)
    and any(isinstance(target,ast.Name) and target.id=='SOURCE_SHA256' for target in node.targets)]
assert len(hash_assignment)==1 and ast.literal_eval(hash_assignment[0].value)==hashlib.sha256(text.encode()).hexdigest()

# All function and block interfaces are independently counted. This does not
# replace the released verifier, which remains an execution prerequisite.
weights={'readbuf':2,'mutbuf':2,'u64':1,'u32':1,'u8':1,'usize':1,'bool':1}
interfaces=[]
for kind,name,raw in re.findall(r'^(fn|block) (\w+)\(([^)]*)\)',text,re.M):
    parsed=parameters(raw)
    words=sum(weights[typ] for _,typ in parsed)
    assert words<=6,(kind,name,words)
    interfaces.append(dict(kind=kind,name=name,register_words=words,parameters=parsed))
functions=[row['name'] for row in interfaces if row['kind']=='fn']
assert functions==abi['functions'] and len(functions)==7
assert sum(row['kind']=='block' for row in interfaces)==abi['blocks']==23

helpers=[]
for old,new in (('wid_step_read','wic_read64'),('wid_step_write','wic_write64')):
    previous=function(normal_text,old)
    actual=function(text,new)
    assert actual.replace('fn '+new+'(','fn '+old+'(',1)==previous
    helpers.append(dict(function=new,original=old,only_definition_name_changed=True,
        original_source_git=providers['normal_source']['git_blob']))

# Read constants and borrow/copy arguments from the actual publisher in order.
# No author analysis function is imported or reused.
publish=function(text,'wic_publish')
assert not re.search(r'^  (branch|jump) ',publish,re.M)
values={}
copies=[]
active={}
borrow_pairs=[]
for line in publish.splitlines()[2:-1]:
    c=re.fullmatch(r'  (\w+):(\w+) = const\(\) (\{.*\})',line)
    if c:
        values[c[1]]=json.loads(c[3])['value'];continue
    b=re.fullmatch(r'  (\w+):(readbuf|mutbuf) = borrow\.(read|mut)_range\(start_work,(\w+),(\w+)\)',line)
    if b:
        interval=(values[b[4]],values[b[4]]+values[b[5]])
        assert 0<=interval[0]<=interval[1]<=1088
        for previous in active.values():
            if b[3]=='mut' or previous['mode']=='mut':
                assert interval[1]<=previous['start'] or previous['end']<=interval[0]
        active[b[1]]=dict(start=interval[0],end=interval[1],mode=b[3])
        values[b[1]]=['work',interval[0],interval[1]-interval[0],b[3]]
        borrow_pairs.append(dict(name=b[1],**active[b[1]]));continue
    e=re.fullmatch(r'  _ = loan.end\((\w+)\)',line)
    if e:
        assert e[1] in active;del active[e[1]];continue
    c=re.fullmatch(r'  (\w+):u32 = call\((\w+),(\w+)\) \{"function":"wic_copy"\}',line)
    if c:
        src=values[c[2]]
        dst=['ledger',0,128,'mut'] if c[3]=='start_ledger' else values[c[3]]
        assert src[2]==dst[2] and src[2] in (4,8,120,128)
        copies.append(dict(source=src,destination=dst));continue
    assert line=='  ret(publish_done)',line
assert not active
assert len(copies)==9
assert copies[0]==dict(source=['work',392,120,'read'],destination=['work',8,120,'mut'])
siginfo=copies[1:7]
assert [row['source'][1]-960 for row in siginfo]==[0,4,8,16,20,24]
assert [row['destination'][1]-128 for row in siginfo]==[0,4,8,16,20,24]
assert all(row['source'][2]==row['destination'][2]==4 for row in siginfo)
assert copies[-2]==dict(source=['work',256,128,'read'],destination=['ledger',0,128,'mut'])
assert copies[-1]==dict(source=['work',384,8,'read'],destination=['work',0,8,'mut'])
footprint=set()
for row in copies:
    root,start,size,_=row['destination']
    if root=='work':
        footprint.update(range(start,start+size))
untouched=sorted(set(range(128,256))-footprint)
assert footprint==set(range(128))|set(range(128,140))|set(range(144,156))
assert untouched==list(range(140,144))+list(range(156,256)) and len(untouched)==104

graph=abi['graph']
assert (graph['expected_objects'],graph['expected_abi_records'],graph['expected_external_relocations'],
    graph['expected_complete_exports'],graph['expected_metadata_bytes'])==(
    normal['graph']['objects']+2,normal['graph']['abi_records']+3+1,
    normal['graph']['external_relocations']+2,normal['graph']['complete_export_count']+2,
    normal['graph']['complete_metadata_bytes']+(32+320*3)+formatter['graph']['expected_metadata_bytes'])
assert graph['caller_abi_records']==3 and graph['caller_metadata_bytes']==992
assert graph['source_derived_expectations_only'] is True and graph['native_graph_measured'] is False

result=dict(schema='heptakernel.waitid-composition-independent-source-mechanical-check.v1',
    status='SOURCE_ONLY_CHECK_PASS',files=files,provider_pins=providers,transitive_provider_pins=transitive,
    transitive_binding_inputs=dict(original_native_report=identity(old_native_path),published_tree_capture=identity(tree_path)),
    author_literal_equals_complete_HIA=True,author_source_hash_matches=True,
    interfaces=interfaces,maximum_function_or_block_register_words=max(row['register_words'] for row in interfaces),
    unchanged_word_helpers=helpers,publisher_borrow_intervals=borrow_pairs,publication_copies=copies,
    public_normal_bytes_written=128,public_siginfo_bytes_written=24,public_siginfo_bytes_preserved=104,
    publisher_ready_bytes_are_last=True,copy_destination_and_source_sizes_equal=True,
    graph_source_expectations=graph,
    actual_counts=dict(mechanical_author_AST=1,compile_source=0,project_imports=0,author_execution=0,
        HIA_compiler=0,HIA_interpreter=0,C_compiler=0,native=0,Linux_wait=0,h=0,Git=0,guest=0),
    statement='Independent exact-byte/contract/range checks only; no machine-code, released verifier, native or Linux qualification.',
    full_linux_acceptance='HOLD')
raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
with (ROOT/'source-mechanical-check-original.json').open('xb') as stream:
    assert stream.write(raw)==len(raw)
assert (ROOT/'source-mechanical-check-original.json').read_bytes()==raw
print(json.dumps(dict(status=result['status'],bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
    git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
    interfaces=len(interfaces),max_register_words=result['maximum_function_or_block_register_words'],
    pub_copies=len(copies),siginfo_preserved_bytes=104,actual_counts=result['actual_counts']),sort_keys=True))
