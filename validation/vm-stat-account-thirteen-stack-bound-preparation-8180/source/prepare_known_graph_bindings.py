#!/usr/bin/env python3
"""Saved bytes and JSON only; no project module, original tool or subject execution."""
from pathlib import Path
from collections import Counter
import base64, gzip, hashlib, io, json, stat, tarfile
T=Path('/tmp/heptakernel-8180-thirteen-stack-binding')
R=Path('/tmp/heptakernel-8180-vm-linked99-recovery')
O=T/'source'
def need(ok,why):
    if not ok: raise ValueError(why)
def ident(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def frozen(s):
    for directory in (T/'frozen',R/'source-blobs'):
        p=directory/s
        if p.is_file():
            b=p.read_bytes();need(ident(b)['git_blob']==s,'fixed full bytes '+s);return b
    raise ValueError('missing fixed bytes '+s)
def save(name,value):
    b=(json.dumps(value,indent=2)+'\n').encode();p=O/name;p.write_bytes(b)
    need(p.read_bytes()==b,'local full readback');return dict(local_path=str(p),**ident(b))
pins={
 'recipe':'7f4011703543232d9ea96bc9b44460d761a0e1f3',
 'catalog':'c12a9879c5584e604ea42b3c4f983385aeba60c1',
 'driver':'fce72e76fc68e31a61a9217339d3bd02cd4cd9d5',
 'graph_review':'848e9286df4741ac91cd542c54d05c15b9d6a598',
 'graph_root':'328d3b7b71b848d4650ccceb62e21dee11aa2b3c',
 'transports':'2ab78a9fd24d1d3fac82d8fca57b77a958558219',
 'inspector':'2bb5c1b597ed01eed9affa9294fdd608614e824e',
 'inspector_binding':'b79688e59f1c02b1a9193a763f81ebbd0dbdf86a',
 'inspector_relation':'a1bafcf2d296bf46bef0dae072983e4992174e26',
 'inspector_root':'c3325d082cb08fb77e694be2db22b79a9b333437',
 'inspector_collector':'4d1ba2c9e583d99728cd1abed120b80520850d18',
 'inspector_template':'59ac4a9ed7d39c2d4c25a57718211bca5b1786b6',
 'inspector_workflow':'d226e54e5b3b9d7babd0ade0c1cb320fa19a9b7e'}
raw={k:frozen(s) for k,s in pins.items()};refs={k:ident(b) for k,b in raw.items()}
recipe=json.loads(raw['recipe']);catalog=json.loads(raw['catalog'])
review=json.loads(raw['graph_review']);root=json.loads(raw['graph_root']);transport=json.loads(raw['transports'])
need(review['status']==root['status']=='PASS' and review['blocking_findings']==root['blocking_findings']==[],
    'actual image review status')
need(root['independent_image_review']==refs['graph_review'],'whole review lineage')
need(root['original_graph_run']['conclusion']==transport['original_CI_conclusion']=='failure','retain parent failure')
G=R/'original-graph';ids={};modes={}
for row in review['original_graph_member_identities']:
    name=row['path'];p=G/name;expected={k:row[k] for k in ('bytes','sha256','git_blob')}
    need(name not in ids and p.is_file() and not p.is_symlink(),'regular unique graph member')
    need(ident(p.read_bytes())==expected,'complete original graph '+name)
    mode=stat.S_IMODE(p.stat().st_mode);need(mode==row['mode'],'actual graph mode '+name)
    ids[name]=expected;modes[name]=mode
need(len(ids)==159 and sum(v['bytes'] for v in ids.values())==14765506,'159 whole bytes')
need(Counter(modes.values())==Counter({0o600:157,0o500:2}),'original modes')
need({str(p.relative_to(G)) for p in G.rglob('*') if p.is_file()}==set(ids),'exact original graph closure')
graph=json.loads((G/'report.json').read_bytes())
need(ids['report.json']==review['original_report']==root['original_report']
    and ids['analysis.elf']==review['image']==root['image'],'actual report/image')
groups=[];seen=set()
for group in transport['groups']:
    gz=(R/'original-graph-transport'/(group['label']+'.tar.gz')).read_bytes()
    need(ident(gz)==group['compressed'],'original whole gzip')
    need(ident(base64.b64encode(gz)+b'\n')==group['transport'],'canonical B64 whole identity')
    tar=gzip.decompress(gz);need(ident(tar)==group['decompressed'],'whole CRC/ISIZE and TAR identity')
    members=[]
    with tarfile.open(fileobj=io.BytesIO(tar),mode='r:') as arc:
        for member in arc.getmembers():
            need(member.isfile() and member.name.startswith('graph/'),'regular original member')
            name=member.name[6:]
            need(name in ids and name not in seen and not Path(name).is_absolute()
                and '..' not in Path(name).parts,'safe unique member path')
            b=arc.extractfile(member).read()
            need(ident(b)==ids[name] and b==(G/name).read_bytes() and member.mode==modes[name],
                'whole member and original mode '+name)
            seen.add(name);members.append(name)
    need(len(members)==group['regular_member_count']
        and sum(ids[n]['bytes'] for n in members)==group['regular_member_bytes'],'group payload/count')
    groups.append(dict(label=group['label'],compressed=group['compressed'],decompressed=group['decompressed'],
        canonical_base64=group['transport'],member_count=len(members),payload_bytes=group['regular_member_bytes'],
        original_graph_paths=members))
need(seen==set(ids),'three original groups exact159 partition')
values=recipe['literal_values']
values.update(LINK_REPORT_SHA=ids['report.json']['sha256'],LINK_REVIEW_SHA=refs['graph_review']['sha256'],
    LINK_REVIEW_SCHEMA=review['schema'],LINK_DRIVER_BLOB=review['original_adapter']['git_blob'],
    IMAGE_SHA=ids['analysis.elf']['sha256'])
origins={}
for role,stem in [('vm','vm'),('account_transaction','account-transaction')]:
    paths={'NEW_COMPILER_REPORT_IDS':'inputs/'+stem+'-compile-report.json',
      'NEW_OBJECT_REVIEW_IDS':'inputs/'+stem+'-compile-independent-review.json',
      'NEW_CONFIG_IDS':'compile-evidence/'+role+'/inputs/configuration.json',
      'NEW_WORKFLOW_IDS':'compile-evidence/'+role+'/inputs/.github/workflows/vm-account-original-compile.yml',
      'NEW_OBJECT_IDS':'compile-evidence/'+role+'/candidate.o'}
    for key,path in paths.items(): values[key][role]=ids[path]
    compiled=json.loads((G/paths['NEW_COMPILER_REPORT_IDS']).read_bytes())
    need(compiled['status']=='ORIGINAL_E8F_DOUBLE_COMPILE_AND_METADATA_PASS'
        and compiled['object']==values['NEW_OBJECT_IDS'][role],'actual compiler receipt')
    values['NEW_CI_RUNS'][role]=dict(source_commit=compiled['head'],run_id=compiled['run_id'],run_attempt=compiled['run_attempt'])
    need(all(type(v) is str for v in values['NEW_CI_RUNS'][role].values()),'actual run fields retain string type')
    origins[role]=paths
need(values['NEW_COMPILER_REPORT_IDS']==graph['original_e8f_compiler_receipts']
    and values['NEW_OBJECT_REVIEW_IDS']==graph['independent_object_reviews'],'actual graph receipt lineage')
pending=['INSPECTION_REPORT_SHA','INSPECTION_SCHEMA','INSPECTION_OBJECTS_FIELD','INSPECTOR_BLOB']
need(len(values)==15 and all(values[k] is None for k in pending),'11 known,4 pending literal values')
for key,line in recipe['original_pending_assignment_lines'].items():
    need(raw['driver'].count((line+'\n').encode())==1,'exact original assignment '+key)
expected_inspection={'inputs/analysis.elf':ids['analysis.elf'],'inputs/observer.py':refs['inspector'],
    'inputs/graph-report.json':ids['report.json'],'inputs/graph-independent-review.json':refs['graph_review']}
for row in recipe['required_input_roles']:
    if row['relative_to']=='LINK_DIRECTORY':
        row['identity']=ids[row['path']];need(row['mode']==modes[row['path']],'preserved recipe mode')
    elif row['relative_to']=='REVIEW_INPUT_ROOT' and row['path']=='graph-independent-review.json':
        row['identity']=refs['graph_review']
    elif row['relative_to']=='EXACT_RECORDED_INSPECTION_DIRECTORY' and row['path'] in expected_inspection:
        row['identity']=expected_inspection[row['path']]
recipe['status']='SOURCE_ONLY_KNOWN_GRAPH_AND_SOURCE_IDENTITIES_INSPECTOR_OUTPUTS_PENDING'
recipe['thirteen_roots']=review['root_entry_addresses']
need(len(recipe['thirteen_roots'])==13 and recipe['input_payload_bytes'] is None
    and recipe['bound_stack_source'] is None,'final payload and source remain pending')
prefix='validation/vm-stat-account-thirteen-stack-bound-8180/'
catalog['fixed_sources'][prefix+'inputs/graph-independent-review.json']=refs['graph_review']
catalog['fixed_sources'][prefix+'inputs/graph-root-review.json']=refs['graph_root']
for original,target in zip(transport['groups'],catalog['graph_transports']):
    need(original['label']==target['label'],'fixed group ordering')
    target['canonical_base64']['identity']=original['transport']
    catalog['fixed_sources'][target['canonical_base64']['path']]=original['transport']
    for key in ('compressed','decompressed','regular_member_count','regular_member_bytes'): target[key]=original[key]
bp='validation/vm-stat-account-new99-inspector-bound-8180/'
known_sources={
 'tools/inspect_disk_init_vm_stat_account_text_bound.py.in':refs['inspector'],
 bp+'actual-binding.json':refs['inspector_binding'],bp+'source-relation.json':refs['inspector_relation'],
 bp+'root-source-review.json':refs['inspector_root'],bp+'inputs/graph-report.json':ids['report.json'],
 bp+'inputs/graph-independent-review.json':refs['graph_review'],bp+'inputs/graph-root-review.json':refs['graph_root'],
 bp+'inputs/analysis.elf':ids['analysis.elf'],
 'tools/check_disk_init_vm_stat_account_inspector_ci.py':refs['inspector_collector'],
 '.github/workflows/disk-init-vm-stat-account-inspector.yml':refs['inspector_workflow']}
for path,row in known_sources.items():
    need(path in catalog['original_source_inputs'],'existing source path only')
    catalog['original_source_inputs'][path]=row
need(len(catalog['original_source_inputs'])==18
    and sum(row['bytes'] for row in catalog['original_source_inputs'].values())==4258604,'exact18 source roles')
text=raw['inspector_collector'].decode();marker='ACTUAL_BINDING = '
need(text.count(marker)==1,'one original collector literal')
start=text.index(marker)+len(marker);binding,n=json.JSONDecoder().raw_decode(text[start:]);literal=text[start:start+n]
need(text[start+n:start+n+1]=='\n' and literal.count('\n')==45,'exact original multiline formatting')
need(set(binding)=={'files','independent_graph_review_schema','root_graph_review_schema'}
    and len(binding['files'])==8 and all(known_sources[p]==row for p,row in binding['files'].items()),'eight exact source bindings')
need(raw['inspector_template'].replace(b'ACTUAL_BINDING = None\n',(marker+literal+'\n').encode(),1)
    ==raw['inspector_collector'],'complete original59ac-to4d1 bytes')
catalog['original_collector_literal_text']=literal
catalog['status']='SOURCE_ONLY_KNOWN_GRAPH_AND_INSPECTOR_SOURCE_IDENTITIES_OUTPUT_PENDING'
for key in ('actual_binding','restoration_binding','source_review_binding','actual_restoration',
    'actual_Analyzer_result','actual_complete_payload_budget'): need(catalog[key] is None,'pending gate '+key)
plan={
 'schema':'heptakernel.vm-stat-account-thirteen-stack-known-binding-field-map.v1',
 'status':'SOURCE_ONLY_PARTIAL_INPUT_MAPPING','source_references':refs,
 'source_compatibility_fix':ident((O/'restore_vm_stat_account_thirteen_stack_inputs.py.in').read_bytes()),
 'original_graph_report':ids['report.json'],'image':ids['analysis.elf'],
 'original_graph_parent_conclusion':'failure','parent_failure_promoted':False,
 'graph_files_fully_rehashed':159,'graph_payload_bytes':14765506,'original_modes':{'0600':157,'0500':2},
 'transport_partition':groups,'known_literal_count':11,'pending_literal_names':pending,
 'literal_values':values,'compiler_literal_original_paths':origins,
 'original_inspection_directory':catalog['runtime_paths']['original_inspection_directory'],
 'expected_Inspector_source':refs['inspector'],
 'expected_Inspector_schema':'heptakernel.vm-stat-account-objdump-observation.v1',
 'expected_Inspector_objects_field':'vm_account_objects','actual_Inspector_output':None,
 'input_roles':172,'known_identity_rows':sum(r['identity'] is not None for r in recipe['required_input_roles']),
 'pending_identity_roles':[r['role'] for r in recipe['required_input_roles'] if r['identity'] is None],
 'Inspector_snapshot_identities_are_required_source_bytes_not_observed_copies':True,
 'original_case':catalog['original_case'],'known_original_source_count':18,'known_original_source_payload_bytes':4258604,
 'future_aliases_to_publish':{p:r for p,r in catalog['fixed_sources'].items() if p.startswith(prefix+'inputs/') and r is not None},
 'required_actual_evidence':[
   'Original official run/jobs/artifacts JSON; exact head/run/job/attempt/steps/artifact id and ZIP size/SHA.',
   'Whole ZIP digest and measured inventory/prefix/CRC; do not assume58 or65 members.',
   'Whole gzip CRC/ISIZE, USTAR tail and56 original member bytes/modes.',
   'Original child report/full stdout/full stderr and all eight inspection files.',
   'Exact18 original source copies,25 environment files,4 invocation files and original parent.',
   'Actual root custody and whole original identities.',
   'Complete172 recipe/payload, bound driver and independent/root source reviews.',
   'Complete physical budget including ZIP/checkout/setup/restoration/inputs/output and aliases.'],
 'binding_order':[
   'Validate actual Inspector original bytes and recorded paths before its result binding.',
   'Bind only15 assignments and approved docstring in original fce72; preserve all12 functions.',
   'Freeze complete172 recipe, actual custody and bound driver peer/root.',
   'Fill restorer CATALOG_ID and collector ACTUAL_BINDING, RESTORATION_BINDING, SOURCE_REVIEW_BINDING, CATALOG_ID, WORKFLOW_EXTRA_CONTEXT.'],
 'limits':{**catalog['original_caps'],'Analyzer_timeout_seconds':600,'Analyzer_limit':262144,
   'boot_capacity_bytes':65536,'required_formula':'3 * incoming + 4096 <= 65536'},
 'single_original_stdout_copy':True,'actual_complete_budget_result':None,'actual_Analyzer_result':None,
 'execution':dict(candidate_AST=0,candidate_imports=0,restorer=0,collector=0,Inspector=0,objdump=0,
   Analyzer=0,compiler=0,linker=0,native=0,CI_starts=0,ref_updates=0),
 'data_methods':['whole-file hashlib','complete gzip CRC/ISIZE','tarfile original regular-member byte/mode reads',
   'JSON and complete literal string equality']}
print(json.dumps({'recipe':save('partial-input-recipe.json',recipe),
 'catalog':save('partial-restoration-catalog.json',catalog),'map':save('binding-field-map.json',plan)},indent=2))
