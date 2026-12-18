#!/usr/bin/env python3
"""Pure saved-data audit, not a linker, decoder, original Analyzer or target runner.
The saved finite CFG entries are checked as certificates against full byte-bound
decoded records. No candidate module is imported; no process is launched.
"""
import argparse,ast,hashlib,io,json,re,stat,struct,traceback,zipfile,zlib
from collections import Counter,deque
from pathlib import Path,PurePosixPath
from bisect import bisect_right
MAX_FILE=64*1024*1024
ZIP_ID={"bytes":44221142,"sha256":"83fb9687115601936375b12bfac7650fbe26f998ef7e4c81e6a2ab7ca2c4275b"}
MANIFEST_ID={"bytes":140407,"sha256":"b89794f1f7a815ed59d99bdc1fdab50aefedac1d695831a4f1dec02f46f5c027","git_blob":"1af071e3af9ab8441cbe1435f62208003271b1c2"}
DRIVER_ID={"bytes":90420,"sha256":"39affe954505320c752833f548a0de6f28a6750b418068e3abbcfc6aa36755d5","git_blob":"90327fae820965634232827bfe847c365d2fbb4f"}
PREFIX="heptakernel-8180-vfs-eight-ci-01/artifacts/"
CHECKPOINT="45f0e074aa1dee084bd1e5f167e2114656f341dc"
PROFILE={'.hia.abi':(b'HIALVW01',1),'.hia.vabi':(b'HIAVMW01',3),'.hia.uabi':(b'HIAUVW01',4),'.hia.aabi':(b'HIAACW01',5)}
CONDITIONAL={'je','jne','jb','jbe','ja','jae'}
ORDINARY={'mov','movabs','movzx','lea','add','sub','and','or','xor','imul','shl','shr','inc','cmp','test','sete','setne','setb','setbe','seta','setae','cmovne','cld','std','cli','rdmsr','wrmsr','mfence','in','out','lidt','ltr','str','nop'}
READ_ONLY={'cmp','test','out','lidt','ltr','nop'}
REG64=('rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15')
SP={'rsp','esp','sp','spl'};BP={'rbp','ebp','bp','bpl'};R12={'r12','r12d','r12w','r12b'}
CHECKS={};FILES={};MEMBERS={};STAGE='starting'
def need(ok,msg):
    if not ok:raise ValueError(msg)
def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def triple(row):return {k:row[k] for k in ('bytes','sha256','git_blob')}
def serial(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def jload(raw):
    def pairs(rows):
        d={}
        for k,v in rows:need(k not in d,'duplicate key '+k);d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
def member(path):need(path in FILES,'missing saved member '+path);return FILES[path]
def jm(path):return jload(member(path))
def constant(raw,name):
    rows=[n.value for n in ast.parse(raw).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)]
    need(len(rows)==1,'one frozen constant '+name);n=rows[0]
    if isinstance(n,ast.Call):
        if isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='json' and n.func.attr=='loads':
            need(len(n.args)==1 and not n.keywords,'plain JSON literal');return jload(ast.literal_eval(n.args[0]))
        need(isinstance(n.func,ast.Name) and n.func.id=='frozenset','only frozen set constructor');return set(ast.literal_eval(n.args[0]))
    return ast.literal_eval(n)
def read_originals(zip_path,manifest_path):
    global MEMBERS
    raw=manifest_path.read_bytes();need(identity(raw)==MANIFEST_ID,'complete fixed export manifest')
    m=jload(raw);MEMBERS=m['members'];need(m['source_commit']==CHECKPOINT and m['workflow_run_id']=='50244912714' and m['workflow_attempt']=='1','actual source/run')
    need(m['status']=='COMPLETE_ORIGINAL_BYTES_EXPORTED' and len(MEMBERS)==326,'whole326 manifest')
    before=zip_path.stat();raw=zip_path.read_bytes();after=zip_path.stat();zid=identity(raw)
    need((before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns),'stable whole ZIP')
    need(all(zid[k]==v for k,v in ZIP_ID.items()),'official whole ZIP digest')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows=[r for r in z.infolist() if not r.is_dir() and r.filename.startswith(PREFIX)]
        need(len(rows)==326 and len({r.filename for r in rows})==326 and {r.filename[len(PREFIX):] for r in rows}==set(MEMBERS),'exact original name set')
        for row in rows:
            rel=row.filename[len(PREFIX):];p=PurePosixPath(rel)
            need(not p.is_absolute() and str(p)==rel and '..' not in p.parts and row.file_size<=MAX_FILE and not row.flag_bits&1,'safe bounded original')
            data=z.read(row);wanted=MEMBERS[rel];mode=(row.external_attr>>16)&0xffff
            need(identity(data)==triple(wanted),'full member '+rel)
            need(stat.S_IFMT(mode) in (0,stat.S_IFREG) and stat.S_IMODE(mode)==wanted['mode'],'original mode '+rel)
            FILES[rel]=data
    CHECKS['custody']={'official_zip':zid,'export_manifest':MANIFEST_ID,'members':326,'member_bytes':sum(len(b) for b in FILES.values()),'all_originals_CRC_full_hash_and_mode_verified':True}
    return m
def read_plan():
    p=jm('complete/preparation/actual-stack13-plan.json')
    need(p['source_checkpoint']==CHECKPOINT and len(p['files'])==174,'actual174 plan')
    roots=p['budget_roots'];need(set(roots)=={'task','checkout','parent','views3','saved','preparation'},'six original roots')
    need(all(PurePosixPath(v).is_absolute() and str(PurePosixPath(v))==v for v in roots.values()),'canonical roots')
    values=list(roots.values());need(all(a!=b and not a.startswith(b+'/') and not b.startswith(a+'/') for i,a in enumerate(values) for b in values[i+1:]),'nonoverlap')
    def saved_path(original):
        matches=[]
        for key,root in roots.items():
            if original.startswith(root+'/'):
                rel=original[len(root)+1:]
                if key=='task':need(rel.startswith('artifacts/'),'saved task member');rel=rel[len('artifacts/'):]
                else:rel='complete/'+key+'/'+rel
                matches.append(rel)
        need(len(matches)==1,'unique path lineage '+original);return matches[0]
    physical=set();mapped={}
    for role,pin in p['files'].items():
        need(set(pin)=={'path','mode','bytes','sha256','git_blob'} and pin['mode']==0o600,'exact inert pin '+role)
        rel=saved_path(pin['path']);need(identity(member(rel))==triple(pin) and MEMBERS[rel]['mode']==pin['mode'],'saved input '+role)
        need(pin['path'] not in physical,'distinct role path');physical.add(pin['path']);mapped[role]=rel
    d=member(mapped['driver']);need(identity(d)==DRIVER_ID,'unchanged90327')
    c={n:constant(d,n) for n in ('FIXED','SOURCE_IDS','OWNER_SOURCE_ID','COMPILER_IDS','TOOL_IDS','LIBRARY_IDS','ROOTS','REPLACEMENTS')}
    c['SOURCE_IDS']['original15']=c['OWNER_SOURCE_ID'];need(constant(d,'PROFILE')==PROFILE,'four profiles')
    for role,wanted in c['FIXED'].items():need(identity(member(mapped[role]))==wanted,'fixed '+role)
    for group,prefix in (('SOURCE_IDS','source/'),('COMPILER_IDS','compiler/'),('TOOL_IDS','tool/'),('LIBRARY_IDS','library/')):
        for name,wanted in c[group].items():need(identity(member(mapped[prefix+name]))==wanted,'fixed '+prefix+name)
    a=member(mapped['analyzer'])
    for n,w in (('CONDITIONAL',CONDITIONAL),('ORDINARY',ORDINARY),('READ_ONLY',READ_ONLY),('SP_NAMES',SP),('BP_NAMES',BP),('R12_NAMES',R12),('REG64',REG64)):need(constant(a,n)==w,'original certificate vocabulary '+n)
    CHECKS['inputs']={'plan':identity(member('complete/preparation/actual-stack13-plan.json')),'roles':174,'bytes':sum(len(member(v)) for v in mapped.values()),'mode':384,'roles_read':{r:{'saved_member':mapped[r],**p['files'][r]} for r in mapped},'original_modules_imported_or_executed':False}
    return p,mapped,c,saved_path
class ELF:
    def __init__(self,raw):
        self.raw=raw;need(len(raw)>=64,'ELF header')
        h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw);self.h=h
        need(h[0][:7]==b'\x7fELF\x02\x01\x01' and h[2]==62 and h[3]==1 and h[8]==64 and h[11]==64,'ELF64 x86')
        need(h[12]>0 and h[6]+64*h[12]<=len(raw) and h[13]<h[12],'section table')
        self.rows=[struct.unpack_from('<IIQQQQIIQQ',raw,h[6]+64*i) for i in range(h[12])]
        def data(r):
            need(r[4]<=len(raw) and (r[1]==8 or r[5]<=len(raw)-r[4]),'section extent')
            return b'' if r[1]==8 else raw[r[4]:r[4]+r[5]]
        def string(buf,n):
            need(0<=n<len(buf) and buf.find(b'\0',n)>=0,'ELF string')
            return buf[n:buf.index(b'\0',n)].decode('ascii')
        self.data=data;self.string=string;self.sections={};self.symbols={};names=data(self.rows[h[13]])
        for i,r in enumerate(self.rows):
            n=string(names,r[0]);need(n not in self.sections,'section unique');self.sections[n]={'index':i,'row':r,'data':data(r),'address':r[3],'size':r[5]}
        for n,sec in self.sections.items():
            r=sec['row']
            if r[1] not in (2,11):continue
            need(r[9]==24 and r[5]%24==0 and r[6]<len(self.rows),'symbol table')
            strings=data(self.rows[r[6]]);syms=[]
            for off in range(0,r[5],24):
                name,info,other,index,value,size=struct.unpack_from('<IBBHQQ',sec['data'],off)
                syms.append(dict(name=string(strings,name),info=info,other=other,section=index,value=value,size=size))
            self.symbols[n]=syms
def object_record(raw):
    e=ELF(raw);h=e.h;s=e.sections;syms=e.symbols['.symtab'];text=s['.text']['data']
    need(h[0]==b'\x7fELF\x02\x01\x01'+bytes(9) and h[1:4]==(1,62,1) and h[4:6]==(0,0) and h[7:11]==(0,64,0,0) and h[12] in (6,8) and h[6]+64*h[12]==len(raw),'complete original ET_REL')
    need(s['.text']['row'][2]==6,'text flags')
    exports={v['name']:v for v in syms if v['name'] and v['section'] and v['info']>>4==1}
    need(exports and all(v['section']==1 and v['info']==18 and v['other']==0 for v in exports.values()),'public exports')
    rel=[]
    for n,sec in s.items():
        r=sec['row']
        if r[1] not in (4,9):continue
        need(n=='.rela.text' and r[1]==4 and r[9]==24 and r[5]%24==0 and r[6]==s['.symtab']['index'] and r[7]==s['.text']['index'],'text RELA')
        for off in range(0,r[5],24):
            at,info,addend=struct.unpack_from('<QQq',sec['data'],off);i=info>>32
            need(info&0xffffffff==4 and addend==-4 and 0<i<len(syms),'PLT32')
            p=syms[i];need(p['section']==0 and p['info']==18 and p['value']==p['size']==0 and 1<=at<=len(text)-4 and text[at-1]==0xe8 and text[at:at+4]==bytes(4),'whole zero CALL')
            rel.append({'offset':at,'name':p['name'],'addend':addend})
    need(len({r['offset'] for r in rel})==len(rel),'unique CALL')
    names=[n for n in s if n.startswith('.hia.')];need(len(names)<=1 and all(n in PROFILE for n in names),'profile')
    imports={};decls={}
    if names:
        buf=s[names[0]]['data'];magic,tag=PROFILE[names[0]]
        need(len(buf)>=32 and buf[:8]==magic,'magic');v,count,stride=struct.unpack_from('<3Q',buf,8)
        need(v==1 and stride==320 and len(buf)==32+count*320,'whole metadata')
        for i in range(count):
            at=32+i*320;kind,n,arity,result,effects=struct.unpack_from('<5Q',buf,at);params=list(struct.unpack_from('<16Q',buf,at+40));index,calls,contract=struct.unpack_from('<3Q',buf,at+296)
            need(kind in (1,2) and 0<n<=127 and arity<=16 and contract==tag and params[arity:]==[0]*(16-arity),'record header')
            need(set(params[:arity])<={1,6,7} and result in (1,3) and effects in (10,14,30) and sum(2 if x in (6,7) else 1 for x in params[:arity])<=6,'typed register ABI')
            name=buf[at+168:at+168+n].decode('ascii')
            need(re.fullmatch('[A-Za-z_][A-Za-z_0-9]*',name) and buf[at+168+n:at+296]==bytes(128-n) and 2<=index<len(syms),'name')
            p=syms[index];need(p['name']==name and p['info']==18 and p['other']==0 and name not in imports and name not in decls,'symbol')
            if kind==1:need(p['section']==0 and p['size']==p['value']==0 and calls==sum(q['name']==name for q in rel),'import calls')
            else:need(p['section']==s['.text']['index'] and calls==0 and 0<p['size']<=len(text)-p['value'],'export extent')
            (imports if kind==1 else decls)[name]={'parameters':params[:arity],'result':result,'effects':effects,'calls':calls,'contract':contract,'symbol':index}
        need(set(imports)=={v['name'] for v in syms if v['name'] and not v['section']} and set(decls)==set(exports),'whole declarations')
    else:need(not rel and not any(v['name'] and not v['section'] for v in syms),'untyped closed object')
    return e,{'identity':identity(raw),'text':identity(text),'exports':exports,'metadata':{'section':names[0] if names else None,'imports':imports,'exports':decls,'relocations':rel}}
def compile_evidence(plan,paths,c):
    raw=lambda r:member(paths[r])
    reports={k:jload(raw(k+'_report')) for k in ('views4','profiles4','views3')}
    a,b,d=reports['views4'],reports['profiles4'],reports['views3']
    need(a['schema']=='heptakernel.vfs-four-original-views-double-compile.v1' and a['status']=='FAIL' and set(a['objects'])=={'original04'} and len(a['commands'])==3 and a['actual_HIA_compiler_calls']==3,'preserved views4 FAIL')
    need(a['commands'][2]['label']=='original15-compile-1' and a['commands'][2]['started'] is True and a['commands'][2]['exit_code']==2,'original owner rejection')
    need(b['schema']=='heptakernel.vfs-four-original-profile-double-compile.v1' and b['status']=='FOUR_ORIGINAL_PROFILE_DOUBLE_COMPILE_CANONICAL_OBJECT_PASS' and b['actual_HIA_compiler_calls']==8 and b['all_fixed_inputs_and_81_toolchain_files_reread'] is True,'full profiles4')
    need(d['schema']=='heptakernel.vfs-three-original-views-double-compile.v1' and d['status']=='THREE_ORIGINAL_VIEWS_DOUBLE_COMPILE_CANONICAL_OBJECT_PASS' and d['actual_HIA_compiler_calls']==6 and d['all_fixed_inputs_and_43_toolchain_files_reread'] is True and d['original_toolchain_files']==43 and d['observer']==identity(raw('views3_observer')),'actual six calls')
    for r in reports.values():need(r['actual_native_entries']==r['actual_Analyzer_calls']==r['guest_executions']==0 and r['host_kernel_activation'] is False and r['actual_stack'] is None,'compiler-only')
    for key,names in (('profiles4',('original18','original20','original22','original26')),('views3',('original15','original19','original21'))):
        need(set(reports[key]['objects'])==set(names) and [r['label'] for r in reports[key]['commands']]==[n+'-compile-'+str(i) for n in names for i in (1,2)],'original complete call order')
    replacements={};pairs=[]
    for name in c['REPLACEMENTS']:
        kind='views4' if name=='original04' else 'views3' if name in ('original15','original19','original21') else 'profiles4'
        report=reports[kind];record=report['objects'][name];source=raw('source/'+name);objraw=raw('compiled/'+name+'/candidate')
        family='views' if kind!='profiles4' else 'subviews' if name=='original22' else 'disjoint'
        need(record['source']==identity(source)==c['SOURCE_IDS'][name] and record['object']==identity(objraw),'source/object '+name)
        need((record['original_compiler'] if kind=='profiles4' else report['original_compiler'])==c['COMPILER_IDS'][family],'compiler family')
        calls=[x for x in report['commands'] if x['label'] in (name+'-compile-1',name+'-compile-2')]
        need([x['label'] for x in calls]==[name+'-compile-1',name+'-compile-2'],'two ordered calls')
        for i,call in enumerate(calls,1):
            out=raw('compiled/'+name+'/stdout'+str(i));err=raw('compiled/'+name+'/stderr'+str(i))
            need(call['started'] is True and call['exit_code']==0 and call['timeout_seconds']==120 and 0<=call['seconds']<=120 and call['environment']=={'PATH':'','LC_ALL':'C'},'original terminal')
            need(call['stdin']==identity(source) and call['stdout']==identity(out)==identity(objraw) and out==objraw and call['stderr']==identity(err) and not err,'whole compile streams')
            need(len(call['argv'])==1 and call['argv'][0].startswith('/') and call['cwd'].endswith('/'+name),'original invocation')
            suffix='/inputs/original-'+record['profile']+'-compiler' if kind=='profiles4' else '/inputs/original-compiler'
            need(call['argv'][0].endswith(suffix),'profile tool path')
        parsed,observed=object_record(objraw)
        summary=record['canonical_object'];meta=observed['metadata']['section']
        need(summary['complete_canonical_layout_checked'] is True and summary['complete_metadata_checked'] is True and summary['text']==observed['text'] and summary['metadata']==identity(parsed.sections[meta]['data']),'whole canonical compiler summary')
        need(summary['export_spans']==[{'name':n,'offset':v['value'],'bytes':v['size']} for n,v in sorted(observed['exports'].items(),key=lambda item:item[1]['value'])],'canonical export wrappers')
        if kind=='profiles4':
            for key in observed:need(observed[key]==record['complete_original_object_reader'][key],'original object reader '+key)
        replacements['original-'+name[-2:]]=(objraw,parsed,observed)
        pairs.append({'role':name,'source':identity(source),'object':identity(objraw),'compiler':c['COMPILER_IDS'][family],'report':identity(raw(kind+'_report')),'calls':calls})
    CHECKS['compilations']={'pairs':pairs,'reused_successful_pairs':5,'new_CI_pairs':3,'current_CI_compiler_calls':6,'views4_overall_status_preserved':'FAIL','views4_admitted_only':['original04-compile-1','original04-compile-2'],'profiles4_calls':8,'reviewer_compiler_calls':0}
    return replacements

def graph_data(plan,paths,c,replacements,report):
    parent=jload(member(paths['graph_parent_report']))
    need(parent['schema']=='heptakernel.vm-stat-account-linked-analysis-graph.v1' and parent['status']=='PASS' and (parent['candidate_object_count'],parent['unique_exports'],parent['import_record_count'],parent['actual_external_CALL_relocations'])==(99,111,96,136),'original graph')
    oldrows=parent['candidate_objects'];need(len(oldrows)==99 and len({r['label'] for r in oldrows})==99,'99 ordered original rows')
    rows=[];raws={};parsed={};exports={}
    for old in oldrows:
        label=old['label'];role='parent/'+label;original=member(paths[role]);oldelf,oldrecord=object_record(original)
        for key in oldrecord:need(oldrecord[key]==old[key],'original whole byte row '+label+'/'+key)
        if label in replacements:
            data,obj,record=replacements[label];section=record['metadata']['section']
            need(section==oldrecord['metadata']['section'] and obj.sections[section]['data']==oldelf.sections[section]['data'],'whole public metadata '+label)
            need(record['metadata']['imports']==oldrecord['metadata']['imports'] and record['metadata']['exports']==oldrecord['metadata']['exports'] and set(record['exports'])==set(oldrecord['exports']),'typed replacement interface')
            need(Counter(x['name'] for x in record['metadata']['relocations'])==Counter(x['name'] for x in oldrecord['metadata']['relocations']),'replacement external CALL counts')
            path=plan['files']['compiled/original'+label[-2:]+'/candidate']['path']
        else:data,obj,record,path=original,oldelf,oldrecord,plan['files'][role]['path']
        row=report['input_graph']['ordered_objects'][len(rows)]
        need(set(row)=={'label','origin','original_path','identity','text','exports','metadata'} and row['origin']=='current-fully-bound-object' and row['label']==label and row['original_path']==path and all(row[k]==v for k,v in record.items()),'whole current graph row '+label)
        rows.append({'label':label,'origin':row['origin'],'original_path':path,**record});raws[label]=data;parsed[label]=obj
        for name in record['exports']:need(name not in exports,'unique export');exports[name]=row
    need({r for r in paths if r.startswith('parent/')}=={'parent/'+r['label'] for r in oldrows},'all parent roles')
    bindings=[];terminals={'native_disk_init_anon_publish':([6,7,6],1,30),'native_disk_init_anon_zero':([6,6,6],1,30),'native_disk_init_usercopy':([6,6,7],1,30)}
    for caller in rows:
        for name,decl in caller['metadata']['imports'].items():
            need(name in exports,'resolved import');provider=exports[name];sig=lambda x:(x['parameters'],x['result'],x['effects'])
            if name in provider['metadata']['exports']:
                need(sig(decl)==sig(provider['metadata']['exports'][name]),'typed signatures');kind='exact-metadata-signature'
            else:
                need(name in terminals and sig(decl)==terminals[name] and parent['terminal_byte_bindings'][name]['identity']==provider['identity'] and provider['label'] not in replacements,'original terminal provider');kind='exact-original-terminal-object'
            bindings.append({'caller':caller['label'],'name':name,'provider':provider['label'],'signature':decl,'binding':kind,'actual_CALL_relocations':[r for r in caller['metadata']['relocations'] if r['name']==name]})
    need(len(exports)==111 and len(bindings)==96 and sum(len(x['actual_CALL_relocations']) for x in bindings)==136,'typed99/111/96/136')
    key=lambda x:(x['caller'],x['name'],x['provider'],tuple(x['signature']['parameters']),x['signature']['result'],x['signature']['effects'],x['signature']['calls'])
    need({key(r) for r in bindings}=={key(r) for r in parent['import_bindings']},'unchanged complete typed graph')
    g=report['input_graph']
    need(g['import_bindings']==bindings and g['parent_report']==identity(member(paths['graph_parent_report'])) and g['retained']==91 and g['replaced']==sorted(replacements) and g['exports']==111 and g['import_records']==96 and g['external_CALL_relocations']==136 and g['native_entry_calls']==0 and g['old_graph_campaign_failure_reclassified'] is False,'whole saved graph')
    need(g['original_objects']==[{k:r[k] for k in ('label','identity')} for r in oldrows],'all99 parent identities')
    CHECKS['graph']={'original_report':identity(member(paths['graph_parent_report'])),'objects':99,'retained':91,'replacements':sorted(replacements),'exports':111,'typed_imports':96,'CALL_relocations':136,'all_typed_public_bytes_preserved':True}
    return rows,raws,parsed,parent

def image_check(rows,raws,objects,report,c,parent):
    raw=member('stack13/analysis.elf');e=ELF(raw);h=e.h;s=e.sections
    need(h[1]==3 and h[4]==0 and set(e.symbols)=={'.dynsym','.symtab'},'ET_DYN zero entry')
    for name,sec in s.items():
        r=sec['row'];need(not r[2]&4 or name=='.text','only .text executable')
        need(r[1] not in (4,9) or r[5]==0,'no runtime relocation')
        if r[1]==6:
            need(r[5]%16==0 and all(struct.unpack_from('<qQ',sec['data'],at)[0] not in (1,12,13,25,26,32) for at in range(0,r[5],16)),'no runtime dependencies/hooks')
    need(h[9]==56 and h[10]>0 and h[5]+56*h[10]<=len(raw),'program header bounds');stacks=[]
    for i in range(h[10]):
        p=struct.unpack_from('<IIQQQQQQ',raw,h[5]+56*i);need(p[2]<=len(raw) and p[5]<=len(raw)-p[2] and p[5]<=p[6],'segment extent')
        if p[0]==0x6474e551:need(not p[1]&1,'NX stack');stacks.append(p)
    need(len(stacks)==1,'one GNU stack');tables={}
    for n,syms in e.symbols.items():
        public={}
        for i,p in enumerate(syms):
            need(i==0 or p['section']!=0,'no undefined')
            if p['info']>>4:
                need(p['info']==18 and p['other']==0 and p['section']==s['.text']['index'] and p['name'] not in public,'nonweak public symbol');public[p['name']]=p
        tables[n]=public
    need(tables['.dynsym']==tables['.symtab'],'two complete symbol tables');defs=tables['.symtab'];text=s['.text']['data'];base=s['.text']['address']
    spans=[];rewrites=[];meta={};names=set()
    for row in rows:
        label=row['label'];obj=objects[label];public=row['exports'];need(not names&set(public) and set(public)<=set(defs),'export ownership');names.update(public)
        bases={defs[n]['value']-v['value'] for n,v in public.items()};need(len(bases)==1,'consistent object placement')
        start=bases.pop();old=obj.sections['.text']['data'];patched=bytearray(old);touched=set()
        for r in row['metadata']['relocations']:
            at=r['offset'];need(not touched&set(range(at,at+4)),'disjoint E8 operands');touched.update(range(at,at+4))
            target=defs[r['name']]['value'];delta=target-(start+at+4);need(-(1<<31)<=delta<(1<<31),'rel32 range')
            patched[at:at+4]=struct.pack('<i',delta);rewrites.append({'caller':label,'name':r['name'],'operand_address':start+at,'target':target,'before_hex':old[at:at+4].hex(),'after_hex':patched[at:at+4].hex()})
        off=start-base;need(0<=off and off+len(patched)<=len(text) and text[off:off+len(patched)]==patched,'whole patched text '+label)
        for n,v in public.items():need(defs[n]['value']==start+v['value'] and defs[n]['size']==v['size'],'whole exported extent')
        for n,sec in obj.sections.items():
            if n.startswith('.hia.'):meta.setdefault(n,bytearray()).extend(sec['data'])
        spans.append({'label':label,'base':start,'end':start+len(old),'original_text':identity(old),'linked_text':identity(patched)})
    need(names==set(defs) and len(names)==111 and len(rewrites)==136,'all public image data')
    need(spans==sorted(spans,key=lambda r:r['base']) and spans[0]['base']==base and spans[-1]['end']==base+len(text),'whole ordered coverage')
    need(all(a['end']<=b['base'] and b['base']-a['end']<16 for a,b in zip(spans,spans[1:])),'bounded gaps')
    gaps=[{'start':a['end'],'end':b['base'],'hex':text[a['end']-base:b['base']-base].hex()} for a,b in zip(spans,spans[1:]) if a['end']!=b['base']]
    need(set(meta)==set(PROFILE)=={n for n in s if n.startswith('.hia.')},'four metadata sections')
    for n,v in meta.items():need(bytes(v)==s[n]['data'],'whole ordered metadata concatenation')
    binding={'status':'PASS','whole_image':identity(raw),'whole_text':identity(text),'object_count':99,'public_exports':111,'import_record_count':96,'actual_CALL_relocations':136,'bound_object_texts':spans,'bound_CALL_relocations':rewrites,'bound_metadata_sections':{n:identity(v) for n,v in meta.items()},'linker_gaps':gaps,'entry_addresses':{n:defs[n]['value'] for n in c['ROOTS']},'retained_original_objects':91,'replaced_original_objects':8,'image_or_HIA_entry_invocations':0}
    need(binding==report['independent_whole_image_binding']==jm('stack13/whole-image-binding.json'),'complete independently recalculated binding')
    need(binding['bound_metadata_sections']==parent['bound_metadata_sections'] and identity(raw)==triple(report['linked_image']),'original metadata / actual image')
    CHECKS['image_binding']=binding;return e,binding
def decode_check(image,report):
    stdout=member('stack13/commands/objdump.stdout');gz=member('stack13/decoded-instructions.jsonl.gz');d=report['disassembly']
    need(identity(stdout)==d['complete_stdout'] and identity(gz)==triple(d['decoded_transcript']['compressed']),'original complete disassembly identities')
    need(gz[:10]==bytes.fromhex('1f8b08000000000002ff'),'deterministic gzip header')
    dec=zlib.decompressobj(31);transcript=dec.decompress(gz,MAX_FILE+1)
    need(dec.eof and not dec.unused_data and not dec.unconsumed_tail and len(transcript)<=MAX_FILE and identity(transcript)==d['decoded_transcript']['uncompressed'],'whole lossless gzip CRC and identity')
    records=iter(transcript.splitlines(keepends=True));decoded={};counts=Counter();text=image.sections['.text']['data'];base=image.sections['.text']['address'];cursor=base
    for line in stdout.decode('ascii').splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not m:need(not re.match(r'^\s*[0-9a-f]+:',line),'no unparsed instruction');continue
        a=int(m[1],16);raw=bytes.fromhex(m[2]);parts=m[3].split('#',1)[0].strip().split(None,1)
        need(a==cursor and 1<=len(raw)<=15 and parts and text[a-base:a-base+len(raw)]==raw,'all contiguous raw instructions')
        r={'address':a,'raw_hex':raw.hex(),'operation':parts[0],'operands':parts[1] if len(parts)>1 else ''}
        expected=(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n').encode()
        need(next(records,None)==expected,'whole canonical decoded record')
        decoded[a]=(raw,r['operation'],r['operands']);counts[r['operation']]+=1;cursor+=len(raw)
    need(next(records,None) is None and cursor==base+len(text),'no omitted head/tail/extra')
    need(len(decoded)==d['decoded_instruction_count'] and dict(sorted(counts.items()))==d['decoded_mnemonics'] and d['complete_text_bytes']==len(text) and d['text_base']==base and d['complete_text_covered'] is True,'complete decoder summary')
    CHECKS['disassembly']={'stdout':identity(stdout),'decoded_gzip':identity(gz),'decoded_uncompressed':identity(transcript),'records':len(decoded),'whole_text_bytes':len(text),'all_record_renderings_and_machine_bytes_verified':True,'objdump_or_Analyzer_rerun':False,'independent_machine_value_semantics_proved':False}
    return decoded
def direct(a,ins):
    raw,op,args=ins
    if op=='call' and len(raw)==5 and raw[0]==0xe8:part=raw[1:]
    elif op=='jmp' and ((len(raw)==2 and raw[0]==0xeb) or (len(raw)==5 and raw[0]==0xe9)):part=raw[1:]
    elif op in CONDITIONAL and len(raw)==2 and 0x70<=raw[0]<=0x7f:part=raw[1:]
    elif op in CONDITIONAL and len(raw)==6 and raw[0]==0x0f and 0x80<=raw[1]<=0x8f:part=raw[2:]
    else:return None
    target=a+len(raw)+int.from_bytes(part,'little',signed=True);m=re.fullmatch(r'((?:0x)?[0-9a-f]+)(?:\s+<[^>]*>)?',args)
    need(m is not None and int(m[1],16)==target,'target rendering equals complete relative bytes');return target
def saved_certificates(decoded,binding,report,analysis,policy,c):
    s=analysis['stack'];rows=s['functions'];functions={r['start']:r for r in rows}
    need(len(functions)==len(rows) and list(functions)==sorted(functions),'unique ordered saved function entries')
    spans=binding['bound_object_texts'];starts=[r['base'] for r in spans]
    def owner(a):
        i=bisect_right(starts,a)-1
        return spans[i] if i>=0 and a<spans[i]['end'] else None
    calls={};branches=[];padding=[];outside=[]
    for a,ins in decoded.items():
        part=owner(a);raw,op,args=ins
        if part is None:need(op in ('nop','cs','xchg','data16'),'only linker padding');padding.append(a);continue
        need(a+len(raw)<=part['end'],'instruction whole in object')
        if op in {'call','jmp'}|CONDITIONAL:
            target=direct(a,ins)
            if target is None:outside.append(a);continue
            need(target in decoded and owner(target) is not None,'all direct target boundaries')
            if op=='call':calls[a]=(target,part['label'])
            else:need(owner(target)==part,'intrinsic branch object');branches.append(a)
        elif op.startswith('j') or op in ('loop','loope','loopne','callq'):outside.append(a)
    for r in binding['bound_CALL_relocations']:need(calls.get(r['operand_address']-1)==(r['target'],r['caller']),'all136 external CALL encodings')
    ownership={};certs=[];alltraps=set();allcalls=0;footprints={}
    for start,row in functions.items():
        need(row['mode']=='native' and row['bytes']<=262144 and decoded[start]==(b'\x55','push','rbp') and decoded[start+1]==(b'\x48\x89\xe5','mov','rbp,rsp'),'saved native frame form')
        own=owner(start);need(own is not None and row['object']==own['label'] and row['object_offset']==start-own['base'],'saved object annotation')
        need(row['requested_export_names']==[n for n,a in binding['entry_addresses'].items() if a==start],'requested root annotation')
        stated=set(row['cfg_addresses']);need(len(stated)==len(row['cfg_addresses'])==row['instructions'] and start in stated,'finite saved CFG')
        # This loop verifies state equations only over the saved finite address
        # certificate. It neither discovers new functions nor calls Analyzer.
        todo=deque([(start,0,None)]);states={};actualcalls=[];returns=0;traps=[];peak=0
        while todo:
            a,debt,bp=todo.popleft()
            if a in states:need(states[a]==(debt,bp),'exact certificate merge');continue
            need(a in stated and a in decoded and owner(a)==own,'edge contained in listed function')
            need(a not in ownership or ownership[a]==start,'no saved function overlap');ownership[a]=start;states[a]=(debt,bp)
            raw,op,args=decoded[a];following=a+len(raw)
            if op in {'call','jmp'}|CONDITIONAL:
                target=direct(a,decoded[a]);need(target is not None,'direct control in saved closure')
                if op=='call':
                    need(target in functions and (8-debt)%16==0,'listed callee / call alignment')
                    actualcalls.append({'address':a,'target':target,'caller_debt':debt,'bound':debt+8+functions[target]['bytes']})
                else:
                    todo.append((target,debt,bp))
                    if op=='jmp':continue
            elif op in ('push','pop'):
                need(args in REG64 and args!='rsp','register stack operand');i=REG64.index(args)
                need(raw==(b'\x41' if i>=8 else b'')+bytes([(0x50 if op=='push' else 0x58)+i%8]),'exact stack width')
                need(args!='r12' and (args!='rbp' or (op=='push' and a==start and bp is None)),'saved-register restrictions');debt+=8 if op=='push' else -8
            elif op=='pushf':need(raw==b'\x9c','pushf width');debt+=8
            elif op=='leave':need(raw==b'\xc9' and bp==8,'frame unwind');debt,bp=0,None
            elif op=='ret':need(raw==b'\xc3' and debt==0 and bp is None,'balanced return');returns+=1;continue
            elif op=='ud2':need(raw==b'\x0f\x0b','trap opcode');traps.append(a);continue
            elif op=='rep':need(args in ('movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]','stos QWORD PTR es:[rdi],rax','stos BYTE PTR es:[rdi],al','movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]'),'original repeated subset')
            elif op=='xchg':need(args=='ax,ax' and raw==b'\x66\x90','original exchange subset')
            elif op=='cs':need(args.startswith('nop '),'original prefixed padding')
            else:
                need(op in ORDINARY,'unchanged original instruction subset '+op);dest=args.split(',',1)[0]
                if op not in READ_ONLY:
                    if dest in SP:
                        need(dest=='rsp' and op in ('sub','add'),'modeled RSP equation')
                        m=re.fullmatch(r'rsp,(0x[0-9a-f]+|[0-9]+)',args);need(m is not None,'literal stack amount');value=int(m[1],0);debt+=value if op=='sub' else -value
                    elif dest in BP:need(a==start+1 and op=='mov' and args=='rbp,rsp' and debt==8,'canonical BP equation');bp=8
                    elif dest in R12:raise ValueError('unmodeled saved r12 mutation')
                for expr in re.findall(r'\[([^\]]+)\]',args):
                    if not re.search(r'\b(?:rsp|esp|sp|rbp|ebp|bp)\b',expr):continue
                    m=re.fullmatch(r'(rsp|rbp)(?:([+-])(0x[0-9a-f]+))?',expr);need(m is not None,'simple original stack reference')
                    base=debt if m[1]=='rsp' else bp;need(base is not None,'established BP')
                    displacement=(int(m[3],16)*(1 if m[2]=='+' else -1)) if m[2] else 0;low=base-displacement
                    need(0<=low<=debt,'reserved frame address')
                    if op=='lea':continue
                    wm=re.search(r'(BYTE|WORD|DWORD|QWORD) PTR \['+re.escape(expr)+r'\]',args);need(wm is not None,'known frame width')
                    width={'BYTE':1,'WORD':2,'DWORD':4,'QWORD':8}[wm[1]];need(low>=width,'reference below entry')
                    if '[' in dest and expr in dest and op not in READ_ONLY:need(bp is None or low-width>=bp,'cannot overwrite saved BP/return')
            need(0<=debt<=262144 and (bp is None or debt>=bp),'original stack range');peak=max(peak,debt);todo.append((following,debt,bp))
        need(set(states)==stated and returns==row['return_sites'] and sum(len(decoded[a][0]) for a in stated)==row['instruction_bytes'],'whole saved CFG/returns/bytes')
        need(sorted(actualcalls,key=lambda x:x['address'])==sorted(row['calls'],key=lambda x:x['address']),'all call/debt equations')
        bound=max([peak]+[r['bound'] for r in actualcalls]);need(bound==row['bytes'],'exact saved maximum equation')
        chain=row['chain'];need(chain and chain[0]==start and len(chain)==len(set(chain)),'finite witness')
        if len(chain)==1:need(peak==bound,'local maximum witness')
        else:need(any(r['target']==chain[1] and r['bound']==bound for r in actualcalls) and functions[chain[1]]['chain']==chain[1:],'actual longest-chain witness')
        footprints[start]=stated;alltraps.update(traps);allcalls+=len(actualcalls)
        certs.append({'start':start,'object':own['label'],'cfg_instructions':len(stated),'stack_bound':bound,'local_peak':peak,'call_sites':len(actualcalls),'return_sites':returns,'trap_sites':traps,'chain':chain})
    need(not set(outside)&set(ownership),'unmodeled controls outside analyzed closure')
    need(len(ownership)==s['analyzed_reachable_instructions'] and len(functions)==s['analyzed_reachable_functions'] and allcalls==s['analyzed_direct_call_sites'],'all saved closure counts')
    need(len(decoded)==s['decoded_instruction_count'] and len(calls)==s['decoded_all_text_direct_call_sites'] and len(branches)==s['decoded_all_text_direct_branches'] and len(padding)==s['decoded_linker_padding_instructions'] and len(decoded)-len(ownership)==s['decoded_but_unanalyzed_instructions'],'whole-image counts')
    need({r['address'] for r in s['decoded_other_control_operations_outside_analyzed_closure']}==set(outside),'complete excluded controls')
    need({r['address'] for r in s['trap_boundaries']}==alltraps and all(r['raw_hex']=='0f0b' and r['executed'] is False and r['function']==ownership[r['address']] for r in s['trap_boundaries']),'all synchronous trap boundaries')
    need(s['legacy_reporting_literals']=={'all_96_objects_byte_bound':True,'linked_external_CALL_operands_bound':130} and s['linked_external_CALL_operands_bound']==136 and s['all_99_objects_byte_bound'] is True,'explicit legacy labels')
    need(policy['schema']=='heptakernel.disk-init-boot-stack-abi.v1' and policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096 and policy['separate_stack_bytes']=={'fault':16384,'irq':262144,'syscall':262144} and policy['synchronous_only'] is True and policy['full_linux_acceptance']=='HOLD','original complete policy')
    rootrows={r['export']:r for r in s['roots']};need(list(rootrows)==list(c['ROOTS']),'all13 original ordered roots');acceptance=[]
    for name in c['ROOTS']:
        r=rootrows[name];address=binding['entry_addresses'][name];f=functions[address];pending=[address];closure=set()
        while pending:
            a=pending.pop()
            if a in closure:continue
            closure.add(a);pending.extend(x['target'] for x in functions[a]['calls'])
        reached=set().union(*(footprints[a] for a in closure));incoming=f['bytes']+8;required=3*incoming+4096
        need(r['entry_address']==address and r['component_bound_bytes']==f['bytes'] and r['incoming_call_return_address_bytes']==8 and r['incoming_call_inclusive_bytes']==incoming and r['required_standalone_capacity_bytes']==required,'root arithmetic '+name)
        need(r['function_entries']==sorted(closure) and r['reachable_functions']==len(closure) and r['reachable_instructions']==len(reached) and r['direct_call_sites']==sum(len(functions[a]['calls']) for a in closure) and r['trap_boundaries']==sorted(reached&alltraps),'complete root closure '+name)
        need([v['address'] for v in r['longest_chain']]==f['chain'],'root witness')
        need([x['name'] for x in r['capacities']]==['boot','syscall'],'two original capacities')
        for cap in r['capacities']:
            wanted=65536 if cap['name']=='boot' else 262144
            need(cap['bytes']==wanted and cap['component_only_policy_fits']==(required<=wanted) and cap['component_only_margin_bytes']==wanted-required and cap['full_runtime_qualified'] is False,'original capacity arithmetic')
        need(r['minimum_capacity_multiple']==3 and r['additional_reserve_bytes']==4096 and r['actual_external_caller_debt_included'] is False and r['exceptions_and_interrupts_included'] is False,'component scope')
        acceptance.append({'export':name,'incoming':incoming,'required':required,'capacity':65536,'margin':65536-required,'fits':required<=65536})
    need(acceptance==analysis['acceptance']==report['thirteen_root_acceptance'] and all(r['fits'] for r in acceptance),'actual thirteen PASS')
    for key in ('actual_external_caller_debt_included','assembly_caller_included','broad_architectural_safety_qualified','fault_or_IRQ_stack_qualified','interrupt_nesting_included','whole_runtime_stack_qualified','original_instruction_subset_changed','original_stack_merge_rules_changed'):need(s[key] is False,'unchanged exclusion '+key)
    need(s['recursive_calls']==s['unknown_reachable_stack_effects']==s['inconsistent_stack_merges']==0 and s['analyzer_limit']==262144 and not s['handoff_sites'] and s['analyzer_symbols']=={} and s['analyzer_terminal'] is None,'original model parameters')
    CHECKS['saved_stack_certificates']={'functions':len(functions),'reachable_instructions':len(ownership),'direct_call_sites':allcalls,'whole_image_direct_calls':len(calls),'whole_image_branches':len(branches),'finite_saved_CFG_and_stack_equations_checked':True,'original_Analyzer_called_by_reviewer':False,'function_certificates':certs,'roots':acceptance}
    return acceptance
def provenance(plan,paths,c,saved_path,report,analysis,manifest):
    need(report['schema']=='heptakernel.original99-eight-replacement-thirteen-observation.v1' and report['status']=='PASS' and report['phase']=='complete' and report['observer']==DRIVER_ID and report['source_checkpoint']==CHECKPOINT,'original90327 success')
    need(report['plan']==identity(member('complete/preparation/actual-stack13-plan.json')) and report['original_13_roots']==list(c['ROOTS']) and report['all_original_inputs_final_reread'] is True and report['unchanged_600_second_deadline'] is True and report['unchanged_65536_byte_boot_capacity'] is True,'original admission and limits')
    for k in ('actual_HIA_compiler_calls','actual_native_entries','provider_entries','guest_executions'):need(report[k]==0,'observer zero subject '+k)
    need(report['actual_static_linker_calls']==report['original_analyze_roots_calls']==1 and report['host_kernel_activation'] is False and report['whole_runtime_stack_qualified'] is False and report['full_linux_acceptance']=='HOLD','component scope')
    need(analysis['schema']=='heptakernel.original99-eight-replacement-thirteen-analysis.v1' and analysis['status']=='PASS' and analysis['full_linux_acceptance']=='HOLD','actual analysis')
    for a,b in (('analyzer','analyzer'),('helper','views_stack_helper'),('policy','policy'),('original_driver','stack_original')):need(analysis[a]==c['FIXED'][b],'unmodified analysis source '+a)
    need(triple(report['complete_analysis_report'])==identity(member('stack13/analysis-report.json')),'whole analysis report')
    evidence={'original04':{'report':identity(member(paths['views4_report'])),'whole_campaign_status':'FAIL','admitted_successful_calls_only':['original04-compile-1','original04-compile-2']},'profiles4':{'report':identity(member(paths['profiles4_report'])),'complete_successful_calls':8},'views3':{'report':identity(member(paths['views3_report'])),'complete_successful_calls':6},'new_HIA_compiler_calls_in_this_observer':0}
    need(report['original_compile_evidence']==evidence,'all compile qualifications')
    commands=report['commands'];need([r['label'] for r in commands]==['ld-list','objdump-list','link','objdump'],'exact four commands')
    prefix=[plan['output']+'/tools/ld-linux-x86-64.so.2','--inhibit-cache','--glibc-hwcaps-mask','','--library-path',plan['library_directory']]
    objects=[plan['files'][('compiled/original'+r['label'][-2:]+'/candidate') if r['label'].startswith('original-') and ('original'+r['label'][-2:]) in c['REPLACEMENTS'] else 'parent/'+r['label']]['path'] for r in report['input_graph']['ordered_objects']]
    suffix=['-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-e','0','-o',plan['output']+'/analysis.elf']+objects
    need(suffix==report['original_ld_argument_suffix'] and len(objects)==len(set(objects))==99,'99 original link paths and flags')
    argvs=[prefix+['--list',plan['output']+'/tools/ld.bfd'],prefix+['--list',plan['output']+'/tools/objdump'],prefix+[plan['output']+'/tools/ld.bfd']+suffix,prefix+[plan['output']+'/tools/objdump','-d','-z','-w','-M','intel','--insn-width=16','--section=.text',plan['output']+'/analysis.elf']]
    for i,call in enumerate(commands):
        label=call['label'];need(call['argv']==argvs[i] and call['cwd']==plan['output'] and call['environment']=={'PATH':'','LC_ALL':'C'},'exact original argv '+label)
        need(call['started'] is True and call['exit_code']==0 and call['timed_out'] is False and call['timeout_seconds']==60 and 0<=call['seconds']<=60,'bounded successful terminal')
        for k in ('streams_complete','process_group_absent','parent_pipe_handles_closed','output_readback_after_group_and_pipe_closure'):need(call[k] is True,'original closed process '+k)
        for stream in ('stdout','stderr'):
            rel='stack13/commands/'+label+'.'+stream;need(identity(member(rel))==triple(call[stream]) and MEMBERS[rel]['mode']==call[stream]['mode'],'original full stream')
        need(call['stderr']['bytes']==0 and (label!='link' or call['stdout']['bytes']==0),'empty diagnostics')
        need(jm('stack13/commands/'+label+'.result.json')==call,'full result equals parent row')
        start=jm('stack13/commands/'+label+'.start.json');need(start['argv']==call['argv'] and start['started'] is False and start['exit_code'] is None,'saved pre-launch')
    ledger=report['complete_input_identities_and_modes'];expected={v['path']:{k:v[k] for k in ('bytes','sha256','git_blob','mode')} for v in plan['files'].values()}
    expected[plan['budget_roots']['preparation']+'/actual-stack13-plan.json']=MEMBERS['complete/preparation/actual-stack13-plan.json']
    python=report['python'];need(set(ledger)==set(expected)|{python['path']},'exact176 final ledger paths')
    for path,w in expected.items():need(ledger[path]==w,'final original input ledger '+path)
    need(triple(ledger[python['path']])==triple(python),'external Python full identity record')
    original=report['original_analyzer']
    for a,b in (('original_source','analyzer'),('helper_source','views_stack_helper'),('policy_source','policy')):need(triple(original[a])==c['FIXED'][b],'original loaded source '+a)
    need(original['selected_AST_unmodified'] is True and original['closure_complete'] is True and original['analyzer_source_changed'] is False and original['instruction_allowlist_changed'] is False and original['helper_main_invoked'] is False,'unchanged original model')
    # Source AST is data only: no compile(), exec(), import or Analyzer call.
    nodes={}
    for n in ast.parse(member(paths['analyzer'])).body:
        if isinstance(n,(ast.FunctionDef,ast.ClassDef)):nodes[n.name]=n
        elif isinstance(n,ast.Assign):
            for t in n.targets:
                if isinstance(t,ast.Name):nodes[t.id]=n
        elif isinstance(n,ast.ImportFrom) and n.module=='__future__':nodes['__future__.annotations']=n
    for r in original['selected_nodes']:
        n=nodes[r['name']];digest=hashlib.sha256(ast.dump(n,include_attributes=False).encode()).hexdigest()
        need(digest==r['unchanged_AST_sha256'] and n.lineno==r['source_line'] and n.end_lineno==r['source_end_line'],'all selected AST identities '+r['name'])
    dep=report['tool_dependencies'];need(dep['system_tools_replaced'] is False and dep['all_nine_library_bytes']==c['LIBRARY_IDS'] and dep['original_tools']==c['TOOL_IDS'],'fixed tools/library tables')
    tools={'ld.bfd':'ld','objdump':'objdump','ld-linux-x86-64.so.2':None}
    need(set(report['tool_copy_final_readback'])==set(tools),'three executable snapshots')
    for name,role in tools.items():
        rel='stack13/tools/'+name;wanted=c['LIBRARY_IDS'][name] if role is None else c['TOOL_IDS'][role]
        need(identity(member(rel))==wanted and MEMBERS[rel]['mode']==0o500,'exact private0500 tool '+name)
        need(report['tool_copy_final_readback'][name]==MEMBERS[rel],'whole final tool snapshot')
    deps={}
    for name in ['ld.bfd','objdump']+list(c['LIBRARY_IDS']):
        raw=member('stack13/tools/'+name) if name in ('ld.bfd','objdump') else member(paths['library/'+name])
        e=ELF(raw);needed=[];soname=[]
        for sec in e.sections.values():
            if sec['row'][1]!=6:continue
            names=e.data(e.rows[sec['row'][6]]);need(sec['size']%16==0,'library dynamic stride')
            for at in range(0,sec['size'],16):
                tag,value=struct.unpack_from('<qQ',sec['data'],at)
                if tag==1:needed.append(e.string(names,value))
                if tag==14:soname.append(e.string(names,value))
        need(soname==([] if name in ('ld.bfd','objdump') else [name]),'exact original SONAME')
        deps[name]=needed
        need(dep['static_original_bytes'][name]['needed']==needed,'static dependency receipt')
    loader_checks={}
    for name,label in (('ld.bfd','ld-list'),('objdump','objdump-list')):
        todo=list(deps[name]);wanted=set()
        while todo:
            n=todo.pop()
            if n in wanted:continue
            need(n in c['LIBRARY_IDS'],'original transitive SONAME');wanted.add(n);todo.extend(deps[n])
        observed={};vdso=0
        for line in member('stack13/commands/'+label+'.stdout').decode('ascii').splitlines():
            line=line.strip()
            if not line:continue
            if re.fullmatch(r'linux-vdso\.so\.1 \(0x[0-9a-f]+\)',line):vdso+=1;continue
            m=re.fullmatch(r'(\S+) => (\S+) \(0x[0-9a-f]+\)',line)
            if m:
                n,where=m.groups()
                if n in ('/lib64/ld-linux-x86-64.so.2','/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'):n='ld-linux-x86-64.so.2'
            else:
                m=re.fullmatch(r'(\S+) \(0x[0-9a-f]+\)',line);need(m is not None,'loader row');n='ld-linux-x86-64.so.2';where=m[1]
            expected_path=plan['output']+'/tools/'+n if n=='ld-linux-x86-64.so.2' else plan['library_directory']+'/'+n
            need(n in wanted and n not in observed and where==expected_path,'exact live resolved private path');observed[n]=where
        need(vdso==1 and set(observed)==wanted,'complete live dependency closure')
        saved=dep['actual_loader_lists'][name]
        need(set(saved['resolved'])==wanted and saved['stdout']==identity(member('stack13/commands/'+label+'.stdout')) and saved['system_libraries_selected'] is False,'all loader receipt rows')
        for n,r in saved['resolved'].items():need(r['path']==observed[n] and triple(r)==c['LIBRARY_IDS'][n],'whole selected original library')
        loader_checks[name]=observed
    budget=report['whole_physical_budget_before_report']
    need(len(budget['inventory'])==budget['physical_files'] and sum(r['bytes'] for r in budget['inventory'].values())==budget['physical_bytes'] and budget['physical_bytes']+budget['pending_bytes']+budget['failure_reserve']==budget['total_with_pending']<=134217728 and budget['maximum_total_bytes']==134217728,'complete recorded budget arithmetic')
    checked=0;historical=[]
    for path,row in budget['inventory'].items():
        if path==python['path']:need(triple(row)==triple(python),'external Python budget');continue
        rel=saved_path(path);now=MEMBERS[rel]
        if row!=now:
            need(rel=='controller/link-stack13/stdout' and row=={'mode':420,**identity(b'')},'only pending parent stdout changes after child budget snapshot')
            need(jload(member(rel))['status']=='PASS','complete later parent stdout')
            historical.append({'path':path,'snapshot':row,'saved_final':now,'reason':'driver prints terminal summary only after its own final budget/report checkpoint'})
        else:need(identity(member(rel))==triple(row) and now['mode']==row['mode'],'budget full original '+path)
        checked+=1
    need(checked+1==budget['physical_files'],'complete budget file accounting')
    controller=jm('controller/report.json')
    need(controller['status']=='THREE_REVIEWED_PHASES_COMPLETED' and controller['source_commit']==CHECKPOINT and str(controller['workflow_run_id'])=='50244912714' and controller['provider_or_guest_entries']==0 and controller['all_fixed_source_bytes_unchanged'] is True,'whole original parent record')
    need([r['name'] for r in controller['phases']]==['prepare','compile-views3','link-stack13'],'three original phases')
    for phase in controller['phases']:
        need(phase['started'] is True and phase['exit_code']==0 and phase['uid']==phase['gid']==1000,'bounded original worker')
        rel='controller/'+phase['name']
        for stream in ('stdout','stderr'):need(identity(member(rel+'/'+stream))==triple(phase[stream]),'whole parent stream')
        need(jm(rel+'/record.json')==phase,'exact phase record')
    need(controller['actual_stack_plan']['plan']['identity']==identity(member('complete/preparation/actual-stack13-plan.json')),'parent exact plan')
    dynamic=controller['actual_stack_plan']['identity_observations']
    need(len(dynamic)==16 and all(row==plan['files'][role] for role,row in dynamic.items()),'only16 actual compile identities')
    template=member('complete/checkout/validation/vfs-eight-stack-observer-source-8180/input-plan.template.json')
    t=jload(template);need(identity(template)==triple(controller['actual_stack_plan']['template']),'fixed template identity')
    need(set(t)==set(plan) and all(t[k]==plan[k] for k in plan if k not in ('files','source_checkpoint')) and set(t['files'])==set(plan['files']),'complete template structure')
    for role,row in t['files'].items():
        if role in dynamic:need(row['path']==plan['files'][role]['path'] and row['mode']==plan['files'][role]['mode'] and all(row[k] is None for k in ('bytes','sha256','git_blob')),'only exact future triple filled')
        else:need(row==plan['files'][role],'all fixed plan bytes unchanged')
    CHECKS['provenance']={'commands':commands,'loader_paths':loader_checks,'ledger_entries':176,'whole_archived_ledger_inputs':175,'external_Python_identity_only':python,'recorded_budget':{k:v for k,v in budget.items() if k!='inventory'},'whole_budget_files_read':checked,'historical_snapshot_differences':historical,'parent_phases':[{k:r[k] for k in ('name','exit_code','elapsed_seconds','source')} for r in controller['phases']],'original_model_AST_nodes_checked':len(original['selected_nodes']),'dynamic_plan_triples':16}
def run(args):
    global STAGE
    STAGE='whole-original-custody';manifest=read_originals(args.zip,args.manifest)
    STAGE='174-plan-and-fixed-sources';plan,paths,c,saved_path=read_plan()
    report=jm('stack13/report.json');analysis=jm('stack13/analysis-report.json')
    STAGE='compile-qualification';replacements=compile_evidence(plan,paths,c)
    STAGE='99-object-typed-graph';rows,raws,objects,parent=graph_data(plan,paths,c,replacements,report)
    STAGE='whole-linked-image';image,binding=image_check(rows,raws,objects,report,c,parent)
    STAGE='full-disassembly';decoded=decode_check(image,report)
    STAGE='finite-saved-CFG-certificates';acceptance=saved_certificates(decoded,binding,report,analysis,jm(paths['policy']),c)
    STAGE='original-command-provenance';provenance(plan,paths,c,saved_path,report,analysis,manifest)
    STAGE='complete'
    review={'schema':'heptakernel.original99-eight-replacement-independent-review.v1','status':'PASS','blocking_findings':[],
        'original_report':identity(member('stack13/report.json')),'image':identity(member('stack13/analysis.elf')),
        'original_analysis_report':identity(member('stack13/analysis-report.json')),'original_export_manifest':MANIFEST_ID,
        'source_checkpoint':CHECKPOINT,'workflow_run_id':50244912714,'workflow_attempt':1,'method':identity(Path(__file__).read_bytes()),'checks':CHECKS,
        'scope':{'saved_component_image_and_finite_stack_certificates_only':True,'original_modules_imported_or_executed':False,
        'original_Analyzer_calls_by_reviewer':0,'compiler_linker_objdump_native_or_guest_calls_by_reviewer':0,
        'ordinary_instruction_renderings_trust_original_objdump':True,'independent_machine_value_semantics_proved':False,
        'new_boot101_image_qualified':False,'external_caller_suffix_qualified':False,'guest_prefix_execution_qualified':False,
        'full_runtime_stack_qualified':False,'interrupts_or_exceptions_qualified':False,'full_linux_acceptance':'HOLD'}}
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False);raw=serial(review);(args.output/'independent-review.json').write_bytes(raw)
    return {'status':'PASS','report':identity(raw),'roots':acceptance,'original_report':review['original_report'],'image':review['image'],'method':review['method']}
def main():
    p=argparse.ArgumentParser();p.add_argument('--zip',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    try:r=run(args);code=0
    except BaseException as error:
        r={'status':'FAIL','phase':STAGE,'error':type(error).__name__,'message':str(error),'traceback':traceback.format_exc(),'method':identity(Path(__file__).read_bytes()),'original_subject_calls':0}
        args.output.mkdir(mode=0o700,parents=True,exist_ok=True);(args.output/'failure.json').write_bytes(serial(r));code=1
    print(json.dumps(r,sort_keys=True));return code
if __name__=='__main__':raise SystemExit(main())
