#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small evidence-only delta. No native rebuild, no kernel coverage claim."""
import argparse,hashlib as H,json,re,subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAP=Path('compatibility/native-linux-blk-source-evidence-delta-v3.json')
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def check(ok,why):
    if not ok:raise ValueError(why)
def build(root,orig,git,changes=None):
    changes=changes or {}
    def read(path):
        path=str(path)
        return changes[path] if path in changes else (root/path).read_bytes()
    def original(name):
        key='original/'+name
        return changes[key] if key in changes else (orig/name).read_bytes()
    raw=read(MAP);mapping=json.loads(raw)
    basepath=Path(mapping['base_v2_receipt']);basebytes=read(basepath)
    check(sha(basebytes)==mapping['base_v2_receipt_sha256'],'base receipt')
    base=json.loads(basebytes);check(base['ledger_sha256']==mapping['base_v2_ledger_sha256'],'base ledger pin')
    parts={}
    for name,pin in base['shards'].items():
        data=read(basepath.parent/name);check(ident(data)==pin,'base shard '+name);parts[name]=json.loads(data)
    baseledger=dict(parts['ledger-index.json'])
    for name,prefix in (('groups','source-groups-'),('candidates','candidates-')):
        baseledger[name]=[row for f in sorted(parts) if f.startswith(prefix) for row in parts[f]]
    check(sha(canonical(baseledger))==base['ledger_sha256'],'base reconstructed')
    check(baseledger['source_lock_count']==46 and baseledger['candidate_source_count']==63,'base roster')
    oldgroups={x['lock']:x for x in baseledger['groups']}
    oldcandidates={x['source']:x for x in baseledger['candidates']}
    identities=dict(baseledger['source_identities']);newgroups=[];historical=[];newspans=[]
    for lock,entry in mapping['groups'].items():
        lockraw=read(lock);check(sha(lockraw)==entry['lock_sha256'],'lock identity '+lock)
        j=json.loads(lockraw);check(j['linux_commit']==mapping['linux_commit'],'source commit')
        if entry['historical']:
            check(oldgroups[lock]['lock_sha256']==sha(lockraw),'historical original lock drift')
            historical.append({'lock':lock,'lock_sha256':sha(lockraw),'reused_known_observation_spans':True})
            continue
        check(lock not in oldgroups,'duplicate new group');local={}
        for path,pin in j['upstream'].items():
            basename=j.get('source_basenames',{}).get(path,Path(path).name);row={'basename':basename,**pin};check(path not in identities or row==identities[path],'source identity conflict '+path)
            identities[path]=row;data=original(basename);check(ident(data)==pin,'original path '+path);local[path]=data
        fixture=j['fixture'];f=read(fixture['path']);check(ident(f)=={k:v for k,v in fixture.items() if k!='path'},'fixture hash')
        snippets=[];spans=[]
        for i,(path,start,end,inc) in enumerate(j['extraction_rules']):
            data=local[path];a=data.index(start.encode());z=data.index(end.encode(),a);z+=len(end.encode()) if inc else 0;span=data[a:z];snippets.append(span)
            role=entry['new_span_roles'].get(str(i),'oracle_support')
            s={'source':path,'start_byte':a,'end_byte_exclusive':z,'start_line':data.count(b'\n',0,a)+1,'end_line':data.count(b'\n',0,z-1)+1,'span_sha256':sha(span),'role':role,'signature':start}
            spans.append(s);newspans.append(s)
        check(b'\n\n'.join(snippets)+b'\n'==f,'fixture reconstruction')
        newgroups.append({'lock':lock,'lock_sha256':sha(lockraw),'fixture':fixture,'upstream_paths':sorted(local),'spans':spans})
    # Verify real original Git-tree paths, not just flattened local aliases.
    for path,row in identities.items():
        check(ident(original(row['basename']))=={k:v for k,v in row.items() if k!='basename'},'original full identity '+path)
    commit=mapping['linux_commit'];out=S.run(['git','-C',str(git),'ls-tree',commit,'--',*sorted(identities)],check=True,capture_output=True,text=True)
    actual={line.split('\t',1)[1]:line.split('\t',1)[0].split()[2] for line in out.stdout.splitlines()}
    check(actual=={p:row['git_blob_sha1'] for p,row in identities.items()},'exact original Git-tree path identity')
    candidates=[]
    for e in mapping['entries']:
        path=e['source'];check(path not in oldcandidates,'duplicate candidate')
        source=read(path);check(sha(source)==e['source_sha256'],'candidate source')
        receipt=read(e['receipt']);check(sha(receipt)==e['receipt_sha256'],'candidate receipt')
        r=json.loads(receipt);pre=e['receipt_prefix'];objkey=pre+'object_sha256' if pre else 'native_object_sha256'
        check(r['status']=='PASS' and r[pre+'source_sha256']==e['source_sha256'] and r[objkey]==e['object_sha256'],'candidate source/object receipt')
        check(not r['production_integration'] and r['live_block_devices_accessed']==0,'candidate copied scope')
        external={}
        for k,val in r.items():
            if not k.endswith('_repository_commit'):continue
            pref=k[:-len('_repository_commit')]
            external[pref]={'commit':val,'blob':r[pref+'_git_blob'],'source_sha256':r[pref+'_source_sha256'],'object_sha256':r[pref+'_object_sha256']}
        exports=re.search(rb'^exports\(([^)]+)\)',source,re.M).group(1).decode().split(',')
        imports=re.findall(rb'^import (\w+)\(',source,re.M)
        candidates.append({**e,'exports':exports,'declared_imports':[x.decode() for x in imports],'per_candidate_external_provider_identities':external,'per_candidate_direct_relocations':r.get('direct_relocations',0),'kernel_source_replaced':False,'production_integration':False})
    # This is a separately qualified subset, not a union with old v9.
    extpath=mapping['separate_v10_extension_receipt'];ext=read(extpath);check(sha(ext)==mapping['separate_v10_extension_receipt_sha256'],'v10 receipt')
    extlockpath=mapping['separate_v10_extension_lock'];extlock=read(extlockpath);check(sha(extlock)==mapping['separate_v10_extension_lock_sha256'],'v10 lock')
    er=json.loads(ext);el=json.loads(extlock);entries=el['entries'];check(er['lock_sha256']==sha(extlock) and er['status']=='PASS','v10 receipt lock')
    extinternal=[x for x in entries if 'external_provider' not in x];external=[x for x in entries if 'external_provider' in x]
    check((len(entries),len(extinternal),len(external),sum(len(x['exports']) for x in entries),sum(sum(x['imports'].values()) for x in entries))==(14,8,6,52,15),'extension exact roster')
    newby={e['source']:e for e in candidates}
    for e in extinternal:
        if e['source'] in newby:
            v=newby[e['source']];check(v['source_sha256']==e['source_sha256'] and v['object_sha256']==e['object_sha256'],'v10 delta internal identity')
        else:
            v=oldcandidates[e['source']];check(v['source_sha256']==e['source_sha256'] and any(o['object_sha256']==e['object_sha256'] for o in v['verified_standalone_or_direct_receipts']),'v10 prior internal identity')
    check(er['exact_objects']==14 and er['exact_exports']==52 and er['actual_direct_relocations']==15,'v10 actual receipt')
    check(len(candidates)==9 and len(newgroups)==5 and len(historical)==3 and len(identities)==56,'delta roster')
    distinct=lambda spans:{(x['source'],x['start_byte'],x['end_byte_exclusive']) for x in spans}
    base_spans=[x for g in baseledger['groups'] for x in g['spans']]
    # Distinct source locations only. Expression snippets never imply a complete function.
    rolecounts={}
    for x in newspans:rolecounts[x['role']]=rolecounts.get(x['role'],0)+1
    ext_summary={'separate_subset_only':True,'receipt':extpath,'receipt_sha256':sha(ext),'lock_sha256':sha(extlock),'actual_objects':14,'actual_internal_objects':8,'actual_external_objects':6,'exports':52,'actual_relocations':15,'actual_buffer_calls':er['actual_linked_buffer_calls'],'outside_v9_union_not_claimed':True,'internal_source_identities':[x['source'] for x in extinternal],'external_objects':external}
    return {'status':'PASS','scope':'deterministic evidence-only delta, not Linux coverage or source replacement','snapshot_commit':mapping['snapshot_commit'],'pinned_linux_commit':commit,'base_v2_ledger_sha256':base['ledger_sha256'],'base_v2_receipt_sha256':sha(basebytes),'base_v2_candidate_sources':63,'base_v2_source_locks':46,'base_v2_fixtures':47,'new_candidate_sources':9,'total_indexed_candidate_sources':72,'new_source_locks':5,'total_source_locks':51,'total_fixtures':52,'new_extraction_occurrences':len(newspans),'new_extraction_roles':rolecounts,'total_distinct_extracted_source_locations':len(distinct(base_spans+newspans)),'full_upstream_path_blob_identities':56,'actual_git_tree_paths_verified':len(actual),'source_identities':identities,'historical_group_reuses':historical,'new_groups':newgroups,'new_candidates':candidates,'separate_v10_extension':ext_summary,'base_v9_closure_unchanged':True,'kernel_source_replaced':False,'production_integration':False,'linux_coverage_denominator':None,'mapping_sha256':sha(raw)}
def main():
    p=argparse.ArgumentParser()
    for k in ('original','linux-git','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();base=build(ROOT,a.original,a.linux_git)
    controls=[]
    # Real verifier refusals using in-memory single-byte drift, not modified files.
    chosen=[('base-shard','validation/native-linux-blk-source-evidence-v2-20261224/candidates-01.json'),
      ('upstream','original/ctype.c'),('fixture',base['new_groups'][0]['fixture']['path']),('candidate-source',base['new_candidates'][0]['source']),('candidate-receipt',base['new_candidates'][0]['receipt']),('extension-lock','compatibility/native-linux-blk-provider-extension-v10.json')]
    for label,key in chosen:
        path=a.original/key.removeprefix('original/') if key.startswith('original/') else ROOT/key;raw=path.read_bytes();mut=bytes([raw[0]^1])+raw[1:]
        try:build(ROOT,a.original,a.linux_git,{key:mut})
        except ValueError:controls.append(label)
        else:raise AssertionError(label)
    base['negative_controls']=controls;base['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True)
    pieces={'index.json':{k:v for k,v in base.items() if k not in ('new_groups','new_candidates','source_identities')},'new-groups.json':base['new_groups'],'new-candidates.json':base['new_candidates'],'source-identities.json':base['source_identities']}
    check(dict(pieces['index.json'],new_groups=pieces['new-groups.json'],new_candidates=pieces['new-candidates.json'],source_identities=pieces['source-identities.json'])==base,'reconstruction')
    for name,obj in pieces.items():(a.output/name).write_bytes(canonical(obj))
    receipt={**pieces['index.json'],'delta_sha256':sha(canonical(base)),'shards':{name:ident(canonical(obj)) for name,obj in pieces.items()}}
    (a.output/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in receipt.items() if k not in ('separate_v10_extension','shards','historical_group_reuses')},sort_keys=True))
if __name__=='__main__':main()
