#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact public block source-file inventory and copied-candidate observation gaps."""
import argparse,hashlib as H,json,subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP='compatibility/native-linux-blk-original-file-inventory-v1-map.json'
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def check(ok,why):
    if not ok:raise ValueError(why)
def git_tree(git,commit,*args):
    raw=S.run(['git','-C',str(git),'ls-tree','-r','-z',commit,'--',*args],check=True,capture_output=True).stdout
    result={}
    for row in raw.split(b'\0'):
        if not row:continue
        meta,path=row.split(b'\t',1);mode,kind,blob=meta.decode().split()
        result[path.decode()]={'mode':mode,'kind':kind,'git_blob_sha1':blob}
    return result
def build(root,orig,git,overrides=None,tree_drift=None):
    overrides=overrides or {}
    def read(p):
        p=str(p);return overrides[p] if p in overrides else (root/p).read_bytes()
    def original(name):
        p='original/'+name;return overrides[p] if p in overrides else (orig/name).read_bytes()
    mp=read(MAP);mapping=json.loads(mp);commit=mapping['linux_commit']
    def receipt(path,expected):
        raw=read(path);check(sha(raw)==expected,'receipt identity '+path);r=json.loads(raw);parts={}
        for name,pin in r['shards'].items():
            s=read(Path(path).parent/name);check(ident(s)==pin,'shard identity '+name);parts[name]=json.loads(s)
        return r,parts
    b,bp=receipt(mapping['base_v2_receipt'],mapping['base_v2_receipt_sha256'])
    base=dict(bp['ledger-index.json'])
    for key,pre in (('groups','source-groups-'),('candidates','candidates-')):
        base[key]=[row for n in sorted(bp) if n.startswith(pre) for row in bp[n]]
    check(sha(canon(base))==b['ledger_sha256'],'base reconstruction')
    d,dp=receipt(mapping['delta_v3_receipt'],mapping['delta_v3_receipt_sha256'])
    delta=dict(dp['index.json'],new_groups=dp['new-groups.json'],new_candidates=dp['new-candidates.json'],source_identities=dp['source-identities.json'])
    check(sha(canon(delta))==d['delta_sha256'] and delta['base_v2_ledger_sha256']==b['ledger_sha256'],'delta reconstruction')
    check(base['pinned_linux_commit']==delta['pinned_linux_commit']==commit,'pin identity')
    check(base['candidate_source_count']==63 and delta['total_indexed_candidate_sources']==72,'candidate base count')
    identities=dict(delta['source_identities']);groups=base['groups']+delta['new_groups'];oldgroup={g['lock']:g for g in groups};known={c['source'] for c in base['candidates']}|{c['source'] for c in delta['new_candidates']}
    latest=[]
    for path,g in mapping['new_groups'].items():
        raw=read(path);check(sha(raw)==g['lock_sha256'],'new lock identity '+path);j=json.loads(raw);check(path not in oldgroup and j['linux_commit']==commit,'new lock roster');data={}
        for p,pin in j['upstream'].items():
            name=j.get('source_basenames',{}).get(p,Path(p).name);entry={'basename':name,**pin};check(p not in identities or identities[p]==entry,'source identity '+p);identities[p]=entry
            v=original(name);check(ident(v)==pin,'new original '+p);data[p]=v
        fi=j['fixture'];raw=read(fi['path']);check(ident(raw)=={k:v for k,v in fi.items() if k!='path'},'new fixture identity');snippets=[];spans=[]
        for i,(p,start,end,inc) in enumerate(j['extraction_rules']):
            v=data[p];lo=v.index(start.encode());hi=v.index(end.encode(),lo);hi+=len(end.encode()) if inc else 0;s=v[lo:hi];snippets.append(s)
            spans.append({'source':p,'start_byte':lo,'end_byte_exclusive':hi,'span_sha256':sha(s),'role':g['span_roles'].get(str(i),'oracle_support')})
        check(b'\n\n'.join(snippets)+b'\n'==raw,'new fixture reconstruction')
        latest.append({'lock':path,'lock_sha256':g['lock_sha256'],'spans':spans})
    groupnames=set(oldgroup)|{x['lock'] for x in latest}
    for e in mapping['new_candidates']:
        check(e['source'] not in known and e['source_lock'] in groupnames,'new candidate mapping')
        src=read(e['source']);rraw=read(e['receipt']);check(sha(src)==e['source_sha256'] and sha(rraw)==e['receipt_sha256'],'new candidate evidence')
        r=json.loads(rraw);pre=e['receipt_prefix'];key=pre+'object_sha256' if pre else 'native_object_sha256'
        check(r['status']=='PASS' and r[pre+'source_sha256']==e['source_sha256'] and r[key]==e['object_sha256'] and not r['production_integration'],'new candidate receipt')
        known.add(e['source'])
    check(len(known)==79 and len(identities)==64,'current indexed roster')
    # Only metadata for all other block files: never open unmapped blobs.
    actual=git_tree(git,commit,*sorted(identities))
    if tree_drift is not None:
        p=sorted(actual)[0];actual[p]={**actual[p],'git_blob_sha1':tree_drift}
    check(set(actual)==set(identities) and all(v['git_blob_sha1']==actual[p]['git_blob_sha1'] for p,v in identities.items()),'all mapped original Git-tree paths')
    block_raw=git_tree(git,commit,'block/')
    tree={p:v for p,v in block_raw.items() if p.endswith(('.c','.h')) and v['kind']=='blob'}
    check(tree and all(p.startswith('block/') for p in tree),'block tree')
    records={}
    for group in groups+latest:
        for s in group['spans']:
            p=s['source'];check(p in identities,'observation source identity')
            key=(s['start_byte'],s['end_byte_exclusive'],s['span_sha256']);r=records.setdefault(p,{'roles':{},'locks':set(),'distinct_locations':set()})
            r['roles'][s['role']]=r['roles'].get(s['role'],0)+1;r['locks'].add(group['lock']);r['distinct_locations'].add(key)
    def record(path,identity):
        r=records.get(path,{'roles':{},'locks':set(),'distinct_locations':set()});target={k:v for k,v in r['roles'].items() if k!='oracle_support'}
        if not r['roles']:state='no_indexed_copied_observation_or_support'
        elif not target:state='oracle_support_only'
        elif set(target)=={'partial_expression_only'}:state='partial_expression_observation_only'
        else:state='copied_observation_not_source_replacement'
        return {'path':path,'git_blob_sha1':identity['git_blob_sha1'],'file_status':state,'evidence_role_occurrences':r['roles'],'distinct_extracted_locations':len(r['distinct_locations']),'source_locks':sorted(r['locks']),'kernel_source_replaced':False}
    rows=[record(p,tree[p]) for p in sorted(tree)]
    outside=[record(p,identities[p]) for p in sorted(records) if not p.startswith('block/')]
    kinds={}
    for row in rows:kinds[row['file_status']]=kinds.get(row['file_status'],0)+1
    check(sum(kinds.values())==len(tree),'file roster accounting')
    # No claim about any original functionality or readiness follows from a path classification.
    return {'status':'PASS','scope':'file-level exact original block source evidence inventory; not code coverage or migration completeness','snapshot_commit':mapping['snapshot_commit'],'linux_commit':commit,'original_block_tree_all_blob_paths':sum(v['kind']=='blob' for v in block_raw.values()),'original_block_c_h_files':len(tree),'original_block_c_files':sum(p.endswith('.c') for p in tree),'original_block_h_files':sum(p.endswith('.h') for p in tree),'other_original_block_paths_not_counted':len(block_raw)-len(tree),'candidate_source_files_indexed':len(known),'all_original_mapped_git_paths_verified':len(identities),'file_evidence_status_counts':kinds,'kernel_original_files_replaced':0,'production_integration':False,'linux_coverage_denominator':None,'unmapped_is_not_migration_eligibility':True,'unmapped_original_contents_opened':0,'base_v2_ledger_sha256':b['ledger_sha256'],'delta_v3_sha256':d['delta_sha256'],'new_candidate_receipt_pins':mapping['new_candidates'],'new_source_lock_pins':mapping['new_groups'],'block_original_rows':rows,'outside_block_mapped_source_rows':outside,'mapping_sha256':sha(mp)}
def main():
    p=argparse.ArgumentParser()
    for k in ('original','linux-git','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();base=build(ROOT,a.original,a.linux_git)
    choices=[('base-shard','validation/native-linux-blk-source-evidence-v2-20261224/candidates-01.json'),('delta-shard','validation/native-linux-blk-source-evidence-delta-v3-20261224/new-groups.json'),('new-lock',sorted(base['new_source_lock_pins'])[0]),('candidate-receipt',base['new_candidate_receipt_pins'][0]['receipt'])]
    controls=[]
    for label,path in choices:
        raw=(ROOT/path).read_bytes()
        try:build(ROOT,a.original,a.linux_git,{path:bytes([raw[0]^1])+raw[1:]})
        except ValueError:controls.append(label)
        else:raise AssertionError(label)
    try:build(ROOT,a.original,a.linux_git,tree_drift='0'*40)
    except ValueError as e:check(str(e)=='all mapped original Git-tree paths','tree drift refusal');controls.append('original-path-blob-drift')
    else:raise AssertionError('tree drift')
    base['negative_controls']=controls;base['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True)
    index={k:v for k,v in base.items() if k not in ('block_original_rows','outside_block_mapped_source_rows')};rows=base['block_original_rows'];pieces={'index.json':index,'outside-block.json':base['outside_block_mapped_source_rows']}
    for off in range(0,len(rows),35):pieces[f'block-files-{off//35+1:02}.json']=rows[off:off+35]
    reconstructed=dict(index,block_original_rows=[row for n in sorted(pieces) if n.startswith('block-files-') for row in pieces[n]],outside_block_mapped_source_rows=pieces['outside-block.json']);check(reconstructed==base,'inventory shard reconstruction')
    for name,v in pieces.items():(a.output/name).write_bytes(canon(v))
    receipt={**index,'inventory_sha256':sha(canon(base)),'shards':{name:ident(canon(v)) for name,v in pieces.items()}}
    (a.output/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in receipt.items() if k not in ('shards','new_candidate_receipt_pins','new_source_lock_pins')},sort_keys=True))
if __name__=='__main__':main()
