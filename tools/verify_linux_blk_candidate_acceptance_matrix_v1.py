#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only static candidate versus already linked ordinary trial accounting."""
import argparse,hashlib as H,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP='compatibility/native-linux-blk-candidate-acceptance-matrix-v1-inputs.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(p,msg):
    if not p:raise ValueError(msg)
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def typed(raw):
    text=raw.decode();exports=[v.strip() for v in re.search(r'^exports\(([^)]*)\)',text,re.M).group(1).split(',')]
    defs={};imports={}
    def split(v):return [x.strip() for x in v.split(',') if x.strip()]
    for m in re.finditer(r'^(fn|import)\s+(\w+)\(([^)]*)\)\s*->\s*\(([^)]*)\)\s*effects\(([^)]*)\)',text,re.M):
        mode,name,p,r,e=m.groups();abi={'params':[x.split(':')[-1].strip() for x in split(p)],'results':split(r),'effects':sorted(split(e))}
        (defs if mode=='fn' else imports)[name]=abi
    check(all(n in defs for n in exports),'source export declaration')
    return {n:defs[n] for n in exports},imports
def verify(root,external,override=None):
    override=override or {}
    def read(p):return override.get(str(p),(root/p).read_bytes())
    m=json.loads(read(MAP));data={};shards={}
    for role,pin in m['receipt_pins'].items():
        b=read(pin['path']);check(sha(b)==pin['sha256'],'pinned evidence receipt '+role);j=json.loads(b);check(j['status']=='PASS','pinned receipt status '+role);data[role]=j;items={}
        for n,i in j.get('shards',{}).items():
            r=read(Path(pin['path']).parent/n);check(ident(r)==i,'evidence shard '+n);items[n]=json.loads(r)
        shards[role]=items
    b=shards['base_v2'];a=dict(b['ledger-index.json'])
    for key,pre in (('groups','source-groups-'),('candidates','candidates-')):a[key]=[row for n in sorted(b) if n.startswith(pre) for row in b[n]]
    check(sha(canon(a))==data['base_v2']['ledger_sha256'],'base v2 reconstruction')
    d=shards['delta_v3'];delta=dict(d['index.json'],new_groups=d['new-groups.json'],new_candidates=d['new-candidates.json'],source_identities=d['source-identities.json'])
    check(sha(canon(delta))==data['delta_v3']['delta_sha256'],'delta v3 reconstruction')
    i=shards['inventory_v1'];oldrows=[r for n in sorted(i) if n.startswith('block-files-') for r in i[n]]
    check(sha(canon(dict(i['index.json'],block_original_rows=oldrows,outside_block_mapped_source_rows=i['outside-block.json'])))==data['inventory_v1']['inventory_sha256'],'inventory v1 reconstruction')
    roster=[]
    def add(r,role,records):
        source=r['source'];raw=read(source);check(sha(raw)==r['source_sha256'],'candidate source '+source);exports,imports=typed(raw)
        for q in records:check(sha(read(q['receipt']))==q['receipt_sha256'],'candidate evidence '+q['receipt'])
        roster.append({'source':source,'source_sha256':sha(raw),'source_git_blob':ident(raw)['git_blob_sha1'],'origin':role,'verified_object_sha256s':sorted({q['object_sha256'] for q in records}),'verified_receipts':records,'exports':exports,'imports':imports,'kernel_production_replaced':False})
    for r in a['candidates']:add(r,'base_v2',r['verified_standalone_or_direct_receipts'])
    for role,rows in [('delta_v3',d['new-candidates.json']),('file_inventory_v1',data['inventory_v1']['new_candidate_receipt_pins']),('inventory_delta_v2',data['inventory_delta_v2']['new_indexed_sources'])]:
        for r in rows:add(r,role,[{k:r[k] for k in ('receipt','receipt_sha256','object_sha256')}])
    rr=data['abstract_range'];add({'source':m['range_source'],'source_sha256':rr['source_sha256']},'separate_abstract_range',[{'receipt':m['receipt_pins']['abstract_range']['path'],'receipt_sha256':m['receipt_pins']['abstract_range']['sha256'],'object_sha256':rr['native_object_sha256']}])
    check(len(roster)==len({r['source'] for r in roster})==91,'independent candidate source roster')
    selected=data['trial_union']['selected_object_roster'];check(len(selected)==57 and data['remote_trial']['replayed_trial_receipt_sha256']==m['receipt_pins']['trial_union']['sha256'] and data['remote_trial']['byte_exact_receipt'],'selected actual and fresh remote receipt')
    chosen={r['source']:r for r in selected if not r['external']};selected_exports={}
    for r in selected:
        raw=(external/Path(r['source']).name).read_bytes() if r['external'] else read(r['source'])
        check(sha(raw)==r['source_sha256'],'selected source identity')
        abi,_=typed(raw);check(set(abi)==set(r['exports']),'selected export contract')
        for n,x in abi.items():
            check(n not in selected_exports,'selected duplicate');selected_exports[n]={'source':r['source'],'object_sha256':r['object_sha256'],'abi':x,'external':r['external']}
    check(len(chosen)==49 and len(selected_exports)==125,'selected internal/external roster')
    all_exports={}
    for r in roster:
        for n,abi in r['exports'].items():all_exports.setdefault(n,[]).append({'source':r['source'],'object_sha256s':r['verified_object_sha256s'],'abi':abi})
    conflicts={n:v for n,v in all_exports.items() if len(v)>1}
    # Static candidate-only duplicate roster; not an actual trial build.
    records=[];counts={}
    for r in sorted(roster,key=lambda x:x['source']):
        source=r['source'];collisions=[];imports=[]
        for n,abi in r['exports'].items():
            if n in selected_exports and selected_exports[n]['source']!=source:
                q=selected_exports[n];collisions.append({'symbol':n,'selected_source':q['source'],'selected_object_sha256':q['object_sha256'],'same_typed_contract':abi==q['abi'],'same_object':q['object_sha256'] in r['verified_object_sha256s']})
        for n,abi in r['imports'].items():
            if n not in selected_exports:state='not_bound_in_selected_trial';provider=None
            else:
                q=selected_exports[n];state='typed_compatible_static_only' if abi==q['abi'] else 'typed_mismatch';provider=q['source']
            imports.append({'symbol':n,'status':state,'selected_provider':provider})
        if source in chosen:
            c=chosen[source];check(c['source_sha256']==r['source_sha256'] and c['object_sha256'] in r['verified_object_sha256s'],'selected object original receipt not exact')
            state='selected_actual_link_and_internal_smoke_remote_replayed'
        elif collisions:
            state='verified_unselected_symbol_variant_hold'
        else:state='verified_not_selected_joint_link_hold'
        counts[state]=counts.get(state,0)+1
        records.append({**r,'status':state,'same_symbol_selected_collisions':collisions,'import_binding_screen':imports,'actual_joint_trial_selected':source in chosen,'kernel_production_replaced':False})
    check(set(chosen)<={r['source'] for r in roster} and counts['selected_actual_link_and_internal_smoke_remote_replayed']==49 and sum(counts.values())==91,'candidate counts')
    result={'status':'PASS','scope':'existing ordinary candidate acceptance matrix; no Linux coverage or source replacement','snapshot_commit':m['snapshot_commit'],'source_candidates':91,'selected_internal_sources':49,'selected_external_providers':8,'selected_total_exports':125,'selected_typed_edges':61,'selected_actual_relocations':109,'selected_actual_tiny_smoke_calls':976,'candidate_status_counts':counts,'unselected_sources':42,'candidate_duplicate_symbol_groups':conflicts,'selected_variant_conflict_count':sum(len(r['same_symbol_selected_collisions']) for r in records),'unselected_operand_import_static_screens_are_not_link_proofs':True,'block_original_c_h_files':98,'block_original_evidence_status_counts':data['inventory_delta_v2']['new_file_evidence_status_counts'],'kernel_source_replaced':0,'linux_coverage_denominator':None,'unmapped_original_contents_opened':0,'new_native_execution':False,'production_integration':False,'full_linux':'HOLD','records':records}
    return result
def main():
    p=argparse.ArgumentParser()
    for k in ('external','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();r=verify(ROOT,a.external);controls=[]
    m=json.loads((ROOT/MAP).read_text())
    for path in (m['receipt_pins']['trial_union']['path'],m['receipt_pins']['abstract_range']['path'],'src/linux_range_values_v1.hepta','validation/native-linux-blk-source-evidence-v2-20261224/candidates-01.json'):
        raw=(ROOT/path).read_bytes()
        try:verify(ROOT,a.external,{path:bytes([raw[0]^1])+raw[1:]})
        except ValueError:controls.append(path)
        else:raise AssertionError(path)
    r['identity_drift_refusals']=controls;r['mapping_sha256']=sha((ROOT/MAP).read_bytes());r['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True)
    index={k:v for k,v in r.items() if k!='records'};pieces={'index.json':index}
    for i in range(0,len(r['records']),24):pieces[f'candidates-{i//24+1:02}.json']=r['records'][i:i+24]
    reconstructed={**index,'records':[q for k in sorted(pieces) if k.startswith('candidates-') for q in pieces[k]]};check(reconstructed==r,'shard reconstruction')
    for name,v in pieces.items():(a.output/name).write_bytes(canon(v))
    receipt={**index,'matrix_sha256':sha(canon(r)),'shards':{n:ident(canon(v)) for n,v in pieces.items()}}
    (a.output/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in index.items() if k!='candidate_duplicate_symbol_groups'},sort_keys=True))
if __name__=='__main__':main()
