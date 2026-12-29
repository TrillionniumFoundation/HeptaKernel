#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Applicability evidence for already verified ordinary candidates not selected."""
import argparse,hashlib as H,json,collections
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-unselected-candidate-evidence-delta-v1-inputs.json'
def sha(b):return H.sha256(b).hexdigest()
def check(p,msg):
    if not p:raise ValueError(msg)
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def build(root,override=None):
    override=override or {}
    def read(p):return override.get(str(p),(root/p).read_bytes())
    m=json.loads(LOCK.read_text());j={};shards={}
    for role,pin in m['receipt_pins'].items():
        raw=read(pin['path']);check(sha(raw)==pin['sha256'],'receipt pin '+role);v=json.loads(raw);check(v['status']=='PASS','receipt status');j[role]=v;s={}
        for n,q in v.get('shards',{}).items():
            b=read(Path(pin['path']).parent/n);check(sha(b)==q['sha256'] and len(b)==q['bytes'],'historical shard pin '+role+'/'+n);s[n]=json.loads(b)
        shards[role]=s
    a=shards['matrix'];rows=[v for n in sorted(a) if n.startswith('candidates-') for v in a[n]]
    check(sha(canon(dict(a['index.json'],records=rows)))==j['matrix']['matrix_sha256'],'matrix reconstruction')
    allrows={r['source']:r for r in rows};check(len(allrows)==91,'all candidate roster')
    additions={r['source'] for r in j['addition']['new_selected_source_rows']};selected={r['source'] for r in rows if r['actual_joint_trial_selected']}|additions
    check(len(selected)==52 and len(additions)==3 and j['addition']['selected_objects']==60,'selected exact small addition')
    unselected=set(allrows)-selected;check(len(unselected)==39,'unselected scope')
    base=shards['base_v2'];bc=[r for n in sorted(base) if n.startswith('candidates-') for r in base[n]]
    locks={r['source']:{v['lock'] for v in r['target_observation_groups']} for r in bc}
    for r in shards['delta_v3']['new-candidates.json']+j['inventory']['new_candidate_receipt_pins']:locks[r['source']]={r['source_lock']}
    for r in j['inventory_delta']['new_indexed_sources']:locks[r['source']]={v['path'] for v in r['source_locks']}
    locks['src/linux_range_values_v1.hepta']={'compatibility/native-linux-range-values-v1-source-lock.json'}
    check(set(locks)==set(allrows),'all exact indexed lock roles')
    sowners=collections.defaultdict(list)
    for source in sorted(selected):
        for p in locks[source]:sowners[p].append(source)
    # Compare only recorded actual historical object fields plus intersecting
    # transcript hashes, not suggestive names or coincidental target locks.
    old_by_obj={h:x for x in unselected for h in allrows[x]['verified_object_sha256s']};witness=collections.defaultdict(list);receipt_cache={}
    def receipt(rec):
        p=rec['receipt'];raw=read(p);check(sha(raw)==rec['receipt_sha256'],'candidate receipt identity '+p)
        if p not in receipt_cache:receipt_cache[p]=json.loads(raw)
        return receipt_cache[p]
    def transcripts(v):return {x for k,x in v.items() if 'transcript' in k and isinstance(x,str) and len(x)==64}
    keymap={'historical_stat_object_sha256':'stat_caller_object_sha256','historical_iolatency_object_sha256':'iolatency_caller_object_sha256','historical_caller_object_sha256':'caller_object_sha256'}
    for source in sorted(selected):
        row=allrows[source]
        for rec in row['verified_receipts']:
            data=receipt(rec)
            for k,h in data.items():
                if 'historical' not in k or not k.endswith('object_sha256') or not isinstance(h,str) or h not in old_by_obj:continue
                if k in keymap:actual=data.get(keymap[k])
                elif k=='historical_object_sha256':actual=next((data[k] for k in ('optional_object_sha256','caller_object_sha256','native_object_sha256') if k in data),None)
                else:continue
                if actual!=rec['object_sha256']:continue
                old=old_by_obj[h]
                for oldrec in allrows[old]['verified_receipts']:
                    if oldrec['object_sha256']!=h:continue
                    same=sorted(transcripts(data)&transcripts(receipt(oldrec)))
                    if same:witness[old].append({'historical_object_sha256':h,'historical_source':old,'historical_receipt':oldrec['receipt'],'selected_source':source,'selected_object_sha256':actual,'selected_receipt':rec['receipt'],'explicit_historical_object_field':k,'exact_shared_transcript_sha256':same})
    results=[];counts=collections.Counter()
    for source in sorted(unselected):
        row=allrows[source];overlap={p:sowners[p] for p in sorted(locks[source]) if p in sowners}
        exact=witness[source]
        if row['same_symbol_selected_collisions']:
            state='unselected_same_symbol_variant_exact_historical_scope_hold';check(exact,'known variant should have exact historical object/transcript')
        elif exact:state='unselected_explicit_historical_object_transcript_match_hold'
        elif overlap:state='unselected_shared_observation_lock_only_hold'
        else:state='unselected_independent_lock_not_in_selected_trial_hold'
        counts[state]+=1
        for rec in row['verified_receipts']:receipt(rec)
        results.append({'source':source,'source_sha256':row['source_sha256'],'verified_object_sha256s':row['verified_object_sha256s'],'independent_receipts':row['verified_receipts'],'original_observation_locks':sorted(locks[source]),'selected_shared_lock_sources':overlap,'exact_historical_object_transcript_witnesses':exact,'same_symbol_variant_conflicts':row['same_symbol_selected_collisions'],'selected_joint_trial':False,'evidence_class':state,'historical_source_retained':True,'production_replaced':False,'future_applicability_or_eligibility_inferred':False})
    return {'status':'PASS','scope':'evidence distinction for 39 unselected ordinary candidates only; not migration eligibility','selected_graph_commit':m['selected_graph_commit'],'base_matrix_sha256':j['matrix']['matrix_sha256'],'candidate_sources':91,'selected_internal_sources':52,'unselected_sources':39,'evidence_classes':dict(counts),'shared_original_lock_count':sum(bool(x['selected_shared_lock_sources']) for x in results),'exact_historical_object_transcript_match_count':sum(bool(x['exact_historical_object_transcript_witnesses']) for x in results),'unselected_rows':results,'historical_sources_removed':0,'new_native_execution':False,'unmapped_original_source_contents_opened':0,'kernel_source_replaced':0,'production_integration':False,'full_linux':'HOLD'}
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=build(ROOT);m=json.loads(LOCK.read_text());controls=[]
    for name in ('matrix','addition','inventory_delta'):
        p=m['receipt_pins'][name]['path'];raw=(ROOT/p).read_bytes()
        try:build(ROOT,{p:bytes([raw[0]^1])+raw[1:]})
        except ValueError:controls.append(name)
        else:raise AssertionError(name)
    out['identity_drift_refusals']=controls;out['input_manifest_sha256']=sha(LOCK.read_bytes());out['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True)
    index={k:v for k,v in out.items() if k!='unselected_rows'};pieces={'index.json':index}
    for i in range(0,len(out['unselected_rows']),15):pieces[f'rows-{i//15+1:02}.json']=out['unselected_rows'][i:i+15]
    check({**index,'unselected_rows':[v for n in sorted(pieces) if n.startswith('rows-') for v in pieces[n]]}==out,'shard reconstruction')
    for n,v in pieces.items():(a.output/n).write_bytes(canon(v))
    receipt={**index,'matrix_delta_sha256':sha(canon(out)),'shards':{n:{'bytes':len(canon(v)),'sha256':sha(canon(v))} for n,v in pieces.items()}}
    (a.output/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(index,sort_keys=True))
if __name__=='__main__':main()
