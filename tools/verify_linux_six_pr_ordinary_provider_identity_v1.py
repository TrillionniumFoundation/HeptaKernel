#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static identity scan of explicitly sampled ordinary provider manifests only."""
import argparse,hashlib as H,json,collections
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-six-pr-ordinary-provider-identity-v1-inputs.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(p,msg):
    if not p:raise ValueError(msg)
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def build(stage,overrides=None):
    m=json.loads(LOCK.read_text());overrides=overrides or {};data={}
    for p in m['inputs']:
        key=(p['pr'],p['path']);raw=overrides.get(key,(stage/str(key[0])/key[1]).read_bytes());check(ident(raw)=={q:p[q] for q in ('bytes','sha256','git_blob')},'sample identity '+str(key));data[key]=json.loads(raw)
    check(len(data)==74 and {k[0] for k in data}=={434,438,439,440,441,442},'sample six lane roster')
    records={};graphs=[];actual_edges=[];static_edges=[]
    def row(pr,obj,source,labels,exports,evidence,status,selected=True,abi=None):
        check(isinstance(obj,str) and len(obj)==64 and (source is None or len(source)==64),'source/object identity')
        k=(pr,obj);r=records.setdefault(k,{'pr':pr,'object_sha256':obj,'source_sha256':source,'module_labels':set(),'exports':set(),'evidence_paths':set(),'evidence_levels':set(),'selected_in_sample':False,'typed_abi_records':{}})
        if source is not None:
            check(r['source_sha256'] in (None,source),'same object differing source within sample');r['source_sha256']=source
        r['module_labels'].update(labels);r['exports'].update(exports);r['evidence_paths'].add(evidence);r['evidence_levels'].add(status);r['selected_in_sample']|=selected
        if abi:
            for n,a in abi.items():
                check(n not in r['typed_abi_records'] or r['typed_abi_records'][n]==a,'same object typed ABI drift');r['typed_abi_records'][n]=a
    def g(pr,path,level,objs,edges=None,detail=None):
        graphs.append({'pr':pr,'evidence':path,'level':level,'object_sha256s':sorted(set(objs)),'recorded_import_relocations':edges,'detail':detail})
    def js(pr,path):return data[(pr,path)]
    # #442 exact combined ordinary math closure.
    mp='validation/native-linux-math-closure-v11-20261224/receipt.json';math=js(442,mp);s=math['sources']
    check(len(s)==76 and math['exports']==182 and math['typed_edge_count']==208 and math['actual_plt32_sites']==457 and len(math['links'])==2,'math actual roster')
    for n,r in s.items():row(442,r['object_sha256'],r['sha256'],[n],r['exports'],mp,'actual_local_combined_elf')
    for e in math['typed_edges']:actual_edges.append({'pr':442,'evidence':mp,'caller_object':s[e['caller']]['object_sha256'],'provider_object':s[e['provider']]['object_sha256'],'symbol':e['symbol'],'signature':e['signature']})
    g(442,mp,'actual_local_combined_elf',[r['object_sha256'] for r in s.values()],457,{'exports':182,'typed_edges':208})
    # #438 current static selected roster versus the independently actual older 77-object graph.
    lp='compatibility/native-linux-ordinary-post-v8-coverage-v7.json';l6='compatibility/native-linux-ordinary-post-v8-coverage-v6.json';lr='validation/native-linux-ordinary-post-v8-link-smoke-v4-20261224/report.json';new=js(438,lp);old=js(438,l6);report=js(438,lr)
    check(len(new['selected_modules'])==86 and new['unique_symbols']==309 and len(old['selected_modules'])==77 and report['graph']['unique_exports']==255 and report['graph']['native_import_relocations']==166,'lib roster')
    check(report['inventory_sha256']==next(x['sha256'] for x in m['inputs'] if (x['pr'],x['path'])==(438,l6)),'lib actual manifest pin')
    def libgraph(path,rows,level,selected,actual):
        owners={n:r['object_sha256'] for r in rows for n in r['exports']};check(len(owners)==sum(len(r['exports']) for r in rows),'lib variant duplicate in selected graph')
        for r in rows:
            obj=r['object_sha256'];row(438,obj,r['source_sha256'],[r['module']],r['exports'],path,level,selected)
            for n,c in collections.Counter(r['recorded_relocations']).items():
                check(n in owners,'lib static recorded dependency')
                (actual_edges if actual else static_edges).append({'pr':438,'evidence':path,'caller_object':obj,'provider_object':owners[n],'symbol':n,'recorded_relocations':c})
        return list({r['object_sha256'] for r in rows})
    g(438,lp,'static_selected_roster',libgraph(lp,new['selected_modules'],'static_current_selected',True,False),new['recorded_relocations'],{'exports':309})
    g(438,lr,'actual_local_prior_smoke',libgraph(l6,old['selected_modules'],'actual_local_prior_smoke',False,True),166,{'exports':255,'inventory':l6})
    altpath='compatibility/native-linux-unaligned-le64-unrolled-v2.json';alt=js(438,altpath);aa=alt['selected_modules'][0];ab=alt['historical_mutually_exclusive']
    check(aa['exports']==ab['exports'] and len(aa['exports'])==20,'alternate fixed-width roster')
    row(438,aa['object_sha256'],aa['source_sha256'],[aa['module']],aa['exports'],altpath,'independently_verified_unselected_same_abi_alternative',False)
    variant={'objects':sorted([aa['object_sha256'],ab['object_sha256']]),'exports':sorted(aa['exports']),'contract':'explicit recorded mutually exclusive same twenty ABI variant; choose exactly one','evidence':altpath}
    # #440 exact trial plus three tiny independently selected scalar additions.
    bp='validation/native-linux-blk-provider-union-v9-v11-plus-v1-20261224/receipt.json';ba='validation/native-linux-blk-selected-safe-scalar-addition-v1-20261224/receipt.json';br='validation/native-linux-blk-remote-union-v9-v11-plus-v1-20261224/receipt.json';be='validation/native-linux-blk-selected-union-external-smoke-v1-20261224/receipt.json'
    blk=js(440,bp);addition=js(440,ba);replay=js(440,br);external=js(440,be)
    check(blk['exact_selected_objects']==57 and len(blk['typed_edges'])==61 and blk['actual_relocations']==109 and addition['selected_objects']==60 and addition['selected_exports']==131 and replay['byte_exact_receipt'] and external['every_external_export_directly_smoked'],'block actual receipts')
    trial_pin=next(x['sha256'] for x in m['inputs'] if (x['pr'],x['path'])==(440,bp))
    check(replay['replayed_trial_receipt_sha256']==trial_pin and addition['historical_trial_receipt_sha256']==trial_pin and external['historical_trial_receipt_sha256']==trial_pin,'block exact shared graph anchor')
    for r in blk['selected_object_roster']:row(440,r['object_sha256'],r['source_sha256'],[r['source']],r['exports'],bp,'actual_local_trial_and_remote_replay')
    for r in addition['new_selected_source_rows']:row(440,r['object_sha256'],r['source_sha256'],[r['source']],r['exports'],ba,'actual_local_scalar_addition')
    for e in blk['typed_edges']:actual_edges.append({'pr':440,'evidence':bp,'caller_object':e['caller_sha256'],'provider_object':e['provider_sha256'],'symbol':e['symbol'],'signature':{'parameters':e['parameters'],'results':e['results'],'effects':e['effects']},'recorded_relocations':e['relocations']})
    g(440,bp,'actual_local_trial_remote_replayed',[r['object_sha256'] for r in blk['selected_object_roster']],109,{'exports':125})
    g(440,ba,'actual_local_scalar_addition',[r['object_sha256'] for r in blk['selected_object_roster']+addition['new_selected_source_rows']],109,{'exports':131,'new_entries':6})
    # #434 explicit approved ordinary receipts only, not broad mixed-evidence ledger.
    for (pr,path),j in sorted(data.items()):
        if pr!=434:continue
        if path.endswith('/summary.json'):
            b=j['build'];ex=list(b['stack']['exports']);row(434,b['object']['sha256'],j['source']['sha256'],['linux_bit_scan_v1'],ex,path,'actual_standalone_ordinary')
            g(434,path,'actual_standalone_ordinary',[b['object']['sha256']],0,{'exports':len(ex)});continue
        graph=j['typed_graph'];adm=graph['admitted_object_sha256'];abi=j['typed_abi'];groups=abi if isinstance(abi[0],list) else [abi]
        o=j.get('source_objects') or {'standalone':j['source_object']};byobj={v['object']['sha256']:(role,v['source']['sha256']) for role,v in o.items()}
        check(graph['code']==0 and len(adm)==len(groups) and all(x in byobj for x in adm),'ordinary p1 typed admission mapping')
        own={};local=[]
        for h,records_abi in zip(adm,groups):
            role,src=byobj[h];ex={a['name']:{'parameters':a['parameters'],'result':a['result'],'effects':a['effects']} for a in records_abi if a['kind']==2}
            for n,sig in ex.items():check(n not in own,'p1 same graph duplicate');own[n]=(h,sig)
            row(434,h,src,[path+'#'+role],ex,path,'actual_local_typed_admission_report',True,ex);local.append((h,records_abi))
        for h,items in local:
            for a in items:
                if a['kind']==1:
                    n=a['name'];check(n in own,'p1 typed provider absent');ph,sig=own[n];check(sig=={'parameters':a['parameters'],'result':a['result'],'effects':a['effects']},'p1 typed contract mismatch');actual_edges.append({'pr':434,'evidence':path,'caller_object':h,'provider_object':ph,'symbol':n,'signature':sig,'recorded_calls':a.get('calls')})
        g(434,path,'actual_local_typed_admission_report',adm,graph['relocations'],{'exports':len(own)})
    # #441 light exact 36-object actual ABI-copy union; don't infer unrecorded source hashes.
    p1='compatibility/linux-abi-values-linked-v17-light-source-lock.json';p2='compatibility/linux-abi-values-linked-v17-light-local-receipt.json';pt='compatibility/linux-times-values-v1-local-receipt.json'
    abis=js(441,p1);abi_result=js(441,p2);times=js(441,pt);check(len(abis['units'])==len(abi_result['objects'])==36 and len(abi_result['exports'])==119 and abi_result['status']=='PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','ABI light roster')
    for r in abis['units']:
        name=r['name'];obj=r['object_identity']['sha256'];check(abi_result['objects'][name]['sha256']==obj,'ABI selected object exact')
        src=abis.get('new_input_identities',{}).get(r['source'],{}).get('sha256');unit=js(441,r['receipt'])
        direct=next((unit[k]['sha256'] for k in ('native_object','native_stage_object','x86_object','native','native_s390','object') if isinstance(unit.get(k),dict) and 'sha256' in unit[k]),None)
        if direct is not None:check(direct==obj,'ABI direct historical object identity')
        src2=next((unit[k]['sha256'] for k in ('source','stage_source') if isinstance(unit.get(k),dict) and 'sha256' in unit[k]),None)
        if src2 is not None:check(src in (None,src2),'ABI direct source identity');src=src2
        row(441,obj,src,[r['source']],r['exports'],p2,'actual_local_light_abi_union')
        row(441,obj,src,[r['source']],r['exports'],r['receipt'],'historical_unit_receipt_sampled' if direct is not None else 'historical_unit_receipt_no_separate_object_field')
    g(441,p2,'actual_local_light_abi_union',[r['object_identity']['sha256'] for r in abis['units']],None,{'exports':119,'historical_full_replay_current_not_claimed':True})
    # #439 selected actual provider chain receipts; module identities may omit
    # export rosters. Attach symbols only from identical source+object evidence.
    for (pr,path),j in sorted(data.items()):
        if pr!=439:continue
        check(j['status']=='PASS' and j['live_scheduler_calls']==0,'copied scheduler scope')
        graphobjs=[]
        if j.get('native_object_sha256') and j.get('source_sha256'):
            h=j['native_object_sha256'];src=j['source_sha256'];row(439,h,src,[path],[],path,'actual_local_copied_candidate');graphobjs.append(h)
        for name,r in j.get('provider_identities',{}).items():
            h=r['object'];src=r['source'];row(439,h,src,[name],[],path,'actual_local_provider_chain_report');graphobjs.append(h)
        g(439,path,'actual_local_provider_chain_or_standalone',graphobjs,j.get('typed_relocations'),{'identity_only_object_roster':True})
    # Exact source+object aliases allow recorded symbol-roster read-through;
    # never infer an export from a module's filename.
    source_rosters={}
    for r in records.values():
        if r['source_sha256'] and r['exports']:
            k=(r['object_sha256'],r['source_sha256'])
            check(k not in source_rosters or source_rosters[k]==r['exports'],'same exact object/source recorded export mismatch');source_rosters[k]=set(r['exports'])
    for r in records.values():
        k=(r['object_sha256'],r['source_sha256'])
        if not r['exports'] and k in source_rosters:
            r['exports']=set(source_rosters[k]);r['evidence_levels'].add('symbol_roster_from_exact_identity_peer_manifest')
    rows=[]
    for _,r in sorted(records.items()):
        rows.append({**r,'module_labels':sorted(r['module_labels']),'exports':sorted(r['exports']),'evidence_paths':sorted(r['evidence_paths']),'evidence_levels':sorted(r['evidence_levels'])})
    by_symbol=collections.defaultdict(list);by_object=collections.defaultdict(list)
    for r in rows:
        v={k:r[k] for k in ('pr','object_sha256','source_sha256','selected_in_sample','evidence_levels')}
        by_object[r['object_sha256']].append(v)
        for n in r['exports']:by_symbol[n].append(v)
    cross=[]
    for name,group in sorted(by_symbol.items()):
        if len({r['pr'] for r in group})<=1:continue
        objs={r['object_sha256'] for r in group};srcs={r['source_sha256'] for r in group}
        if len(objs)==1 and len(srcs)==1 and None not in srcs:kind='same_exact_source_and_object_alias'
        elif len(objs)==1:kind='same_object_source_incomplete_or_difference'
        elif objs==set(variant['objects']) and name in variant['exports']:kind='explicit_same_abi_mutually_exclusive_variant'
        else:kind='different_object_symbol_conflict_hold'
        cross.append({'symbol':name,'classification':kind,'occurrences':group})
    aliases=[{'object_sha256':h,'occurrences':v} for h,v in sorted(by_object.items()) if len({x['pr'] for x in v})>1]
    shares=collections.Counter(x['classification'] for x in cross);lane_counts={}
    for pr in (434,438,439,440,441,442):
        rr=[r for r in rows if r['pr']==pr];lane_counts[str(pr)]={'sampled_object_identities':len(rr),'with_recorded_symbols':sum(bool(r['exports']) for r in rr),'with_known_source_sha':sum(r['source_sha256'] is not None for r in rr),'known_symbol_count':len({n for r in rr for n in r['exports']}),'local_actual_graph_receipts':sum(g['pr']==pr and g['level'].startswith('actual') for g in graphs)}
    result={'status':'PASS','scope':'fixed sampled ordinary provider manifests, not entire PR or Linux coverage','heads':m['heads'],'sample_manifest_count':len(data),'unrecorded_source_sha_rows':sum(r['source_sha256'] is None for r in rows),'unrecorded_symbol_roster_rows':sum(not r['exports'] for r in rows),'selected_scope_not_exhaustive':True,'lanes':lane_counts,'sampled_lane_object_occurrences':len(rows),'distinct_object_hashes':len(by_object),'cross_lane_shared_object_hashes':len(aliases),'cross_lane_symbol_classifications':dict(shares),'known_mutually_exclusive_variant':variant,'local_graph_receipts':graphs,'actual_local_edge_witnesses_count':len(actual_edges),'static_recorded_edge_witnesses_count':len(static_edges),'global_combined_elf_built':False,'global_actual_link_claim':False,'production_integration':False,'full_linux':'HOLD','manifest_rows':rows,'cross_lane_symbols':cross,'cross_lane_object_aliases':aliases,'actual_local_edges':actual_edges,'static_recorded_edges':static_edges}
    return result
def main():
    p=argparse.ArgumentParser();p.add_argument('--sample',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();r=build(a.sample)
    controls=[]
    m=json.loads(LOCK.read_text())
    for pr in (434,438,439,440,441,442):
        f=next(x for x in m['inputs'] if x['pr']==pr);key=(pr,f['path']);b=(a.sample/str(pr)/f['path']).read_bytes()
        try:build(a.sample,{key:bytes([b[0]^1])+b[1:]})
        except ValueError:controls.append({'pr':pr,'path':f['path']})
        else:raise AssertionError(pr)
    r['input_drift_refusals']=controls;r['input_manifest_sha256']=sha(LOCK.read_bytes());r['verifier_sha256']=sha(Path(__file__).read_bytes())
    keys=('manifest_rows','cross_lane_symbols','cross_lane_object_aliases','actual_local_edges','static_recorded_edges','local_graph_receipts')
    index={k:v for k,v in r.items() if k not in keys};parts={'index.json':index}
    for k in keys:
        for i in range(0,len(r[k]),35):parts[f'{k}-{i//35+1:02}.json']=r[k][i:i+35]
    restored={**index,**{k:[x for n in sorted(parts) if n.startswith(k+'-') for x in parts[n]] for k in keys}};check(restored==r,'shard reconstruction')
    a.output.mkdir(parents=True,exist_ok=True)
    for name,v in parts.items():(a.output/name).write_bytes(canon(v))
    receipt={**index,'scan_sha256':sha(canon(r)),'shards':{n:{'bytes':len(canon(v)),'sha256':sha(canon(v))} for n,v in parts.items()}}
    (a.output/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in index.items() if k not in ('heads','known_mutually_exclusive_variant')},sort_keys=True))
if __name__=='__main__':main()
