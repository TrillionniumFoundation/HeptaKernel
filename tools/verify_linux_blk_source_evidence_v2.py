#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact copied-value evidence ledger; not a Linux replacement or coverage counter."""
import argparse
import hashlib as H
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
MAP='compatibility/native-linux-blk-source-evidence-map-v2.json'
CLOSURE='compatibility/native-linux-blk-provider-closure-v9.json'
CLOSURE_RECEIPT='validation/native-linux-blk-provider-closure-v9-20261224/receipt.json'
HOST_LINK_RECEIPT='validation/native-linux-blk-linked-values-v1-20261224/receipt.json'
PIN='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
SNAPSHOT='32d4715a99ea1e7c88f89e2dc152dc4707962bf4'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(ok,reason):
    if not ok:raise ValueError(reason)
def flat_matches(source_field,object_field,digest):
    if isinstance(source_field,str) and source_field==digest and isinstance(object_field,str):
        return [object_field]
    if isinstance(source_field,dict) and isinstance(object_field,dict):
        return [object_field[k] for k,v in source_field.items() if v==digest and k in object_field]
    return []
def verify(root,original,overrides=None):
    overrides=overrides or {}
    def read(p):
        p=p.resolve()
        return overrides[p] if p in overrides else p.read_bytes()
    def get(rel):return read(root/rel)
    mapping=json.loads(get(MAP))
    names={p.name for p in (root/'compatibility').glob('native-linux-blk-*-source-lock.json')}
    expected={'native-linux-blk-'+k+'-source-lock.json' for k in mapping}
    check(names==expected,'snapshot lock roster')
    source_cache={};source_ids={};aliases={};span_rows=[];groups=[];candidate_targets={}
    def path_span(path,start,end,sig,fixture,targets):
        raw=source_cache[path];fragment=raw[start:end]
        check(start>=0 and end>start,'invalid extraction span')
        matched=[t for t in targets if re.search(r'(?<![A-Za-z0-9_])'+re.escape(t)+r'(?![A-Za-z0-9_])',sig)]
        row={'source':path,'start_byte':start,'end_byte_exclusive':end,
             'start_line':raw[:start].count(b'\n')+1,'end_line':raw[:end-1].count(b'\n')+1,
             'span_sha256':sha(fragment),'signature':sig,'fixture':fixture,
             'copied_target_labels':matched,'role':'copied_target' if matched else 'oracle_support'}
        span_rows.append(row)
        return fragment,row
    for group,targets_by_candidate in sorted(mapping.items()):
        rel='compatibility/native-linux-blk-'+group+'-source-lock.json'
        lock_bytes=get(rel);lock=json.loads(lock_bytes)
        check(lock['linux_commit']==PIN,'upstream commit')
        for source,want in lock['upstream'].items():
            basename=lock.get('source_basenames',{}).get(source,Path(source).name)
            check(source not in aliases or aliases[source]==basename,'alias identity: '+source)
            check(source not in source_ids or source_ids[source]==want,'inconsistent source identity: '+source)
            raw=read(original/basename)
            check(ident(raw)==want,'source identity: '+source)
            source_cache[source]=raw;source_ids[source]=want;aliases[source]=basename
        fixtures=lock['fixtures'] if 'fixtures' in lock else [lock['fixture']]
        targets=sorted({t for ts in targets_by_candidate.values() for t in ts})
        group_spans=[]
        for fi,fixture in enumerate(fixtures):
            fpath=fixture['path'];data=get(fpath)
            check(ident(data)=={k:v for k,v in fixture.items() if k!='path'},'fixture identity: '+fpath)
            extracts=[]
            if 'extraction_rules' in lock:
                check(len(fixtures)==1,'rule fixture roster')
                for source,sig,term,include in lock['extraction_rules']:
                    raw=source_cache[source];start=raw.index(sig.encode());end=raw.index(term.encode(),start)
                    if include:end+=len(term.encode())
                    fragment,row=path_span(source,start,end,sig,fpath,targets)
                    extracts.append(fragment);group_spans.append(row)
            else:
                # Historical validators explicitly used one source/signature
                # occurrence; metadata had two distinct CONFIG bodies.
                source={'geometry-v1':'include/linux/blkdev.h','alignment-v1':'block/blk-settings.c',
                        'metadata-values-v1':'include/linux/blk-integrity.h'}[group]
                raw=source_cache[source]
                for sig in lock['source_signatures']:
                    starts=[m.start() for m in re.finditer(re.escape(sig.encode()),raw)]
                    check(len(starts)==len(fixtures),'legacy source occurrence: '+sig)
                    start=starts[fi];end=raw.index(b'\n}',start)+2
                    fragment,row=path_span(source,start,end,sig,fpath,targets)
                    extracts.append(fragment);group_spans.append(row)
            check(b'\n\n'.join(extracts)+b'\n'==data,'fixture extraction: '+fpath)
        matched={t for r in group_spans for t in r['copied_target_labels']}
        check(matched==set(targets),'missing mapped target: '+group)
        group_record={'lock':rel,'lock_sha256':sha(lock_bytes),'fixtures':fixtures,
                      'upstream_paths':sorted(lock['upstream']),'mapped_candidates':targets_by_candidate,
                      'spans':group_spans}
        groups.append(group_record)
        for candidate,labels in targets_by_candidate.items():
            candidate_targets.setdefault(candidate,[]).append({'lock':rel,'labels':labels})
    # The immutable positive receipt and closure identity make actual linked
    # evidence distinguishable from an ordinary buffer candidate.
    receipts={}
    for p in sorted((root/'validation').glob('native-linux-blk-*/receipt.json')):
        b=read(p);rec=json.loads(b)
        if rec.get('status')=='PASS' and rec.get('production_integration') is False:
            receipts[str(p.relative_to(root))]=(rec,sha(b))
    closure_bytes=get(CLOSURE);closure=json.loads(closure_bytes)
    closed,closed_sha=receipts[CLOSURE_RECEIPT]
    check(sha(closure_bytes)==closed['lock_sha256'],'closure lock identity')
    check(closed['qualified_objects']==len(closure['entries']),'closure object count')
    check(closed['qualified_exports']==sum(len(e['exports']) for e in closure['entries']),'closure export count')
    check(closed['qualified_direct_relocations']==sum(sum(e['imports'].values()) for e in closure['entries']),'closure relocation count')
    internal={e['source']:e for e in closure['entries'] if not e.get('external_provider')}
    external=[e for e in closure['entries'] if e.get('external_provider')]
    legacy,legacy_sha=receipts[HOST_LINK_RECEIPT]
    expected_candidate_paths={'src/linux_blk_'+name+'.hepta' for name in candidate_targets}
    actual_candidate_paths={str(p.relative_to(root)) for p in (root/'src').glob('linux_blk_*.hepta')}
    check(expected_candidate_paths==actual_candidate_paths,'snapshot candidate roster')
    candidates=[]
    for name,targets in sorted(candidate_targets.items()):
        rel='src/linux_blk_'+name+'.hepta';b=get(rel);digest=sha(b)
        exports=re.findall(rb'^exports\(([^\n]*)\)',b,re.M)
        check(len(exports)==1,'candidate exports: '+rel)
        export_names=exports[0].decode().split(',')
        imports=[m.decode() for m in re.findall(rb'^import\s+([^\(\s]+)\(',b,re.M)]
        support=[];objects=set()
        for path,(rec,receipt_sha) in receipts.items():
            for role,sc,ob in [('standalone','source_sha256','native_object_sha256'),
                               ('direct_caller','caller_source_sha256','caller_object_sha256'),
                               ('typed_provider','provider_source_sha256','provider_object_sha256')]:
                for obj in flat_matches(rec.get(sc),rec.get(ob),digest):
                    support.append({'receipt':path,'receipt_sha256':receipt_sha,'role':role,'object_sha256':obj})
                    objects.add(obj)
        check(support,'candidate evidence identity: '+rel)
        linked=internal.get(rel)
        if linked:
            check(linked['source_sha256']==digest and linked['object_sha256'] in objects,'closure local object identity: '+rel)
            check(set(linked['exports'])==set(export_names) and set(linked['imports'])==set(imports),'closure symbol identity: '+rel)
            actual={'closure_receipt':CLOSURE_RECEIPT,'closure_receipt_sha256':closed_sha,
                    'object_sha256':linked['object_sha256'],'actual_direct_relocations':linked['imports'],
                    'linked_role':'typed_caller' if imports else 'provider_object'}
        else:
            actual=None
        # Independent direct chain receipts are distinct from this one
        # combined closure. Preserve their external source/object pins,
        # not a claim of one global ELF or all-provider composition.
        individual=[]
        if actual is None:
            for item in support:
                rec,rsha=receipts[item['receipt']]
                if imports and item['role'] in ('standalone','direct_caller'):
                    count=rec.get('caller_relocations',rec.get('direct_relocations'))
                    if not isinstance(count,int):continue
                    check(count>=len(imports),'independent direct relocation count: '+rel)
                    providers=[]
                    for prefix in ('provider','log_provider','bit_provider','wide_provider','load_provider'):
                        commit=rec.get(prefix+'_repository_commit')
                        if commit:
                            providers.append({k:rec[prefix+'_'+k] for k in ('repository_commit','git_blob','source_sha256','object_sha256')})
                    individual.append({'receipt':item['receipt'],'receipt_sha256':rsha,'actual_caller_relocations':count,
                         'actual_total_relocations':rec.get('direct_relocations',count),'role':'individual_typed_caller',
                         'external_provider_pins':providers,'not_in_combined_closure':True})
                elif item['role']=='typed_provider' and rec.get('direct_relocations',0):
                    individual.append({'receipt':item['receipt'],'receipt_sha256':rsha,'role':'individual_provider_object',
                         'not_in_combined_closure':True})
            check(not imports or individual,'unaccounted independent direct import: '+rel)
        legacy_roles=[k for k,v in legacy['object_sha256'].items() if v in objects]
        candidates.append({'source':rel,'source_sha256':digest,'exports':export_names,'declared_imports':imports,
                           'target_observation_groups':targets,'verified_standalone_or_direct_receipts':support,
                           'actual_linked_closure':actual,'independent_direct_link_evidence':individual,'legacy_host_orchestrated_link_roles':legacy_roles,
                           'mapping_scope_note':'one-byte recurrence equivalent only; not full buffer crc32_le_base' if name=='crc32_le_byte_scalar_v1' else 'copied numeric observation, not whole original kernel ABI',
                           'kernel_source_replaced':False,'production_integration':False})
    check(set(internal)=={x['source'] for x in candidates if x['actual_linked_closure']},'closure internal candidate roster')
    unique_spans={(r['source'],r['start_byte'],r['end_byte_exclusive']) for r in span_rows}
    target_spans={(r['source'],r['start_byte'],r['end_byte_exclusive']) for r in span_rows if r['copied_target_labels']}
    return {'status':'PASS','scope':'exact copied-value evidence references only; not Linux coverage',
            'snapshot_commit':SNAPSHOT,'pinned_linux_commit':PIN,'mapping_sha256':sha(get(MAP)),
            'source_lock_count':len(groups),'full_pinned_source_count':len(source_ids),
            'fixture_count':sum(len(g['fixtures']) for g in groups),'span_occurrences':len(span_rows),
            'deduplicated_extracted_spans':len(unique_spans),'deduplicated_target_observation_spans':len(target_spans),
            'candidate_source_count':len(candidates),'real_linked_internal_candidates':len(internal),'independent_link_candidates_outside_combined_closure':sum(bool(x['independent_direct_link_evidence']) for x in candidates),'independent_direct_callers_outside_combined_closure':sum(bool(x['declared_imports']) and bool(x['independent_direct_link_evidence']) for x in candidates),
            'external_provider_objects':external,'closure_receipt_sha256':closed_sha,'closure_lock_sha256':sha(closure_bytes),
            'closure_actual_objects':closed['qualified_objects'],'closure_actual_exports':closed['qualified_exports'],
            'closure_actual_direct_relocations':closed['qualified_direct_relocations'],'legacy_host_link_receipt_sha256':legacy_sha,
            'source_identities':{p:{'basename':aliases[p],**source_ids[p]} for p in sorted(source_ids)},
            'groups':groups,'candidates':candidates,'linux_coverage_denominator':None,
            'candidate_target_count_is_kernel_coverage':False,'kernel_source_replaced':False,'production_integration':False,
            'live_block_devices_accessed':0}
def main():
    p=argparse.ArgumentParser();p.add_argument('--original',required=True,type=Path);p.add_argument('--output',required=True,type=Path)
    a=p.parse_args();original=a.original.resolve();root=ROOT.resolve()
    ledger=verify(root,original)
    controls=[]
    cases=[('changed_source',original/'blkdev.h','source identity:'),('changed_fixture',root/'tests/linux_reference/blk_geometry_locked/functions.c','fixture identity:'),
           ('changed_hia_source',root/'src/linux_blk_geometry_values_v1.hepta','candidate evidence identity:'),
           ('changed_link_lock',root/CLOSURE,'closure lock identity')]
    for label,path,reason in cases:
        b=path.read_bytes()
        try:verify(root,original,{path.resolve():b+b'\n'})
        except ValueError as exc:check(reason in str(exc),'wrong refusal reason: '+label);controls.append(label)
        else:raise ValueError('accepted drift: '+label)
    ledger['negative_controls']=controls
    ledger['verifier_sha256']=sha(Path(__file__).read_bytes())
    a.output.mkdir(parents=True,exist_ok=True)
    data=json.dumps(ledger,sort_keys=True,separators=(',',':'))+'\n'
    (a.output/'ledger.json').write_text(data)
    summary={k:v for k,v in ledger.items() if k not in ('groups','candidates','source_identities','external_provider_objects')}
    summary['ledger_sha256']=sha(data.encode())
    # Publish small deterministic shards rather than one oversized tool payload.
    index={k:v for k,v in ledger.items() if k not in ('groups','candidates')}
    pieces={'ledger-index.json':index}
    for key,chunk_size,prefix in (('groups',6,'source-groups'),('candidates',12,'candidates')):
        rows=ledger[key]
        for off in range(0,len(rows),chunk_size):
            pieces[f'{prefix}-{off//chunk_size+1:02}.json']=rows[off:off+chunk_size]
    reconstructed=dict(index)
    reconstructed['groups']=[row for name in sorted(pieces) if name.startswith('source-groups-') for row in pieces[name]]
    reconstructed['candidates']=[row for name in sorted(pieces) if name.startswith('candidates-') for row in pieces[name]]
    check(json.dumps(reconstructed,sort_keys=True,separators=(',',':'))+'\n'==data,'ledger shard reconstruction identity')
    shard_ids={}
    for name,part in sorted(pieces.items()):
        raw=(json.dumps(part,sort_keys=True,separators=(',',':'))+'\n').encode()
        (a.output/name).write_bytes(raw);shard_ids[name]=ident(raw)
    summary['shards']=shard_ids
    (a.output/'receipt.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
    print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()
