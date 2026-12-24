#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Machine-check exact whole/excerpt/derived historical reference provenance; no native execution."""
import argparse,collections,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAN=ROOT/'compatibility/native-linux-sched-reference-provenance-v1.json';OUT=ROOT/'validation/native-linux-sched-reference-provenance-v1-20261224/ledger.json'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def objects(v):
    if isinstance(v,dict):
        yield v
        for x in v.values():yield from objects(x)
    if isinstance(v,list):
        for x in v:yield from objects(x)
def meaningful(v):
    t=v.strip();return bool(re.search(rb'[A-Za-z0-9_]',t)) and len(t)>=12
def generate(bundle,manifest=MAN):
    m=json.loads(manifest.read_text());assert m['independent_linux_leaf_count']==96081 and m['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    refs={r['path']:r for r in m['independent_rows']};assert len(refs)==118 and sum(bool(r['upstream_whole_paths']) for r in refs.values())==7
    full={};source_bytes={};bysha={}
    for r in m['sources']:
        p=r['upstream_path'];v=(bundle/p).read_bytes();assert (len(v),sha(v),blob(v))==(r['bytes'],r['sha256'],r['blob'])
        full[p]=r;source_bytes[p]=v;bysha[r['sha256']]=p
    assert len(full)==44 and {str(p.relative_to(bundle)) for p in bundle.rglob('*') if p.is_file()}==set(full)
    locks={};fixture_locks=collections.defaultdict(list);lock_sources={};dependencies={}
    for e in m['historical_lock_remote_paths']:
        assert e['verified'] is True;p=e['path'];v=(ROOT/p).read_bytes();assert blob(v)==e['blob'];j=json.loads(v);locks[p]=j
        loc=set()
        for a in objects(j):
            h=a.get('sha256')
            if h in bysha:loc.add(bysha[h])
            fp=a.get('path')
            if fp in refs:
                d=(ROOT/fp).read_bytes();assert 'sha256' in a and sha(d)==a['sha256']
                if 'bytes' in a:assert len(d)==a['bytes']
                if 'blob' in a:assert blob(d)==a['blob']
                if 'git_blob' in a:assert blob(d)==a['git_blob']
                fixture_locks[fp].append(p)
        if isinstance(j.get('source'),str) and j['source'] in full and j.get('upstream_blob')==full[j['source']]['blob']:loc.add(j['source'])
        lock_sources[p]=loc;deps=[]
        for k in ('base_lock','base_locks','parent_lock'):
            a=j.get(k,[]);deps.extend(a if isinstance(a,list) else [a])
        dependencies[p]=set(x for x in deps if isinstance(x,str))
    assert len(locks)==79 and set(fixture_locks)==set(refs)
    recipe=m['derived_recipe_test_remote_path'];recipe_bytes=(ROOT/recipe['path']).read_bytes();assert blob(recipe_bytes)==recipe['blob']
    d=source_bytes['lib/math/div64.c']
    derived_recipe=(re.search(rb'static inline u64 mul_u64_u64_add_u64[\s\S]*?\n\}',d).group(0)+b'\n'+re.search(rb'#ifndef BITS_PER_ITER[\s\S]*?#define add_u64_long\(a, b\) \(\(a\) \+ \(b\)\)',d).group(0)+b'\n#endif\n'+re.search(rb'u64 mul_u64_add_u64_div_u64\(u64 a[\s\S]*?\n\}',d).group(0)+b'\n')
    assert b'\\n#endif\\n' in recipe_bytes

    # Reconstruct canonical full-source bindings from the historical locks
    # rather than trusting the new catalog's path labels.
    historical=collections.defaultdict(set)
    def source_entry(path,e,lock):
        if not isinstance(e,dict) or 'sha256' not in e:return
        h=e['sha256']
        if h not in bysha:return
        f=full[bysha[h]]
        assert path==f['upstream_path'] and e['bytes']==f['bytes'] and (e.get('blob') or e.get('git_blob'))==f['blob']
        historical[path].add(lock)
    for lock,j in locks.items():
        for k in ('original','originals','original_deadline','source_files'):
            v=j.get(k,{})
            if isinstance(v,dict):
                for n,e in v.items():source_entry(j.get('original_paths',{}).get(n,n),e,lock)
        for k,path in [('pelt_h','kernel/sched/pelt.h'),('deadline_h','include/linux/sched/deadline.h'),('math64','include/linux/math64.h'),('rt_c','kernel/sched/rt.c'),('original_compiler_types','include/linux/compiler_types.h')]:
            source_entry(j.get(k+'_path') or j.get(k+'_original_path') or path,j.get(k),lock)
    assert set(historical)==set(full)
    for p,f in full.items():assert sorted(historical[p])==sorted(f['locks'])
    def related(pins):
        seen=set();todo=list(pins);out=set()
        while todo:
            p=todo.pop()
            if p in seen:continue
            seen.add(p);out.update(lock_sources.get(p,set()));todo+=list(dependencies.get(p,set())-seen)
        return out
    # Original byte ranges only, plus explicitly unbound/whitespace separators.
    def segment(data,a,b,path=None,offset=None,kind='exact'):
        raw=data[a:b];d=dict(fixture_start=a,fixture_end=b,fixture_sha256=sha(raw),kind=kind)
        if path is not None:
            v=source_bytes[path];e=offset+len(raw);assert v[offset:e]==raw
            d.update(upstream_path=path,upstream_blob=full[path]['blob'],upstream_sha256=full[path]['sha256'],upstream_start=offset,upstream_end=e,extract_sha256=sha(v[offset:e]))
        return d
    rows=[];counts=collections.Counter();outside=0
    for fp,rr in sorted(refs.items()):
        data=(ROOT/fp).read_bytes();assert blob(data)==rr['git_blob'];pins=sorted(set(fixture_locks[fp]));allowed=related(pins)
        order=sorted(full,key=lambda p:(p not in allowed,p))
        whole=[p for p in order if source_bytes[p]==data]
        if rr['upstream_whole_paths']:assert set(whole)==set(rr['upstream_whole_paths'])
        else:assert not whole
        if whole:
            k='whole_blob';segs=[segment(data,0,len(data),whole[0],0)]
        else:
            matches=[(p,source_bytes[p].find(data)) for p in order if data in source_bytes[p]]
            if matches:
                k='contiguous_exact_excerpt';p,a=matches[0];segs=[segment(data,0,len(data),p,a)]
            else:
                lines=data.splitlines(keepends=True);offsets=[0]
                for line in lines:offsets.append(offsets[-1]+len(line))
                assert offsets[-1]==len(data);segs=[];i=0
                while i<len(lines):
                    start=offsets[i]
                    if not lines[i].strip():
                        j=i+1
                        while j<len(lines) and not lines[j].strip():j+=1
                        segs.append(segment(data,start,offsets[j],kind='explicit_whitespace_separator'));i=j;continue
                    best=None
                    for p in order:
                        v=source_bytes[p];pos=v.find(lines[i])
                        while pos!=-1:
                            j=i+1
                            while j<len(lines) and v.startswith(data[start:offsets[j+1]],pos):j+=1
                            z=data[start:offsets[j]]
                            if meaningful(z):
                                rank=(j-i,int(p in allowed),len(z))
                                if best is None or rank>best[0]:best=(rank,p,pos,j)
                            pos=v.find(lines[i],pos+1)
                    if best:
                        _,p,pos,j=best;segs.append(segment(data,start,offsets[j],p,pos));i=j
                    else:
                        # A cropped original expression can end immediately before
                        # punctuation in the full source while the fixture appends LF.
                        line=lines[i];core=line[:-1] if line.endswith(b'\n') else line
                        crops=[]
                        if segs and segs[-1]['kind']=='exact':
                            prev=segs[-1];off=prev['upstream_end'];sp=prev['upstream_path']
                            if source_bytes[sp].startswith(core,off):crops.append((sp,off))
                        crops.extend((p,source_bytes[p].find(core)) for p in order if meaningful(core) and core in source_bytes[p])
                        if core!=line and crops:
                            p,pos=crops[0];segs.append(segment(data,start,start+len(core),p,pos));segs.append(segment(data,start+len(core),offsets[i+1],kind='explicit_whitespace_separator'))
                        elif fp=='tests/linux_reference/sched_cputime_locked/muldiv.c' and line==b'#endif\n' and data==derived_recipe:
                            # Exact historical profile-specific recipe intentionally inserts
                            # this closing directive after dropping the alternative branch.
                            segs.append(segment(data,start,offsets[i+1],kind='derived_profile_closing_directive'))
                        else:segs.append(segment(data,start,offsets[i+1],kind='unmapped_or_derived'))
                        i+=1
                if any(z['kind']=='unmapped_or_derived' for z in segs):k='derived_or_unresolved'
                elif any(z['kind']=='derived_profile_closing_directive' for z in segs):k='profile_specialized_derived_excerpt'
                else:k='concatenated_exact_excerpts'
        assert sum(s['fixture_end']-s['fixture_start'] for s in segs)==len(data)
        at=0;exact=sep=unmapped=0
        for z in segs:
            assert z['fixture_start']==at;at=z['fixture_end'];n=z['fixture_end']-z['fixture_start']
            if z['kind']=='exact':
                exact+=n;z['historical_lock_graph_linked']=z['upstream_path'] in allowed
            elif z['kind']=='explicit_whitespace_separator':sep+=n;assert not data[z['fixture_start']:z['fixture_end']].strip()
            else:unmapped+=n
        unbound_sources=sorted({z['upstream_path'] for z in segs if z['kind']=='exact' and not z['historical_lock_graph_linked']})
        outside+=int(bool(unbound_sources));counts[k]+=1
        rows.append(dict(derived_recipe_test=recipe if k=='profile_specialized_derived_excerpt' else None,reference_path=fp,fixture_blob=blob(data),fixture_sha256=sha(data),fixture_bytes=len(data),independent_full_tree_status=rr['status'],classification=k,historical_fixture_locks=pins,exact_source_bytes=exact,explicit_separator_bytes=sep,derived_or_unmapped_bytes=unmapped,exact_source_outside_direct_lock_graph=unbound_sources,segments=segs))
    assert sum(counts.values())==118 and counts['whole_blob']==7
    report=dict(status='PASS',scope='118 frozen historical reference fixtures; exact whole, contiguous excerpt, composite excerpt and derived/unresolved categories; no runtime/coverage claim',manifest_sha256=sha(manifest.read_bytes()),independent_tree_leaf_count=m['independent_linux_leaf_count'],complete_original_source_blobs_verified=len(full),historical_remote_lock_paths_verified=len(locks),reference_rows=len(rows),classification_counts=dict(counts),references_with_exact_source_outside_direct_lock_graph=outside,exact_source_bytes_total=sum(r['exact_source_bytes'] for r in rows),separator_bytes_total=sum(r['explicit_separator_bytes'] for r in rows),derived_or_unmapped_bytes_total=sum(r['derived_or_unmapped_bytes'] for r in rows),unresolved_bytes_total=sum(z['fixture_end']-z['fixture_start'] for r in rows for z in r['segments'] if z['kind']=='unmapped_or_derived'),new_upstream_downloads=0,new_native_runs=0,actual_original_kernel_replacements=0,deployment=False,rows=rows)
    return (json.dumps(report,sort_keys=True,separators=(',',':'))+'\n').encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--original-bundle',type=Path,required=True);p.add_argument('--manifest',type=Path,default=MAN);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.original_bundle,a.manifest)
    if a.check:assert d==OUT.read_bytes()
    else:OUT.write_bytes(d)
    r=json.loads(d);print(json.dumps({k:v for k,v in r.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
