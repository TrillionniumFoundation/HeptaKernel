#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three exact original inline body excerpts joined; not a whole header blob."""
from linux_string_native_v1 import ROOT,sha,run
import linux_reference_provenance_v16 as old
import linux_reference_provenance_v1 as prior
import argparse,json
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-reference-provenance-v16.json';OUT=ROOT/'compatibility/native-linux-reference-provenance-v17.json';FIXED='ab29a0691eda109f2bbb948c590430db800f878e'
def generate(linux,repo):
    base=old.generate(linux,repo);assert base==json.loads(PREVIOUS.read_text());rows=list(base['records']);oldpaths={r['path'] for r in rows};up=prior.tree(linux,prior.REV);remote=prior.tree(repo,FIXED,'tests/linux_reference')
    changed=run('git','-C',str(repo),'diff','--name-status',old.FIXED,FIXED,'--','tests/linux_reference').decode().splitlines();assert len(changed)==1 and all(x.startswith('A\t') for x in changed),changed
    for r in rows:assert remote[r['path']]==r['retained_git_blob']
    path=changed[0].split('\t')[1];assert path=='tests/linux_reference/string_inline_values_locked/string_inline_helpers.h' and path not in oldpaths
    raw=(ROOT/path).read_bytes();b=prior.blob(raw);assert b==remote[path]
    rel='include/linux/string.h';src=run('git','-C',str(linux),'show',prior.REV+':'+rel);assert prior.blob(src)==up[rel]=='5702daca4326b7ebbfcecf6a84f710fe75ef8542'
    parts=[];ranges=[]
    for marker in (b'static inline bool mem_is_zero(',b'static inline void *memset_l(',b'static inline __must_check char *strstrip('):
        a=src.index(marker);end=src.index(b'{',a)+1;depth=1
        while depth:depth+=(src[end]==123)-(src[end]==125);end+=1
        q=src[a:end];parts.append(q);ranges.append(dict(start=a,end_exclusive=end,sha256=sha(q)))
    assert raw==b'\n\n'.join(parts)+b'\n' and raw!=src
    rows.append(dict(path=path,retained_git_blob=b,retained_sha256=sha(raw),retained_bytes=len(raw),classification='derived_exact_excerpt_concatenation_not_whole',upstream_path=rel,upstream_git_blob=up[rel],upstream_sha256=sha(src),exact_byte_ranges=ranges,evidence='three exact selected inline body byte excerpts, concatenated with only newlines; no whole header claim'))
    counts={}
    for r in rows:counts[r['classification']]=counts.get(r['classification'],0)+1
    assert counts==dict(exact_whole_blob=165,exact_contiguous_excerpt_not_whole=28,derived_exact_excerpt_concatenation_not_whole=16,authored_hia_template_not_upstream=2,derived_verified_roster_or_tree_metadata_not_source=4)
    whole=[(r['upstream_path'],r['upstream_git_blob']) for r in rows if r['classification']=='exact_whole_blob']
    return dict(schema='heptakernel.ordinary-reference-provenance.v17',linux_revision=prior.REV,base_commit=prior.BASE,fixed_remote_commit=FIXED,previous_inventory_sha256=sha(PREVIOUS.read_bytes()),upstream_tree_blob_leaves=len(up),reference_additions=len(rows),counts=counts,unique_whole_upstream_path_blob_pairs=len(set(whole)),source_claim='counts are retained paths, repeated whole path/blob pairs not new original source coverage; new retained excerpt only; no new whole path/blob coverage, no actual region, permission or kernel claim.',records=sorted(rows,key=lambda r:r['path']))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--repo-tree',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux,a.repo_tree),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
