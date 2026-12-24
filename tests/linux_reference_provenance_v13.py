#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four retained whole upstream helper files; counts retained paths not unique original source files."""
from linux_string_native_v1 import ROOT,sha,run
import linux_reference_provenance_v12 as old
import linux_reference_provenance_v1 as prior
import argparse,json
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-reference-provenance-v12.json';OUT=ROOT/'compatibility/native-linux-reference-provenance-v13.json';FIXED='ebd5fc116a3afc781acad1b49a6a9deb32a96571'
def generate(linux,repo):
    base=old.generate(linux,repo);assert base==json.loads(PREVIOUS.read_text());rows=list(base['records']);oldpaths={r['path'] for r in rows};up=prior.tree(linux,prior.REV);remote=prior.tree(repo,FIXED,'tests/linux_reference')
    changed=run('git','-C',str(repo),'diff','--name-status',old.FIXED,FIXED,'--','tests/linux_reference').decode().splitlines();assert len(changed)==4 and all(x.startswith('A\t') for x in changed),changed
    for r in rows:assert remote[r['path']]==r['retained_git_blob']
    for line in changed:
        path=line.split('\t')[1];assert path not in oldpaths;raw=(ROOT/path).read_bytes();b=prior.blob(raw);relative='/'.join(path.split('/')[3:]);assert b==remote[path]==up[relative]
        rows.append(dict(path=path,retained_git_blob=b,retained_sha256=sha(raw),retained_bytes=len(raw),classification='exact_whole_blob',upstream_path=relative,upstream_git_blob=b,evidence='fixed upstream path and identical complete Git blob'))
    counts={}
    for r in rows:counts[r['classification']]=counts.get(r['classification'],0)+1
    assert counts==dict(exact_whole_blob=158,exact_contiguous_excerpt_not_whole=28,derived_exact_excerpt_concatenation_not_whole=15,authored_hia_template_not_upstream=2,derived_verified_roster_or_tree_metadata_not_source=4)
    whole=[(r['upstream_path'],r['upstream_git_blob']) for r in rows if r['classification']=='exact_whole_blob']
    return dict(schema='heptakernel.ordinary-reference-provenance.v13',linux_revision=prior.REV,base_commit=prior.BASE,fixed_remote_commit=FIXED,previous_inventory_sha256=sha(PREVIOUS.read_bytes()),upstream_tree_blob_leaves=len(up),reference_additions=len(rows),counts=counts,unique_whole_upstream_path_blob_pairs=len(set(whole)),source_claim='counts are retained reference paths; repeated whole upstream path/blob pairs are not new original source coverage. Only exact_whole_blob is whole original source, no repository-wide equality or kernel claim.',records=sorted(rows,key=lambda r:r['path']))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--repo-tree',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux,a.repo_tree),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
