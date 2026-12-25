#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two retained whole upstream helper files and one exact contiguous inline prefix excerpt."""
from linux_string_native_v1 import ROOT,sha,run
import linux_reference_provenance_v11 as old
import linux_reference_provenance_v1 as prior
import argparse,json
from pathlib import Path
PREVIOUS=ROOT/'compatibility/native-linux-reference-provenance-v11.json';OUT=ROOT/'compatibility/native-linux-reference-provenance-v12.json';FIXED='3402dffd2584e5d1d6fb0e9e959aa85786d2103f'
def generate(linux,repo):
    base=old.generate(linux,repo);assert base==json.loads(PREVIOUS.read_text());rows=list(base['records']);oldpaths={r['path'] for r in rows};up=prior.tree(linux,prior.REV);remote=prior.tree(repo,FIXED,'tests/linux_reference')
    changed=run('git','-C',str(repo),'diff','--name-status',old.FIXED,FIXED,'--','tests/linux_reference').decode().splitlines();assert len(changed)==3 and all(x.startswith('A\t') for x in changed),changed
    for r in rows:assert remote[r['path']]==r['retained_git_blob']
    for line in changed:
        path=line.split('\t')[1];assert path not in oldpaths;raw=(ROOT/path).read_bytes();b=prior.blob(raw);assert b==remote[path];relative='/'.join(path.split('/')[3:])
        r=dict(path=path,retained_git_blob=b,retained_sha256=sha(raw),retained_bytes=len(raw))
        if path.endswith('strprefix_locked/strprefix.h'):
            original='include/linux/string.h';whole=run('git','-C',str(linux),'show',prior.REV+':'+original);assert raw in whole and prior.blob(whole)==up[original] and len(raw)<len(whole)
            r.update(classification='exact_contiguous_excerpt_not_whole',upstream_path=original,upstream_git_blob=up[original],evidence=dict(upstream_sha256=sha(whole),byte_offset=whole.index(raw)))
        else:
            assert b==up[relative]
            r.update(classification='exact_whole_blob',upstream_path=relative,upstream_git_blob=b,evidence='fixed upstream path and identical complete Git blob')
        rows.append(r)
    counts={}
    for r in rows:counts[r['classification']]=counts.get(r['classification'],0)+1
    assert counts==dict(exact_whole_blob=154,exact_contiguous_excerpt_not_whole=28,derived_exact_excerpt_concatenation_not_whole=15,authored_hia_template_not_upstream=2,derived_verified_roster_or_tree_metadata_not_source=4)
    return dict(schema='heptakernel.ordinary-reference-provenance.v12',linux_revision=prior.REV,base_commit=prior.BASE,fixed_remote_commit=FIXED,previous_inventory_sha256=sha(PREVIOUS.read_bytes()),upstream_tree_blob_leaves=len(up),reference_additions=len(rows),counts=counts,source_claim='only exact_whole_blob is whole upstream source; all other records explicitly classified; no repository-wide source equality, kernel KUnit or production claim',records=sorted(rows,key=lambda r:r['path']))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--repo-tree',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux,a.repo_tree),sort_keys=True,indent=2)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
