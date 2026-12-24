#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Incremental exact reference provenance over the frozen first 126 entries."""
from linux_string_native_v1 import ROOT,sha,run
import linux_reference_provenance_v1 as prior
import linux_memset_kunit_ordinary_shape_v1 as memset
import linux_string_helpers_kunit_size_case_v1 as size
import linux_string_helpers_kunit_escape_v1 as escape
import argparse,json
from pathlib import Path
assert __debug__
PREVIOUS=ROOT/'compatibility/native-linux-reference-provenance-v1.json'
OUT=ROOT/'compatibility/native-linux-reference-provenance-v2.json'
FIXED='208f3d02b939aaf7875bab32036d2cb035ecd96d'
def generate(linux,repo):
    base=prior.generate(linux,repo);assert base==json.loads(PREVIOUS.read_text());rows=list(base['records']);oldpaths={r['path'] for r in rows};up=prior.tree(linux,prior.REV);remote=prior.tree(repo,FIXED,'tests/linux_reference');changed=run('git','-C',str(repo),'diff','--name-status',prior.FIXED,FIXED,'--','tests/linux_reference').decode().splitlines();assert len(changed)==5 and all(x.startswith('A\t') for x in changed)
    for r in rows:assert remote[r['path']]==r['retained_git_blob']
    extra={
      'tests/linux_reference/memset_kunit_ordinary_shape_locked/memset_selected_kunit.c':('lib/tests/string_kunit.c',memset.original(linux)),
      'tests/linux_reference/string_helpers_kunit_size_case_locked/size_case_selected.c':('lib/tests/string_helpers_kunit.c',size.original(linux)[2]),
      'tests/linux_reference/string_helpers_kunit_escape_locked/escape_unescape_selected.c':('lib/tests/string_helpers_kunit.c','\n\n'.join(escape.original(linux))),
    }
    for line in changed:
        path=line.split('\t')[1];assert path not in oldpaths;raw=(ROOT/path).read_bytes();b=prior.blob(raw);assert b==remote[path];relative='/'.join(path.split('/')[3:]);r=dict(path=path,retained_git_blob=b,retained_sha256=sha(raw),retained_bytes=len(raw))
        if up.get(relative)==b:r.update(classification='exact_whole_blob',upstream_path=relative,upstream_git_blob=b,evidence='fixed upstream path and identical complete Git blob')
        else:
            source,ex=extra[path];whole=run('git','-C',str(linux),'show',prior.REV+':'+source);assert ex.encode()==raw and prior.blob(whole)==up[source];r.update(classification='derived_exact_excerpt_concatenation_not_whole',upstream_path=source,upstream_git_blob=up[source],evidence=dict(upstream_sha256=sha(whole),generator='exact selected upstream test operations/array/function concatenation'))
        rows.append(r)
    counts={}
    for r in rows:counts[r['classification']]=counts.get(r['classification'],0)+1
    assert counts==dict(exact_whole_blob=107,exact_contiguous_excerpt_not_whole=8,derived_exact_excerpt_concatenation_not_whole=10,authored_hia_template_not_upstream=2,derived_verified_roster_or_tree_metadata_not_source=4)
    return dict(schema='heptakernel.ordinary-reference-provenance.v2',linux_revision=prior.REV,base_commit=prior.BASE,fixed_remote_commit=FIXED,previous_inventory_sha256=sha(PREVIOUS.read_bytes()),upstream_tree_blob_leaves=len(up),reference_additions=len(rows),counts=counts,source_claim='only exact_whole_blob is whole upstream source; all other records explicitly classified; no repository-wide source equality, kernel KUnit or production claim',records=sorted(rows,key=lambda r:r['path']))
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--repo-tree',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux,a.repo_tree),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
