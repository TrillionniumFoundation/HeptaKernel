#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact fixed branch-added reference identity: whole, excerpt, derived, authored."""
from linux_string_native_v1 import ROOT,sha,run
import linux_nls_cp932_finite_generate_v1 as cp932
import linux_nls_eastasia_finite_generate_v1 as east
import linux_string_compare_early_stop_native_v1 as comp
import linux_string_array_values_native_v1 as arrays
import linux_string_kunit_ordinary_shape_v1 as shapes
import argparse,json,hashlib,re
from pathlib import Path
assert __debug__
BASE='f4113c532949b4673af53295927d7eaf39285ca5'
FIXED='164a80cb0761d500fb6605cba6f29d862ad280fe'
REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
PREFIX='tests/linux_reference/'
OUT=ROOT/'compatibility/native-linux-reference-provenance-v1.json'
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def tree(path,ref,*args):
    rows={}
    for line in run('git','-C',str(path),'ls-tree','-r',ref,*args).decode().splitlines():
        meta,name=line.split('\t',1);mode,kind,b=meta.split()
        if kind=='blob':rows[name]=b
    return rows
def generate(linux,repo):
    up=tree(linux,REV);remote=tree(repo,FIXED,'tests/linux_reference');changed=run('git','-C',str(repo),'diff','--name-status',BASE,FIXED,'--','tests/linux_reference').decode().splitlines()
    assert len(changed)==126 and all(l.startswith('A\t') for l in changed);paths=[l.split('\t')[1] for l in changed];rows=[];counts={}
    def original(path):return run('git','-C',str(linux),'show',REV+':'+path)
    def record(path,raw,category,source=None,detail=None):
        counts[category]=counts.get(category,0)+1;r=dict(path=path,classification=category,retained_git_blob=blob(raw),retained_sha256=sha(raw),retained_bytes=len(raw))
        if source:r.update(upstream_path=source,upstream_git_blob=up[source])
        if detail:r['evidence']=detail
        rows.append(r)
    for path in paths:
        raw=(ROOT/path).read_bytes();b=blob(raw);assert b==remote[path],path;relative='/'.join(path.split('/')[3:])
        if up.get(relative)==b:
            record(path,raw,'exact_whole_blob',relative,'fixed upstream path and identical complete Git blob');continue
        short=path.removeprefix(PREFIX)
        contiguous={
          'argv_count_locked/count_argc.c':'lib/argv_split.c',
          'strends_values_locked/strends.h':'include/linux/string.h',
          'strends_values_locked/strends_kunit.c':'lib/tests/string_kunit.c',
          'string_array_values_locked/string_array_kunit.c':'lib/tests/string_kunit.c',
          'string_search_early_stop_locked/strnchr_kunit.c':'lib/tests/string_kunit.c',
          'strnlen_early_nul_locked/string_test_strnlen.c':'lib/tests/string_kunit.c',
          'strscpy_early_nul_locked/sized_strscpy_pad.h':'include/linux/string.h',
          'strscpy_early_nul_locked/strscpy_kunit.c':'lib/tests/string_kunit.c',
        }
        if short in contiguous:
            orig=contiguous[short];whole=original(orig);assert raw in whole and blob(whole)==up[orig] and len(raw)<len(whole);record(path,raw,'exact_contiguous_excerpt_not_whole',orig,dict(upstream_sha256=sha(whole),byte_offset=whole.index(raw)));continue
        if short in ('nls_cp932_finite_locked/template.hepta','nls_eastasia_finite_locked/template.hepta'):
            record(path,raw,'authored_hia_template_not_upstream','', 'authored finite candidate generator template, not Linux source');continue
        if short=='nls_cp932_finite_locked/selected_source.txt':
            orig='fs/nls/nls_cp932.c';whole=original(orig);assert cp932.read(whole.decode())[3].encode()==raw and blob(whole)==up[orig];record(path,raw,'derived_exact_excerpt_concatenation_not_whole',orig,dict(upstream_sha256=sha(whole),generator='linux_nls_cp932_finite_generate_v1.read'));continue
        if short.startswith('nls_eastasia_finite_locked/') and short.endswith('_selected_source.txt'):
            tag=Path(short).name.split('_')[0];orig='fs/nls/nls_'+tag+'.c';whole=original(orig);assert east.read(whole.decode(),tag)[3].encode()==raw and blob(whole)==up[orig];record(path,raw,'derived_exact_excerpt_concatenation_not_whole',orig,dict(upstream_sha256=sha(whole),generator='linux_nls_eastasia_finite_generate_v1.read'));continue
        derived={'string_array_values_locked/string_array_macros.h':('include/linux/string.h',arrays.original(linux)[0]),'string_compare_early_stop_locked/strncmp_kunit.c':('lib/tests/string_kunit.c',comp.original(linux)[2]),'string_kunit_ordinary_shape_locked/string_kunit_selected.c':('lib/tests/string_kunit.c',shapes.original(linux))}
        if short in derived:
            orig,value=derived[short];whole=original(orig);assert value.encode()==raw and blob(whole)==up[orig];record(path,raw,'derived_exact_excerpt_concatenation_not_whole',orig,dict(upstream_sha256=sha(whole),generator='exact selected function/macro concatenation'));continue
        if short.startswith('nls_source_roster_locked/'):
            if short.endswith('/tree.txt'):
                exact=run('git','-C',str(linux),'ls-tree','-r',REV+':fs/nls');assert exact==raw;detail=dict(upstream_tree_sha=run('git','-C',str(linux),'rev-parse',REV+':fs/nls').decode().strip(),entries=len(exact.splitlines()))
            else:
                r=json.loads(raw);assert r['linux_revision']==REV;detail=dict(profiles=len(r['profiles']))
                for info in r['profiles'].values():
                    src='fs/nls/'+info['filename'];p=ROOT/'tests/linux_reference/nls_singlebyte_locked'/src;data=p.read_bytes();assert blob(data)==up[src]==info['git_blob'] and sha(data)==info['source_sha256'] and len(re.findall(rb'^static const unsigned char page[0-9a-f]+\[256\]',data,re.M))==info['reverse_pages']
            record(path,raw,'derived_verified_roster_or_tree_metadata_not_source','',detail);continue
        raise AssertionError(path)
    assert counts==dict(exact_whole_blob=105,exact_contiguous_excerpt_not_whole=8,derived_exact_excerpt_concatenation_not_whole=7,authored_hia_template_not_upstream=2,derived_verified_roster_or_tree_metadata_not_source=4),counts
    return dict(schema='heptakernel.ordinary-reference-provenance.v1',linux_revision=REV,base_commit=BASE,fixed_remote_commit=FIXED,upstream_tree_blob_leaves=len(up),reference_additions=len(rows),counts=counts,source_claim='only exact_whole_blob is whole upstream source; all other records explicitly classified; no repository-wide source equality, kernel KUnit or production claim',records=rows)
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--repo-tree',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux,a.repo_tree),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
