#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rejoin historical 63 actual Kconfig profiles and six independent named profiles."""
import argparse,io,json,runpy,tarfile
from pathlib import Path,PurePosixPath
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_inventory as inventory

OLD=('x86','cross','arm','cross2','cross3','cross4','um','csky')
NEW=(('mips64','mips','mips','loongson3_defconfig',''),('rv32','riscv','riscv','rv32_defconfig',''),
     ('ppc','powerpc','powerpc','ppc64_defconfig','64/'),('ppc','powerpc','powerpc','ppc44x_defconfig','32/'),
     ('sparc32','sparc','sparc','sparc32_defconfig',''),('um-i386','um','um','i386_defconfig:SUBARCH=i386',''))
def archived(directory):
    m=json.loads((directory/'manifest.json').read_bytes())
    data=b''.join(p.read_bytes() for p in sorted(directory.glob('evidence.tar.xz.part-*')))
    if len(data)!=m['archive_bytes'] or fixed.digest(data)!=m['archive_sha256']:raise ValueError('named archive digest mismatch')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as t:
        members=t.getmembers()
        if len(members)>40 or sum(x.size for x in members)>10*1024*1024 or any(not x.isfile() or PurePosixPath(x.name).is_absolute() or '..' in PurePosixPath(x.name).parts for x in members):raise ValueError('invalid named archive bounds')
        if len(members)!=len(set(x.name for x in members)):raise ValueError('duplicate archive member')
        rows={x.name:t.extractfile(x).read() for x in members}
    if set(rows)!=set(m['members']) or any(len(v)!=m['members'][k]['bytes'] or fixed.digest(v)!=m['members'][k]['sha256'] for k,v in rows.items()):raise ValueError('named member manifest mismatch')
    return rows
def assemble(root):
    profiles=[]; lexical=None
    for name in OLD:
        p=root/f'linux-kconfig-evaluated-{name}-20261224'
        got,scope=inventory.read_profiles(inventory.read_evidence(p))
        if lexical is None:lexical=scope
        elif lexical!=scope:raise ValueError('historical lexical identities differ')
        profiles.extend(got)
    orig,union,_=inventory.assemble(profiles,lexical)
    r6=root/'linux-kconfig-evaluated-inventory-r6-20261224'/'report.json'
    if fixed.json_bytes(orig)!=r6.read_bytes():raise ValueError('historical 63 report differs')
    old_profile_count=len(profiles)
    known={x['path']:x['oid'] for x in union}
    loaded={}
    receipts={}
    for name,arch,srcarch,profile,prefix in NEW:
        path=root/f'linux-kconfig-explicit-{name}-20261224'
        if name not in loaded:
            # Run the real checked-in independent offline proof for this named scope.
            runpy.run_path(str(path/'replay.py'))['main'](path)
            loaded[name]=(json.loads((path/'report.json').read_bytes()),archived(path))
            receipts[name]=fixed.digest((path/'report.json').read_bytes())
        report,rows=loaded[name]
        if prefix:report=report[prefix.rstrip('/')]
        if report['linux_commit']!=fixed.COMMIT or report['linux_root_tree']!=fixed.TREE or not report['independent_raw_equal'] or report['inventory_complete'] or report['full_rewrite_complete']:raise ValueError('named fixed source/profile invalid')
        a,b=report['passes']
        if any(a[k]!=b[k] for k in ('config_sha256','auto_conf_sha256','dependency_cmd_sha256','dependencies_sha256')) or a['upstream_passed']!=21 or b['upstream_passed']!=21:raise ValueError('named independent replay mismatch')
        deps=rows[prefix+'initial/dependencies.json']
        if deps!=rows[prefix+'cold/dependencies.json'] or fixed.digest(deps)!=a['dependencies_sha256']:raise ValueError('named cold dependency mismatch')
        deps=json.loads(deps)
        # Every observed source identity already has the pinned lexical or original evaluated
        # tree proof; unknown nonlexical rows cannot be silently introduced.
        for row in deps:
            if lexical.get(row['path'],known.get(row['path']))!=row['oid']:raise ValueError('named dependency not in verified pinned tree: '+row['path'])
        profiles.append({'arch':arch,'srcarch':srcarch,'profile':profile,'dependencies_sha256':a['dependencies_sha256'],'dependencies':deps})
    result,union,membership=inventory.assemble(profiles,lexical)
    result['prior_historical_report_sha256']=fixed.digest(r6.read_bytes())
    result['prior_historical_profile_count']=old_profile_count
    result['named_profile_count']=len(NEW)
    result['named_receipt_sha256']=receipts
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--validation-root',type=Path,required=True);p.add_argument('--expect',type=Path);p.add_argument('--out',type=Path)
    a=p.parse_args()
    r=assemble(a.validation_root)
    raw=fixed.json_bytes(r)
    if a.expect and raw!=a.expect.read_bytes():raise ValueError('aggregate exact report mismatch')
    if a.out:
        with a.out.open('xb') as f:f.write(raw)
    print(json.dumps(r['counts'],sort_keys=True))
