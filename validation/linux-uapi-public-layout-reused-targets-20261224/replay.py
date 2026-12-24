#!/usr/bin/env python3
"""Decode nine actual alternate layout target objects and compare prior 30."""
import io,json,struct,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'tools'))
import linux_uapi_public_layout_profiles as live
import linux_uapi_syscall_inventory as numeric
import linux_uapi_syscall_reused_target_profiles as reused
import linux_kconfig_evaluated as fixed
def flags(name,raw):
    actual=struct.unpack_from(('<' if raw[5]==1 else '>')+'I',raw,36 if raw[4]==1 else 48)[0]
    if name.startswith('mips') and (bool(actual&0x20)!=(name=='mips_n32_be') or name=='mips_o32_be' and not actual&0x1000):raise ValueError('MIPS ABI tag mismatch')
    if name=='arm_thumb_eabi_header' and actual>>24!=5:raise ValueError('ARM EABI tag mismatch')
    if name=='powerpc64_be' and actual!=2:raise ValueError('PowerPC64 ABI v2 tag mismatch')
    return actual
def replay(root):
    report=json.loads((root/'report.json').read_bytes());manifest=json.loads((root/'manifest.json').read_bytes())
    base=(root.parent/'linux-uapi-public-layout-profiles-20261224/report.json').read_bytes()
    if fixed.digest(base)!=report['prior_30_layout_report_sha256']:raise ValueError('prior exact 30 report differs')
    ref=json.loads(base)
    data=(root/'evidence.tar.xz').read_bytes()
    if len(data)!=manifest['archive_bytes'] or fixed.digest(data)!=manifest['archive_sha256']:raise ValueError('archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(manifest['members']) or any(not m.isfile() for m in t.getmembers()):raise ValueError('archive roster mismatch')
        members={n:t.extractfile(n).read() for n in names}
    if len(members)!=99 or any(len(v)!=manifest['members'][k]['bytes'] or fixed.digest(v)!=manifest['members'][k]['sha256'] for k,v in members.items()):raise ValueError('archive member mismatch')
    if set(report['profiles'])!=set(reused.REF):raise ValueError('actual target roster differs')
    for name,summary in report['profiles'].items():
        rep=members[name+'/report.json'];r=json.loads(rep)
        if fixed.digest(rep)!=summary['report_sha256'] or r['profile']!=name or r['initial']!=r['cold'] or not r['cold_raw_equal']:raise ValueError('profile identity/cold mismatch')
        exp,compiler,machine,cls,endian,_=live.physical_profile(name)
        suffix='-cross4' if exp=='um' else '' if exp=='arm' else '-cross2'
        _,prior,rows,headers=numeric.load_export(root.parent/f'linux-uapi-export-evaluated{suffix}-20261224',exp)
        if prior['initial']['installed_tree_sha256']!=r['original_export_tree_sha256']:raise ValueError('original export identity differs')
        prior_tool=prior['target_toolchain'];expected=prior_tool.get('gcc_sha256') or prior_tool['tools']['gcc']['sha256']
        if expected!=r['compiler_sha256'] or expected!=summary['compiler_sha256']:raise ValueError('compiler pin mismatch')
        index={x['installed_path']:x for x in rows}
        for f in ('layout.o','layout.c','values.json','dependencies.json','dependencies.mk'):
            if members[f'{name}/initial/{f}']!=members[f'{name}/cold/{f}']:raise ValueError('physical cold raw bytes differ')
        source=members[f'{name}/initial/layout.c']
        if source!=live.SOURCE or fixed.digest(source)!=r['source_sha256']:raise ValueError('constant source identity differs')
        deps=members[f'{name}/initial/dependencies.json'];used=json.loads(deps)
        if fixed.digest(deps)!=r['initial']['dependency_sha256'] or len(used)!=r['initial']['dependency_count'] or any(x!=index[x['installed_path']] for x in used):raise ValueError('actual header dependency differs')
        raw=members[f'{name}/initial/layout.o']
        if fixed.digest(raw)!=r['initial']['elf_sha256'] or flags(name,raw)!=r['actual_elf_flags']:raise ValueError('ELF digest/tag differs')
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'layout.o';p.write_bytes(raw)
            v=live.values(raw,p,(machine,cls,endian,1))
        if v!=r['initial']['values'] or v!=summary['values'] or v!=json.loads(members[name+'/initial/values.json']):raise ValueError('ELF constant values differ')
        prior_values=ref['profiles'][reused.REF[name]]['values']
        differences={f:{'prior':prior_values[f],'new':x} for f,x in v.items() if x!=prior_values[f]}
        if differences!=report['comparisons'][name]['differences'] or len(differences)!=report['comparisons'][name]['different_field_count']:raise ValueError('actual comparison differs')
    try:flags('mips_n32_be',members['mips_o32_be/initial/layout.o'])
    except ValueError:pass
    else:raise ValueError('wrong real O32 object accepted as N32')
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)/'layout.o';raw=members['s39031_header/initial/layout.o'];p.write_bytes(raw)
        try:live.values(raw,p,(22,2,2,1))
        except ValueError:pass
        else:raise ValueError('wrong s390x class label accepted')
    assert report['comparisons']['s39031_header']['different_field_count']==35
    assert report['total_target_layout_witnesses']==39 and report['total_field_observations']==4017
    print('PASS 9 alternate target layout witnesses x 103 fields, 18 prior real compiles, 99 archive members, same-number s39031 35 layout differences; wrong ABI/class rejected')
if __name__=='__main__':replay(ROOT)
