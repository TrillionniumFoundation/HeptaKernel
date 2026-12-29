#!/usr/bin/env python3
"""Independent ELF/header identity verifier; no target execution."""
import hashlib,io,json,struct,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'tools'))
import linux_uapi_public_layout_profiles as live
import linux_uapi_syscall_inventory as numeric
import linux_kconfig_evaluated as fixed

GROUP={
 **{n:'' for n in ('x86_64','i386','x32','arm64','riscv','riscv32','arm','arm_oabi_header')},
 **{n:'-cross2' for n in ('powerpc','powerpc32_be','s390','mips','mips_o32','mips_n32','loongarch','loongarch32_llvm_header')},
 **{n:'-cross3' for n in ('alpha','sparc32','sparc64','m68k','parisc','sh','arc')},
 **{n:'-cross4' for n in ('parisc64','openrisc','nios2','microblaze','csky','um')},
 'hexagon_v60':'-hexagon-v60'}
def flags(name,raw):
    actual=struct.unpack_from(('<' if raw[5]==1 else '>')+'I',raw,36 if raw[4]==1 else 48)[0]
    if name.startswith('mips') and (bool(actual&0x20)!=(name=='mips_n32') or name=='mips_o32' and not actual&0x1000):raise ValueError('MIPS ABI tag mismatch')
    if name=='arm_oabi_header' and actual>>24!=0 or name=='arm' and actual>>24!=5:raise ValueError('ARM EABI tag mismatch')
    if name=='loongarch32_llvm_header' and actual!=65 or name=='hexagon_v60' and actual!=96:raise ValueError('explicit target ISA/ABI tag mismatch')
    return actual
def replay(root):
    report=json.loads((root/'report.json').read_bytes());manifest=json.loads((root/'manifest.json').read_bytes())
    data=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
    if len(data)!=manifest['archive_bytes'] or fixed.digest(data)!=manifest['archive_sha256']:raise ValueError('archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(manifest['members']) or any(not m.isfile() for m in t.getmembers()):raise ValueError('archive roster mismatch')
        members={n:t.extractfile(n).read() for n in names}
    if any(len(v)!=manifest['members'][k]['bytes'] or fixed.digest(v)!=manifest['members'][k]['sha256'] for k,v in members.items()):raise ValueError('archive member mismatch')
    if set(report['profiles'])!=set(GROUP) or len(members)!=331:raise ValueError('actual target roster differs')
    for name,summary in report['profiles'].items():
        rep=members[name+'/report.json'];r=json.loads(rep)
        if fixed.digest(rep)!=summary['report_sha256'] or r['profile']!=name or r['initial']!=r['cold'] or not r['cold_raw_equal']:raise ValueError('profile identity/cold mismatch')
        exp,compiler,machine,cls,endian,_=live.physical_profile(name)
        directory=root.parent/f'linux-uapi-export-evaluated{GROUP[name]}-20261224'
        _,prior,rows,headers=numeric.load_export(directory,'hexagon_v60' if exp=='hexagon' else exp)
        if prior['initial']['installed_tree_sha256']!=r['original_export_tree_sha256']:raise ValueError('original export identity mismatch')
        prior_tool=prior['target_toolchain']
        expected=prior_tool.get('gcc_sha256') or prior_tool['tools']['clang' if compiler=='clang' and name!='loongarch32_llvm_header' else 'gcc']['sha256']
        if name=='loongarch32_llvm_header':
            pinraw=(root.parent/'linux-uapi-syscall-loongarch32-llvm-header-20261224/report.json').read_bytes()
            if fixed.digest(pinraw)!='a36e87d059e2e51a6bc269dc4c522655c36df002e18de4f083572cfe520482e0':raise ValueError('wrong alternate compiler pin')
            pin=json.loads(pinraw)
            if pin['prior_export_compiler_sha256']!=expected:raise ValueError('original compiler pin mismatch')
            expected=pin['actual_alternate_compiler_sha256']
        if expected!=r['compiler_sha256'] or expected!=summary['compiler_sha256']:raise ValueError('compiler pin mismatch')
        index={x['installed_path']:x for x in rows}
        for f in ('layout.o','layout.c','values.json','dependencies.json','dependencies.mk'):
            if members[f'{name}/initial/{f}']!=members[f'{name}/cold/{f}']:raise ValueError('physical cold raw bytes differ')
        source=members[f'{name}/initial/layout.c']
        if source!=live.SOURCE or fixed.digest(source)!=r['source_sha256']:raise ValueError('constant source identity differs')
        deps=members[f'{name}/initial/dependencies.json']
        used=json.loads(deps)
        if fixed.digest(deps)!=r['initial']['dependency_sha256'] or len(used)!=r['initial']['dependency_count'] or any(x!=index[x['installed_path']] for x in used):raise ValueError('prior actual header dependency identity differs')
        raw=members[f'{name}/initial/layout.o']
        if fixed.digest(raw)!=r['initial']['elf_sha256'] or flags(name,raw)!=r['actual_elf_flags']:raise ValueError('ELF artifact digest/tag differs')
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'layout.o';p.write_bytes(raw)
            v=live.values(raw,p,(machine,cls,endian,1))
        if v!=r['initial']['values'] or v!=summary['values'] or v!=json.loads(members[name+'/initial/values.json']):raise ValueError('actual ELF constant data differs')
    raw=members['prior-raw-layout-reference.json']
    if fixed.digest(raw)!=report['raw_reference_sha256'] or hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=report['raw_reference_git_blob']:raise ValueError('prior raw reference blob differs')
    reference=json.loads(raw)['profiles'];mapping={'mips_n64':'mips','s390x':'s390'}
    keys={'old_timeval_sec_width':'old_timeval_tv_sec_width','old_timeval_usec_width':'old_timeval_tv_usec_width','old_timeval_sec_offset':'old_timeval_tv_sec_offset','old_timeval_usec_offset':'old_timeval_tv_usec_offset'}
    count=0
    for n,v in reference.items():
        actual=report['profiles'][mapping.get(n,n)]['values']
        if any(actual[keys.get(k,k)]!=x for k,x in v['target'].items()):raise ValueError('old raw/exported header shape differs')
        count+=len(v['target'])
    if count!=160 or report['raw_to_exported_matched_fields']!=count:raise ValueError('prior shape denominator differs')
    try:flags('mips_n32',members['mips_o32/initial/layout.o'])
    except ValueError:pass
    else:raise ValueError('wrong real MIPS O32 object accepted as N32')
    if report['profiles']['sparc64']['values']['old_timeval_tv_usec_width']==report['profiles']['x86_64']['values']['old_timeval_tv_usec_width']:raise ValueError('wrong generic LP64 control absent')
    print('PASS 30 actual target profiles x 103 fields, 60 prior real compiles, 331 archive members, 160 old raw/exported matches, MIPS wrong ABI rejected')
if __name__=='__main__':replay(ROOT)
