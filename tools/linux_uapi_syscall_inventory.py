#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual target-preprocessed Linux UAPI syscall constants, materialized into ELF data.

No target execution, dispatch implementation or Linux/HIA runtime claim.
"""
from __future__ import annotations
import argparse,io,json,os,re,shutil,struct,subprocess,tarfile,tempfile
from pathlib import Path,PurePosixPath
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross
import linux_uapi_export_evaluated as uapi

X86_TABLES={
 'x86_64':('arch/x86/entry/syscalls/syscall_64.tbl',('common','64'),0),
 'i386':('arch/x86/entry/syscalls/syscall_32.tbl',('i386',),0),
 'x32':('arch/x86/entry/syscalls/syscall_64.tbl',('common','x32'),0x40000000),
}

def profile(name:str):
    if name=='x32':return ('x86_64','gcc',62,1,1,('-mx32',))
    exp='hexagon' if name=='hexagon_v60' else name
    if exp not in uapi.PROFILE:raise ValueError('unsupported genuine target syscall macro request')
    _,compiler,machine,cls,endian,_,flags=uapi.PROFILE[exp]
    return exp,compiler,machine,cls,endian,flags

def archive_data(directory:Path):
    manifest=json.loads((directory/'manifest.json').read_bytes());summary=json.loads((directory/'summary.json').read_bytes())
    parts=[]
    for part in manifest['parts']:
        name=part['path']
        if PurePosixPath(name).name!=name:raise ValueError('unsafe archive part')
        raw=(directory/name).read_bytes()
        if len(raw)!=part['bytes'] or fixed.digest(raw)!=part['sha256']:raise ValueError('archive part mismatch')
        parts.append(raw)
    packed=b''.join(parts)
    if len(packed)>20*1024*1024 or fixed.digest(packed)!=manifest['archive_sha256'] or fixed.digest(packed)!=summary['archive_sha256']:
        raise ValueError('archive digest mismatch')
    with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as t:
        members=t.getmembers()
        if len(members)>20000 or sum(m.size for m in members)>80*1024*1024 or len({m.name for m in members})!=len(members) or not all(m.isfile() and not PurePosixPath(m.name).is_absolute() and '..' not in PurePosixPath(m.name).parts for m in members):
            raise ValueError('unsafe archive members')
        data={m.name:t.extractfile(m).read() for m in members}
    if set(data)!=set(manifest['members']) or any(fixed.digest(raw)!=manifest['members'][p] for p,raw in data.items()):
        raise ValueError('archive member identity mismatch')
    return summary,data

def load_export(directory:Path,name:str):
    exp,*_=profile(name);summary,data=archive_data(directory);rep=json.loads(data[exp+'/report.json'])
    expected='PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT_HEXAGON_EXPLICIT_V60' if name=='hexagon_v60' else 'PARTIAL_EVALUATED_ORIGINAL_UAPI_HEADER_EXPORT'
    if rep['status']!=expected or rep['arch']!=exp or rep['linux_commit']!=fixed.COMMIT or rep['linux_root_tree']!=fixed.TREE or rep['inventory_complete'] or rep['full_rewrite_complete'] or not rep['cold_raw_headers_equal'] or not rep['cold_target_object_equal']:
        raise ValueError('recorded target-qualified export identity differs')
    raw=data[exp+'/initial/rows.json']
    if raw!=data[exp+'/cold/rows.json'] or fixed.digest(raw)!=rep['initial']['rows_sha256']:
        raise ValueError('prior actual cold UAPI row identity differs')
    rows=json.loads(raw);headers={}
    for row in rows:
        rel=uapi.canonical(row['installed_path']);h=row['installed_sha256']
        if rel in headers or not rel.endswith('.h'):raise ValueError('invalid duplicate installed header')
        value=data['headers/'+h+'.h']
        if fixed.digest(value)!=h:raise ValueError('header content differs')
        headers[rel]=value
    if fixed.digest(fixed.json_bytes({p:fixed.digest(b) for p,b in headers.items()}))!=rep['initial']['installed_tree_sha256'] or len(headers)!=rep['initial']['count']:
        raise ValueError('restored header tree identity differs')
    return summary,rep,rows,headers

#define parser uses a closed identifier grammar, never evals external macros.
MACRO=re.compile(r'^#define\s+([A-Za-z_][A-Za-z0-9_]*)(\([^)]*\))?\s*(.*)$')
def wanted(name:str):
    return name.startswith(('__NR_','__NR3264_','__ARM_NR_')) or name=='__X32_SYSCALL_BIT'
def metadata_name(name:str):
    if name=='__X32_SYSCALL_BIT':return True
    if not name.startswith('__NR_'):return False
    n=name.removeprefix('__NR_')
    return n in {'syscalls','arch_specific_syscall','Linux','SYSCALL_BASE','OABI_SYSCALL_BASE','SYSCALL_MASK'} or n.endswith(('_syscalls','_Linux','_BASE','_MASK'))

def macro_roster(raw:bytes):
    constants={};function_like={}
    for line in raw.decode('utf-8','strict').splitlines():
        m=MACRO.fullmatch(line)
        if not m or not wanted(m[1]):continue
        name,params,value=m.groups()
        if name in constants or name in function_like:raise ValueError('duplicate target macro')
        if params is not None:function_like[name]={'params':params,'replacement':value}
        elif value:constants[name]=value
        else:raise ValueError('empty target syscall macro')
    if not constants or '__NR_read' not in constants:raise ValueError('actual target syscall macro roster missing')
    return dict(sorted(constants.items())),dict(sorted(function_like.items()))

def section_values(raw:bytes, expected:tuple, count:int):
    ident=cross.elf_identity(raw)
    if ident!=expected:raise ValueError('actual consumer ELF target differs')
    cls,endian=ident[1:3];fmt='<' if endian==1 else '>'
    if cls==1:
        off=struct.unpack_from(fmt+'I',raw,32)[0];entsize,num,names=struct.unpack_from(fmt+'HHH',raw,46);sfmt=fmt+'IIIIIIIIII'
    else:
        off=struct.unpack_from(fmt+'Q',raw,40)[0];entsize,num,names=struct.unpack_from(fmt+'HHH',raw,58);sfmt=fmt+'IIQQQQIIQQ'
    if not 0<num<=4096 or not 0<names<num or entsize!=struct.calcsize(sfmt) or off+num*entsize>len(raw):
        raise ValueError('invalid relocation object section table')
    rows=[struct.unpack_from(sfmt,raw,off+i*entsize) for i in range(num)]
    name_row=rows[names];a,n=name_row[4:6]
    if a+n>len(raw) or name_row[1]!=3:raise ValueError('invalid ELF section names')
    strings=raw[a:a+n];hits=[]
    for i,row in enumerate(rows):
        start=row[0];end=strings.find(b'\0',start)
        if start>=len(strings) or end<0:raise ValueError('invalid ELF section name')
        if strings[start:end]==b'.hepta_nr':hits.append(i)
    if len(hits)!=1:raise ValueError('missing/duplicate syscall value section')
    i=hits[0];row=rows[i];a,n=row[4:6]
    if row[1]!=1 or row[2]&1 or not row[2]&2 or n!=count*8 or a+n>len(raw):
        raise ValueError('syscall constant section identity mismatch')
    if any(r[1] in (4,9) and r[7]==i and r[5]>0 for r in rows):
        raise ValueError('syscall constants unexpectedly have relocations')
    values=list(struct.unpack(fmt+'Q'*count,raw[a:a+n]))
    if any(v>0xffffffff for v in values):raise ValueError('target number outside unsigned 32-bit inventory')
    return values

def parse_tbl(raw:bytes):
    rows=[]
    for ln,line in enumerate(raw.decode('utf-8','strict').splitlines(),1):
        t=line.split('#',1)[0].split()
        if not t:continue
        if len(t)<3 or re.fullmatch(r'[0-9]+',t[0]) is None:raise ValueError('unparsed original syscall table row')
        rows.append({'line':ln,'number':int(t[0]),'abi':t[1],'name':t[2],'entry_fields':t[3:]})
    return rows

def x86_table_check(name:str,values:dict[str,int],source:Path,tracked:dict):
    path,abis,base=X86_TABLES[name];fixed.verify_file(source,path,tracked[path]);raw=(source/path).read_bytes();allrows=parse_tbl(raw)
    selected=[r for r in allrows if r['abi'] in abis]
    if len({r['name'] for r in selected})!=len(selected):raise ValueError('ambiguous original ABI source row')
    missing=[r for r in selected if values.get('__NR_'+r['name'])!=base+r['number']]
    if missing:raise ValueError('actual compiler disagrees with selected original x86 ABI table: '+','.join(r['name'] for r in missing[:8]))
    if name=='x32' and values.get('__X32_SYSCALL_BIT')!=base:raise ValueError('actual x32 tag bit differs')
    return {'path':path,'git_blob':tracked[path][2],'all_rows':allrows,'selected_abi_tags':list(abis),'selected_rows':len(selected),
            'observed_matching_selected_rows':len(selected),'offset':base,'special_abi_x32_rows':sum(r['abi']=='x32' for r in selected)},raw

def execute(argv,env,source,log,timeout):
    p=subprocess.run(argv,env=env,input=source,capture_output=True,timeout=timeout)
    log.write_bytes(p.stderr)
    if p.returncode:raise ValueError('actual compiler command failed: '+str(argv[0]))
    return p.stdout

def evaluate_once(headers:dict,root:Path,name:str,env:dict,timeout:int):
    exp,compiler,machine,cls,endian,flags=profile(name)
    root.mkdir();(root/'home').mkdir();env={**env,'HOME':str(root/'home')}
    with tempfile.TemporaryDirectory(prefix='headers-',dir=root) as td:
        hdr=Path(td)
        for path,raw in headers.items():
            p=hdr/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        if {p.relative_to(hdr).as_posix():fixed.digest(p.read_bytes()) for p in hdr.rglob('*') if p.is_file()}!={p:fixed.digest(b) for p,b in headers.items()}:
            raise ValueError('restored physical header tree differs')
        common=[compiler,*flags,'-ffreestanding','-fno-pic','-nostdinc','-isystem',str(hdr)]
        raw=execute([*common,'-dM','-E','-x','c','-'],env,b'#include <asm/unistd.h>\n',root/'macros.stderr',timeout)
        (root/'macros.txt').write_bytes(raw);constants,functions=macro_roster(raw)
        names=list(constants)
        expanded=('#include <asm/unistd.h>\n'+''.join(f'HEPTA_ROW("{n}", ({n}))\n' for n in names)).encode()
        read=execute([*common,'-E','-P','-x','c','-'],env,expanded,root/'expanded.stderr',timeout);(root/'expanded.txt').write_bytes(read)
        program=('#include <asm/unistd.h>\n_Static_assert(sizeof(unsigned long long)==8,"8-byte syscall inventory");\n'
                 '__attribute__((used,section(".hepta_nr"))) const unsigned long long hepta_nr[] = {\n'
                 +''.join(f' (unsigned long long)({n}),\n' for n in names)+'};\n').encode()
        (root/'constants.c').write_bytes(program)
        execute([*common,'-Werror','-x','c','-c','-','-o',str(root/'constants.o')],env,program,root/'compile.stderr',timeout)
        raw_obj=(root/'constants.o').read_bytes();values=dict(zip(names,section_values(raw_obj,(machine,cls,endian,1),len(names)),strict=True))
        (root/'values.json').write_bytes(fixed.json_bytes({'definitions':constants,'function_like':functions,'values':values}))
        return {'macro_sha256':fixed.digest(raw),'expanded_sha256':fixed.digest(read),'compile_source_sha256':fixed.digest(program),
                'object_sha256':fixed.digest(raw_obj),'values_sha256':fixed.digest((root/'values.json').read_bytes()),
                'constant_count':len(values),'function_like_count':len(functions),'elf_identity':[machine,cls,endian,1]},values

def qualify(source:Path,evidence:Path,out:Path,name:str,tool_path:str,lib_path:str|None,timeout:int):
    if name not in X86_TABLES:raise ValueError('original full-table matching gate not yet available for this target')
    if not 1<=timeout<=120:raise ValueError('timeout out of bounds')
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or source==out or source in out.parents or out in source.parents:raise ValueError('fresh separate scope required')
    summary,old,rows,headers=load_export(evidence,name);exp,compiler,*_=profile(name)
    compiler_path=shutil.which(compiler,path=tool_path)
    if not compiler_path:raise ValueError('actual prior target compiler unavailable')
    expected=old['host_tools']['gcc']['sha256'] if exp in ('x86_64','i386') else old['target_toolchain']['tools']['gcc']['sha256']
    if fixed.digest(Path(compiler_path).resolve().read_bytes())!=expected:raise ValueError('different compiler from prior actual UAPI export')
    tracked=fixed.tracked_tree(source)
    out.mkdir(parents=True);env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    a,values=evaluate_once(headers,out/'initial',name,env,timeout)
    b,cold=evaluate_once(headers,out/'cold',name,env,timeout)
    for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json'):
        if (out/'initial'/f).read_bytes()!=(out/'cold'/f).read_bytes():raise ValueError('independent cold macro/ELF bytes differ')
    if a!=b or cold!=values:raise ValueError('independent cold numeric result differs')
    table,raw=x86_table_check(name,values,source,tracked);(out/'source-syscall.tbl').write_bytes(raw)
    aliases={}
    for macro,value in values.items():aliases.setdefault(str(value),[]).append(macro)
    groups=[{'number':int(n),'macros':v,'namespace_metadata_macros':[m for m in v if metadata_name(m)],
             'call_number_named_macros':[m for m in v if not metadata_name(m)]}
            for n,v in sorted(aliases.items(),key=lambda x:int(x[0])) if len(v)>1]
    metadata={n:v for n,v in values.items() if metadata_name(n)}
    private_or_arch_named={n:v for n,v in values.items() if n.startswith(('__ARM_NR_','__NR_riscv_','__NR_arc_','__NR_mips_','__NR_s390_','__NR_xtensa_'))}
    report={'schema':'heptakernel.linux-uapi-syscall-constant-inventory.v1','status':'PARTIAL_ACTUAL_TARGET_SYSCALL_CONSTANTS_NOT_RUNTIME',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'profile':name,'source_export_arch':exp,
            'source_export_archive_sha256':summary['archive_sha256'],'source_installed_tree_sha256':old['initial']['installed_tree_sha256'],
            'prior_target_compiler_sha256':expected,'target_flags':list(profile(name)[5]),'initial':a,'cold':b,'cold_raw_outputs_equal':True,
            'values':values,'numeric_alias_groups':groups,'namespace_metadata':metadata,'private_or_arch_named_macros':private_or_arch_named,'source_table':table,
            'inventory_complete':False,'full_rewrite_complete':False,'target_executed':False,
            'limitations':['Actual target preprocessor definitions and compiler-emitted constant ELF bytes','Number presence and aliases not syscall dispatch/behavior or compatibility certification']}
    (out/'report.json').write_bytes(fixed.json_bytes(report));return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',choices=X86_TABLES,required=True);p.add_argument('--tool-path',default=os.environ.get('PATH',os.defpath));p.add_argument('--library-path');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
    try:r=qualify(a.source,a.evidence,a.out,a.profile,a.tool_path,a.library_path,a.timeout)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps({'profile':r['profile'],'macros':r['initial']['constant_count'],'source_rows':r['source_table']['selected_rows'],'actual_matched':r['source_table']['observed_matching_selected_rows']}));return 0
if __name__=='__main__':raise SystemExit(main())
