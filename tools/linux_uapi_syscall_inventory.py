#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual target-preprocessed Linux UAPI syscall constants, materialized into ELF data.

No target execution, dispatch implementation or Linux/HIA runtime claim.
"""
from __future__ import annotations
import argparse,io,json,os,re,shlex,shutil,struct,subprocess,tarfile,tempfile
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
    if name in ('__X32_SYSCALL_BIT','__ARM_NR_BASE'):return True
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
        if len(t)<3 or re.fullmatch(r'(?:[0-9]+|0[xX][0-9a-fA-F]+)',t[0]) is None:raise ValueError('unparsed original syscall table row')
        number=int(t[0],16) if t[0].lower().startswith('0x') else int(t[0])
        rows.append({'line':ln,'number':number,'abi':t[1],'name':t[2],'entry_fields':t[3:]})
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
        dep=execute([*common,'-M','-MT','hepta-nr','-x','c','-'],env,b'#include <asm/unistd.h>\n',root/'dependencies.stderr',timeout)
        normalized=dep.replace(str(hdr).encode(),b'<HEADERS>')
        (root/'dependencies.mk').write_bytes(normalized)
        text=normalized.decode('utf-8','strict').replace('\\\n',' ')
        if not text.startswith('hepta-nr:'):raise ValueError('actual target dependency roster missing')
        includes=[]
        for token in shlex.split(text.split(':',1)[1]):
            if not token.startswith('<HEADERS>/'):raise ValueError('target consumer dependency escaped installed headers')
            rel=uapi.canonical(token.removeprefix('<HEADERS>/'))
            if rel not in headers or rel in includes:raise ValueError('actual dependency path missing or duplicate')
            includes.append(rel)
        (root/'dependencies.json').write_bytes(fixed.json_bytes(includes))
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
                'object_sha256':fixed.digest(raw_obj),'values_sha256':fixed.digest((root/'values.json').read_bytes()),'dependencies_sha256':fixed.digest((root/'dependencies.json').read_bytes()),'dependencies_count':len(includes),
                'constant_count':len(values),'function_like_count':len(functions),'elf_identity':[machine,cls,endian,1]},values

def generator_commands(raw:bytes):
    result={}
    for line in raw.decode('utf-8','strict').splitlines():
        if '<LINUX>/scripts/syscallhdr.sh ' not in line:continue
        t=shlex.split(line)
        if len(t)<4 or Path(t[0]).name not in ('sh','bash') or t[1]!='<LINUX>/scripts/syscallhdr.sh':
            raise ValueError('unparsed original syscall header generator command')
        src,dest=t[-2:];args=t[2:-2]
        if not src.startswith('<LINUX>/'):raise ValueError('generator source path escaped pinned tree')
        src=uapi.canonical(src.removeprefix('<LINUX>/'));dest=uapi.canonical(dest)
        if not dest.endswith('.h') or dest in result:raise ValueError('duplicate or invalid original generator destination')
        opts={};i=0
        while i<len(args):
            flag=args[i]
            if flag in opts or flag not in ('--emit-nr','--abis','--offset','--prefix'):
                raise ValueError('unknown/duplicate original generator option')
            if flag=='--emit-nr':opts[flag]=True;i+=1;continue
            if i+1>=len(args) or re.fullmatch(r'[A-Za-z0-9_,]+',args[i+1]) is None:
                raise ValueError('unparsed generator option value')
            opts[flag]=args[i+1];i+=2
        result[dest]={'source_table_path':src,'destination':dest,'args':args,'options':opts}
    return result

def explicit_visible_rename(name:str,number:int,local:dict[str,int],values:dict[str,int],headers:dict,active:set,installed_rows:dict,generated_header:str):
    # A missing generated name can only be admitted when an actual active
    # original tracked wrapper explicitly includes that generated header,
    # defines one replacement macro and undefines the old name afterwards.
    if name in values:
        raise ValueError('explicit visible rename cannot replace a mismatched existing macro')
    found=[]
    for path in sorted(active):
        row=installed_rows[path]
        if row['source_kind']!='tracked_uapi':continue
        lines=headers[path].decode('utf-8','strict').splitlines()
        includes=[i for i,line in enumerate(lines) if re.fullmatch(r'\s*#\s*include\s+<'+re.escape(generated_header)+r'>\s*',line)]
        undefs=[i for i,line in enumerate(lines) if re.fullmatch(r'\s*#\s*undef\s+'+re.escape(name)+r'\s*',line)]
        if len(includes)!=1 or len(undefs)!=1 or undefs[0]<=includes[0]:continue
        for alias,value in values.items():
            if alias in local or metadata_name(alias) or value!=number:continue
            defs=[i for i,line in enumerate(lines) if re.match(r'\s*#\s*define\s+'+re.escape(alias)+r'(?:\s|$)',line) and i>includes[0]]
            if len(defs)!=1:continue
            found.append({'source_macro':name,'visible_macro':alias,'actual_number':number,'installed_wrapper_path':path,
                          'original_wrapper_path':row['input_path'],'original_wrapper_git_blob':row['input_git_blob'],
                          'include_line':lines[includes[0]],'explicit_define_line':lines[defs[0]],'explicit_undef_line':lines[undefs[0]]})
    if len(found)!=1:raise ValueError('missing explicit unique original visible rename for '+name)
    return found[0]

def regenerate_original_headers(source:Path,evidence:Path,out:Path,exp:str,values:dict[str,int],headers:dict,rows:list,tracked:dict,env:dict,timeout:int):
    summary,data=archive_data(evidence)
    common=generator_commands(data[f'{exp}/initial/headers_install.log.normalized'])
    cold=generator_commands(data[f'{exp}/cold/headers_install.log.normalized'])
    if not common or common!=cold:raise ValueError('original generator command roster absent/different cold')
    source_scope=json.loads(data['materialized-source.json']);idx={x['path']:x['oid'] for x in source_scope['rows']}
    fixed.verify_file(source,'scripts/syscallhdr.sh',tracked['scripts/syscallhdr.sh'])
    if idx['scripts/syscallhdr.sh']!=tracked['scripts/syscallhdr.sh'][2]:raise ValueError('generator script Git identity differs')
    active=set(json.loads((out/'initial/dependencies.json').read_bytes()));out_rows={r['input_path']:r for r in rows if r['source_kind']=='kbuild_generated_uapi'}
    reports=[];expected_active=set();matched=0;direct_matched=0;renames=[];installed_rows={r['installed_path']:r for r in rows}
    tables=out/'source-tables';tables.mkdir();links=out/'source-table-links';links.mkdir();generated=out/'generated';generated.mkdir();wrappers=out/'original-rename-wrappers';wrappers.mkdir()
    for dest,cmd in sorted(common.items()):
        if dest not in out_rows:
            raise ValueError('observed syscall header generator output not bound in actual export')
        row=out_rows[dest];rel=row['installed_path'];is_active=rel in active
        sp=cmd['source_table_path'];fixed.verify_file(source,sp,tracked[sp])
        if idx[sp]!=tracked[sp][2]:raise ValueError('original syscall source table Git identity differs')
        original_path=source/sp
        resolved_path=original_path.resolve(strict=True)
        try:resolved=resolved_path.relative_to(source).as_posix()
        except ValueError:raise ValueError('original syscall table symlink escaped pinned source') from None
        if tracked[resolved][0] not in ('100644','100755') or idx[resolved]!=tracked[resolved][2]:
            raise ValueError('resolved syscall table not bound to regular pinned source')
        fixed.verify_file(source,resolved,tracked[resolved]);raw=resolved_path.read_bytes()
        if fixed.blob(raw)!=tracked[resolved][2]:raise ValueError('resolved raw syscall table Git bytes differ')
        link_target=None
        if tracked[sp][0]=='120000':
            link_target=os.readlink(original_path);lb=os.fsencode(link_target)
            if fixed.blob(lb)!=tracked[sp][2]:raise ValueError('original syscall table symlink Git text differs')
            dst=links/sp;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(lb)
        elif resolved!=sp:raise ValueError('unexpected syscall table path indirection')
        src=tables/sp;src.parent.mkdir(parents=True,exist_ok=True);src.write_bytes(raw)
        target=generated/dest;target.parent.mkdir(parents=True,exist_ok=True)
        p=subprocess.run(['sh',str(source/'scripts/syscallhdr.sh'),*cmd['args'],str(source/sp),str(target)],env=env,capture_output=True,timeout=timeout)
        if p.returncode:raise ValueError('original syscallhdr regeneration failed')
        regen=target.read_bytes();ih=row['input_sha256']
        if fixed.digest(regen)!=ih or regen!=data['generated/'+ih+'.h']:raise ValueError('actual original regenerated syscall header raw bytes differ')
        allrows=parse_tbl(raw);opts=cmd['options'];abi=opts.get('--abis');selected=[r for r in allrows if abi is None or r['abi'] in abi.split(',')]
        prefix=opts.get('--prefix','');off=opts.get('--offset');offset=0
        if is_active and off is not None:
            if off not in values:raise ValueError('active generated ABI offset absent in actual target macros')
            offset=values[off]
        if is_active:
            local={'__NR_'+prefix+r['name']:offset+r['number'] for r in selected}
            if len(local)!=len(selected):raise ValueError('duplicate active generated syscall name')
            visible=set();local_renames=[]
            for n,v in local.items():
                if values.get(n)==v:
                    visible.add(n);direct_matched+=1
                elif n in values:
                    raise ValueError('actual present macro differs from original generated number: '+n)
                else:
                    rename=explicit_visible_rename(n,v,local,values,headers,active,installed_rows,rel)
                    path=rename['original_wrapper_path'];fixed.verify_file(source,path,tracked[path])
                    wrapper=(source/path).read_bytes()
                    if fixed.blob(wrapper)!=tracked[path][2] or idx[path]!=tracked[path][2] or tracked[path][2]!=rename['original_wrapper_git_blob']:
                        raise ValueError('explicit visible rename physical wrapper source Git identity differs')
                    lines=wrapper.decode('utf-8','strict').splitlines()
                    if not all(rename[k] in lines for k in ('include_line','explicit_define_line','explicit_undef_line')):
                        raise ValueError('explicit visible rename not present in actual original tracked wrapper')
                    saved=wrappers/path;saved.parent.mkdir(parents=True,exist_ok=True);saved.write_bytes(wrapper)
                    rename['original_wrapper_source_sha256']=fixed.digest(wrapper)
                    visible.add(rename['visible_macro']);local_renames.append(rename)
            if len(visible)!=len(local):raise ValueError('duplicate visible macro after explicit source rename')
            expected_active.update(visible);matched+=len(local);renames.extend(local_renames)
        reports.append({**cmd,'installed_path':rel,'active_in_real_target_dependency_list':is_active,
                        'source_table_git_blob':tracked[sp][2],'resolved_table_path':resolved,'resolved_table_git_blob':tracked[resolved][2],
                        'source_table_symlink_target':link_target,'source_table_content_sha256':fixed.digest(raw),'source_table_rows':len(allrows),'selected_table_rows':len(selected),
                        'actual_matched_active_rows':len(selected) if is_active else 0,'raw_generated_header_sha256':ih,
                        'offset_actual_value':offset if is_active else None,'original_generator_exit':p.returncode,
                        'original_generator_stdout_sha256':fixed.digest(p.stdout),'original_generator_stderr_sha256':fixed.digest(p.stderr)})
    if not expected_active or matched!=len(expected_active):raise ValueError('actual active generated syscall row scope missing or duplicates')
    extra={}
    for n,v in values.items():
        if n in expected_active:continue
        pat=re.compile(r'^\s*#\s*define\s+'+re.escape(n)+r'(?:\s|$)')
        definitions=[]
        for path in sorted(active):
            for line in headers[path].decode('utf-8','strict').splitlines():
                if pat.search(line):definitions.append({'installed_path':path,'definition':line})
        if not definitions:raise ValueError('additional target constant lacks actual included header definition: '+n)
        extra[n]={'value':v,'metadata':metadata_name(n),'definitions':definitions}
    return {'source_syscallhdr_git_blob':tracked['scripts/syscallhdr.sh'][2],'original_generator_commands':reports,
            'generated_headers_reproduced':len(reports),'active_generated_headers':sum(r['active_in_real_target_dependency_list'] for r in reports),
            'active_selected_table_rows':matched,'actual_matched_active_rows':matched,'direct_macro_name_matches':direct_matched,
            'explicit_visible_source_renames':renames,'additional_actual_header_macros':extra}

def qualify(source:Path,evidence:Path,out:Path,name:str,tool_path:str,lib_path:str|None,timeout:int):
    if name=='hexagon':raise ValueError('use separate explicit hexagon_v60 profile')
    if not 1<=timeout<=120:raise ValueError('timeout out of bounds')
    source=source.resolve(strict=True);out=out.resolve()
    if out.exists() or source==out or source in out.parents or out in source.parents:raise ValueError('fresh separate scope required')
    summary,old,rows,headers=load_export(evidence,name);exp,compiler,*_=profile(name)
    compiler_path=shutil.which(compiler,path=tool_path)
    if not compiler_path:raise ValueError('actual prior target compiler unavailable')
    expected=old['host_tools']['gcc']['sha256'] if exp in ('x86_64','i386') else old['target_toolchain']['tools']['clang' if exp=='hexagon' else 'gcc']['sha256']
    if fixed.digest(Path(compiler_path).resolve().read_bytes())!=expected:raise ValueError('different compiler from prior actual UAPI export')
    tracked=fixed.tracked_tree(source)
    out.mkdir(parents=True);env={'PATH':tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
    if lib_path:env['LD_LIBRARY_PATH']=lib_path
    a,values=evaluate_once(headers,out/'initial',name,env,timeout)
    b,cold=evaluate_once(headers,out/'cold',name,env,timeout)
    for f in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.mk','dependencies.json'):
        if (out/'initial'/f).read_bytes()!=(out/'cold'/f).read_bytes():raise ValueError('independent cold macro/ELF bytes differ')
    if a!=b or cold!=values:raise ValueError('independent cold numeric result differs')
    table=None
    if name in X86_TABLES:
        table,raw=x86_table_check(name,values,source,tracked);(out/'source-syscall.tbl').write_bytes(raw)
    generation=regenerate_original_headers(source,evidence,out,exp,values,headers,rows,tracked,env,timeout)

    aliases={}
    for macro,value in values.items():aliases.setdefault(str(value),[]).append(macro)
    groups=[{'number':int(n),'macros':v,'namespace_metadata_macros':[m for m in v if metadata_name(m)],
             'call_number_named_macros':[m for m in v if not metadata_name(m)]}
            for n,v in sorted(aliases.items(),key=lambda x:int(x[0])) if len(v)>1]
    metadata={n:v for n,v in values.items() if metadata_name(n)}
    private_or_arch_named={n:v for n,v in values.items() if not metadata_name(n) and n.startswith(('__ARM_NR_','__NR_riscv_','__NR_arc_','__NR_mips_','__NR_s390_','__NR_xtensa_'))}
    report={'schema':'heptakernel.linux-uapi-syscall-constant-inventory.v1','status':'PARTIAL_ACTUAL_TARGET_SYSCALL_CONSTANTS_NOT_RUNTIME',
            'linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,'profile':name,'source_export_arch':exp,
            'source_export_archive_sha256':summary['archive_sha256'],'source_installed_tree_sha256':old['initial']['installed_tree_sha256'],
            'prior_target_compiler_sha256':expected,'target_flags':list(profile(name)[5]),'initial':a,'cold':b,'cold_raw_outputs_equal':True,
            'values':values,'numeric_alias_groups':groups,'namespace_metadata':metadata,'private_or_arch_named_macros':private_or_arch_named,'source_table':table,'generated_syscall_headers':generation,
            'inventory_complete':False,'full_rewrite_complete':False,'target_executed':False,
            'limitations':['Actual target preprocessor definitions and compiler-emitted constant ELF bytes','Number presence and aliases not syscall dispatch/behavior or compatibility certification']}
    (out/'report.json').write_bytes(fixed.json_bytes(report));return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',choices=sorted(set(uapi.PROFILE)-{'hexagon'}|{'x32','hexagon_v60'}),required=True);p.add_argument('--tool-path',default=os.environ.get('PATH',os.defpath));p.add_argument('--library-path');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
    try:r=qualify(a.source,a.evidence,a.out,a.profile,a.tool_path,a.library_path,a.timeout)
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:print('REJECT: '+str(e));return 1
    print(json.dumps({'profile':r['profile'],'macros':r['initial']['constant_count'],'source_rows':r['generated_syscall_headers']['active_selected_table_rows'],'actual_matched':r['generated_syscall_headers']['actual_matched_active_rows']}));return 0
if __name__=='__main__':raise SystemExit(main())
