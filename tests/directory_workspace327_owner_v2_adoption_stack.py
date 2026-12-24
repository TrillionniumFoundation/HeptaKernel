#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Final ELF/rel32 and complete caller-stack binding for adoption only."""
from __future__ import annotations
import argparse,json,shutil,struct,subprocess,sys,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_build as build
import directory_workspace327_owner_v2_adoption_reference as layout
import directory_workspace327_owner_v2_atomic_stack as atomic
identity,sha,elf=build.identity,build.sha,build.elf
SOURCE=ROOT/'tests/fixtures/directory_workspace327_owner_v2_adoption.S'
SCRIPT=ROOT/'tests/fixtures/directory_workspace327_owner_v2_adoption.ld'
SCHEMA='heptakernel.directory-workspace327-owner-v2-adoption-linked.v1'
ENTRIES=('directory327_boot_admit','directory327_adoption_prepare','directory327_lease_diagnostics','directory327_diagnostic_main')
KERNEL=build.KERNEL_EXPORTS
def write(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def sections32(raw):
    assert raw[:6]==b'\x7fELF\x01\x01'
    off=struct.unpack_from('<I',raw,32)[0];width,count,strings=struct.unpack_from('<HHH',raw,46)
    assert width==40 and count>0
    rows=[struct.unpack_from('<10I',raw,off+i*40) for i in range(count)]
    names=raw[rows[strings][4]:rows[strings][4]+rows[strings][5]]
    result={}
    for index,row in enumerate(rows):
        at,typ,flags,address,file_at,size,link,info,align,entsize=row
        name=names[at:names.find(b'\0',at)].decode()
        assert name not in result or not name
        result[name]=dict(index=index,type=typ,flags=flags,address=address,offset=file_at,size=size,
          data=raw[file_at:file_at+size] if typ!=8 else b'',alignment=align)
    return result

def programs(raw):
    bits=raw[4]
    if bits==2:
        entry=struct.unpack_from('<Q',raw,24)[0];off=struct.unpack_from('<Q',raw,32)[0]
        width,count=struct.unpack_from('<HH',raw,54);assert width==56
        unpack=lambda at:struct.unpack_from('<IIQQQQQQ',raw,at)
    else:
        assert bits==1;entry=struct.unpack_from('<I',raw,24)[0];off=struct.unpack_from('<I',raw,28)[0]
        width,count=struct.unpack_from('<HH',raw,42);assert width==32
        def unpack(at):
            typ,file_at,vaddr,paddr,filesz,memsz,flags,align=struct.unpack_from('<8I',raw,at)
            return typ,flags,file_at,vaddr,paddr,filesz,memsz,align
    result=[]
    for i in range(count):
        typ,flags,file_at,vaddr,paddr,filesz,memsz,align=unpack(off+i*width)
        if typ!=1:continue
        assert vaddr==paddr and filesz<=memsz and file_at+filesz<=len(raw)
        assert align in (1,4096) and (vaddr-file_at)%align==0
        result.append(dict(first=vaddr,last=vaddr+memsz,flags=flags,filesz=filesz,
          memsz=memsz,bytes_sha256=sha(raw[file_at:file_at+filesz])))
    assert len(result)==6
    assert all(a['last']<=b['first'] for a,b in zip(result,result[1:]))
    return entry,result

def match_images(elf64,elf32):
    a,b=Path(elf64).read_bytes(),Path(elf32).read_bytes()
    assert struct.unpack_from('<HHI',a,16)==(2,62,1)
    assert struct.unpack_from('<HHI',b,16)==(2,3,1)
    pa=elf(a);sa=pa['sections'];sb=sections32(b)
    an={n for n,r in sa.items() if r['flags']&2};bn={n for n,r in sb.items() if r['flags']&2}
    assert an==bn=={'.multiboot','.text.boot','.data.boot','.stack','.contexts','.text','.rodata','.bootstrap','.protected'}
    rows={}
    for n in sorted(an):
        x,y=sa[n],sb[n]
        assert all(x[k]==y[k] for k in ('type','flags','address','size','alignment')),(n,x,y)
        if x['type']!=8:assert x['data']==y['data']
        rows[n]=dict(address=x['address'],bytes=x['size'],type=x['type'],flags=x['flags'],
          sha256=None if x['type']==8 else sha(x['data']))
    ae,ap=programs(a);be,bp=programs(b);assert ae==be==pa['symbols']['_start']['value']
    assert ap==bp
    ranges=[(r['first'],r['last'],r['flags']) for r in ap]
    assert ranges[0][0]==0x100000 and ranges[0][1]<=0x200000
    assert ranges[1]==(0x200000,0x210000,6)
    assert ranges[2]==(0x220000,0x2f1000,6)
    assert ranges[3][0]==0x300000 and ranges[3][1]<=0x3f0000 and ranges[3][2]==5
    assert ranges[4]==(0x3f0000,0x3f3000,6) and ranges[5]==(0x400000,0x5de000,6)
    assert pa['symbols']['__kernel_end']['value']==layout.RESIDENT_END
    assert sa['.hia.abi']['flags']==0
    assert all(not n or s['section']!=0 for n,s in pa['symbols'].items())
    return dict(elf64=identity(elf64),elf32=identity(elf32),entry=ae,allocated_sections=rows,
      load_segments=ap,all_allocated_bytes_identical=True,payload_outside_ELF_load_segments=True)

def bind_texts(graph,renamed,fixture,linked):
    final=elf(Path(linked).read_bytes());fs=final['sections'];symbols=final['symbols']
    bound={};intervals=[];metadata=[]
    for role in build.LINK_ORDER:
        row=graph['objects'][role];raw,parsed,exports,records=build.inspect_object(row,role)
        text=parsed['sections']['.text']
        bases={symbols[n]['value']-v['value'] for n,v in exports.items()};assert len(bases)==1;base=bases.pop()
        expected=bytearray(text['data']);calls=[]
        rela=parsed['sections'].get('.rela.text',dict(data=b'',size=0))
        for at in range(0,rela['size'],24):
            off,info,add=struct.unpack_from('<QQq',rela['data'],at);name=parsed['records'][info>>32]['name']
            assert info&0xffffffff==4 and add==-4 and name in build.ROLE_IMPORT_SITES[role]
            dest=symbols[name]['value'];disp=dest+add-base-off
            assert expected[off-1]==0xe8 and expected[off:off+4]==bytes(4)
            struct.pack_into('<i',expected,off,disp);calls.append(dict(offset=off,target=name,address=dest))
        start=base-fs['.text']['address'];assert start>=0
        assert fs['.text']['data'][start:start+len(expected)]==expected
        for n,s in exports.items():assert symbols[n]['size']==s['size']
        intervals.append((base,base+len(expected)));metadata.append(parsed['sections']['.hia.abi']['data'])
        bound[role]=dict(base=base,bytes=len(expected),original_sha256=sha(text['data']),loaded_sha256=sha(expected),relocations=calls)
    for role,public in KERNEL.items():
        row=graph['privileged_objects'][role];original=elf(Path(row['path']).read_bytes())
        altered=elf(Path(renamed[role]['path']).read_bytes());ot=original['sections']['.text']
        assert altered['sections']['.text']['data']==ot['data']
        assert set(n for n,r in altered['symbols'].items() if r['info']==18)=={public}
        expected=dict(original['symbols']['f0']);actual=dict(altered['symbols'][public])
        expected.pop('name',None);actual.pop('name',None);assert expected==actual
        base=symbols[public]['value']-original['symbols']['f0']['value']
        at=base-fs['.text']['address'];assert at>=0 and fs['.text']['data'][at:at+ot['size']]==ot['data']
        assert not [r for r in original['sections'].values() if r['type'] in (4,9) and r['size']]
        intervals.append((base,base+ot['size']))
        bound[role]=dict(base=base,bytes=ot['size'],original_sha256=sha(ot['data']),loaded_sha256=sha(ot['data']),
          original=identity(row['path']),renamed=renamed[role],export=public,privileged_host_loads=0)
    assert fs['.hia.abi']['data']==b''.join(metadata)
    source=elf(Path(fixture).read_bytes());by_index={r['index']:n for n,r in source['sections'].items()}
    bases={n:fs[n]['address'] for n in ('.multiboot','.text.boot','.data.boot')}
    bases['.text.adoption']=symbols['directory327_boot_admit']['value']-source['symbols']['directory327_boot_admit']['value']
    bases['.rodata.adoption']=symbols['directory327_lease_config']['value']-source['symbols']['directory327_lease_config']['value']
    def target(row):
        if row['section']==0:return symbols[row['name']]['value']
        if row['section']==0xfff1:return row['value']
        return bases[by_index[row['section']]]+row['value']
    fixture_rows={}
    for name,base in bases.items():
        raw_section=source['sections'][name];expected=bytearray(raw_section['data']);relocations=[]
        for relname,rel in source['sections'].items():
            if rel['type']!=4 or not rel['size'] or relname!='.rela'+name:continue
            for at in range(0,rel['size'],24):
                off,info,add=struct.unpack_from('<QQq',rel['data'],at);typ=info&0xffffffff;symbol=source['records'][info>>32]
                value=target(symbol)+add
                if typ in (2,4):value-=base+off
                assert typ in (1,2,4,10,11)
                fmt={1:'<Q',2:'<i',4:'<i',10:'<I',11:'<i'}[typ]
                struct.pack_into(fmt,expected,off,value)
                relocations.append(dict(offset=off,type=typ,target=symbol['name'],value=value))
        final_name='.text' if name=='.text.adoption' else '.rodata' if name=='.rodata.adoption' else name
        sec=fs[final_name];at=base-sec['address'];assert at>=0 and sec['data'][at:at+len(expected)]==expected
        fixture_rows[name]=dict(base=base,bytes=len(expected),sha256=sha(expected),relocations=relocations)
        if name=='.text.adoption':intervals.append((base,base+len(expected)))
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return dict(native=bound,fixture=fixture_rows,text_intervals=intervals,ordinary_metadata_sha256=sha(fs['.hia.abi']['data']),
      only_declared_relocations_changed=True,all_16_complete_native_texts_bound=True)

def prove(linked,binding,output):
    path=Path(linked);raw=path.read_bytes();p=elf(raw);s=p['sections']['.text']
    symbols={n:r['value'] for n,r in p['symbols'].items()}
    decoder=Path(shutil.which('objdump')).resolve();instructions=build.stack.decode(s['data'],s['address'],decoder)
    policy=build.stack.load_policy();assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
    entries={}
    for name in ENTRIES:
        assert atomic.verify_exact_extension()
        engine=atomic.AtomicAnalyzer(instructions,binding['text_intervals'],symbols,-1,65536)
        value=engine.function(symbols[name]);assert value['return_sites']>0 and not engine.handoff_sites
        complete=value['bytes']+8;required=3*complete+4096
        entries[name]=dict(**value,with_call_return=complete,required_stack_bytes=required,policy_passed=required<=65536,
          functions=[{**v,'address':a,'mode':m} for (a,m),v in engine.functions.items()])
    report=dict(schema='heptakernel.directory327-adoption-whole-caller-stack.v1',status='FAIL',
      final_elf=identity(path),decoder=identity(decoder),checker=identity(Path(build.stack.__file__)),atomic_extension=identity(Path(atomic.__file__)),policy=identity(build.stack.POLICY),
      stack=[0x200000,0x210000],entries=entries,maximum_required=max(r['required_stack_bytes'] for r in entries.values()),
      standalone_old_63808_bound_transferred=False,privileged_functions_in_reachable_graph=True)
    write(output/'caller-stack.json',report)
    assert all(r['policy_passed'] for r in entries.values())
    boot=p['sections']['.text.boot'];lo=symbols['_start64'];length=p['symbols']['_start64']['size']
    decoded=build.stack.decode(boot['data'][lo-boot['address']:lo-boot['address']+length],lo,decoder)
    firstcall=next(i for i in sorted(decoded) if decoded[i].operation=='call')
    assert build.stack.direct_target(decoded[firstcall])==symbols['directory327_diagnostic_main']
    prefix=[decoded[i] for i in sorted(decoded) if i<firstcall]
    rsp=[i for i in prefix if i.operands.split(',',1)[0] in build.stack.SP_NAMES]
    assert len(rsp)==1 and rsp[0].operation=='mov' and rsp[0].operands=='esp,0x210000'
    assert not [i for i in prefix if i.operation in ('push','pushf','pop','call','ret','leave')]
    report.update(status='PASS',actual_initial_RSP=0x210000,boot_call_return_accounted=True,
      initial_64bit_prefix=[dict(raw=i.raw.hex(),operation=i.operation,operands=i.operands) for i in prefix])
    write(output/'caller-stack.json',report);return report

def run(output,label,argv,commands):
    out=output/(label+'.stdout');err=output/(label+'.stderr')
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),returncode=None);commands.append(row)
    with out.open('xb') as a,err.open('xb') as b:
        p=subprocess.run(row['argv'],cwd=output,stdout=a,stderr=b,timeout=90)
    row.update(returncode=p.returncode,stdout=identity(out),stderr=identity(err))
    write(output/'commands.json',commands);assert p.returncode==0,row

def build_images(object_report,output,cases=range(7)):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),objects_report=identity(object_report),cases=[],commands=[],
      new_hia_compiles=0,new_gate_calls=0,guest_executions=0)
    try:
        original=Path(object_report).read_bytes();graph=json.loads(original);build.verify(graph)
        report['layout']=layout.layout();report['sources']={str(p.relative_to(ROOT)):identity(p) for p in (Path(__file__),Path(layout.__file__),Path(atomic.__file__),SOURCE,SCRIPT)}
        for name,row in report['sources'].items():
            p=output/'inputs'/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
        tools={n:Path(shutil.which(n)).resolve() for n in ('as','ld','objcopy','objdump')}
        report['tools']={k:identity(v) for k,v in tools.items()}
        renamed={}
        for role,public in KERNEL.items():
            dest=output/(role+'.renamed.o')
            run(output,'rename-'+role,[tools['objcopy'],'--redefine-sym','f0='+public,graph['privileged_objects'][role]['path'],dest],report['commands'])
            renamed[role]=identity(dest)
        report['renamed_kernel_objects']=renamed
        for case in cases:
            d=output/f'case-{case}';d.mkdir()
            commands=[];fixture=d/'fixture.o';linked=d/'image.elf64';image=d/'image.elf32'
            row=dict(case=case,status='RUNNING',commands=commands);report['cases'].append(row);write(output/'report.json',report)
            run(d,'assembly',[tools['as'],'--64','--defsym',f'ADOPTION_CASE={case}',SOURCE,'-o',fixture],commands)
            paths=[fixture,*[Path(graph['objects'][r]['path']) for r in build.LINK_ORDER],*[Path(renamed[r]['path']) for r in KERNEL]]
            hashes=[sha(p.read_bytes()) for p in paths]
            with build.unified.sealed_objects(paths,hashes) as snapshot:
                out=d/'link.stdout';err=d/'link.stderr'
                argv=[str(tools['ld']),'-m','elf_x86_64','-z','noexecstack','--no-undefined','-T',str(SCRIPT),'-o',str(linked),*map(str,snapshot['paths'])]
                with out.open('xb') as a,err.open('xb') as b:
                    p=subprocess.run(argv,cwd=d,stdout=a,stderr=b,pass_fds=snapshot['descriptors'],timeout=90)
                commands.append(dict(label='link',argv=argv,cwd=str(d),returncode=p.returncode,stdout=identity(out),stderr=identity(err),
                  seals=snapshot['seals'],ordered_input_sha256=snapshot['sha256']))
                write(d/'commands.json',commands);assert p.returncode==0
                build.unified.verify_originals(paths,snapshot['payloads'])
            run(d,'elf32',[tools['objcopy'],'-O','elf32-i386',linked,image],commands)
            row['images']=match_images(linked,image)
            row['binding']=bind_texts(graph,renamed,fixture,linked)
            row['stack']=prove(linked,row['binding'],d)
            row.update(status='LINKED',fixture=identity(fixture))
            write(output/'report.json',report)
        assert Path(object_report).read_bytes()==original
        for name,row in report['sources'].items():assert identity(ROOT/name)==row
        for row in report['tools'].values():assert identity(row['path'])==row
        report['status']='LINKED'
    except BaseException as e:
        report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc());raise
    finally:
        report['output_files']={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}
        write(output/'report.json',report)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--object-report',required=True);p.add_argument('--output',required=True);p.add_argument('--case',type=int,choices=range(7),action='append')
    a=p.parse_args();r=build_images(a.object_report,a.output,a.case or range(7))
    print(json.dumps(dict(status=r['status'],cases=len(r['cases']),new_hia_compiles=0,new_gate_calls=0,guest_executions=0)))
if __name__=='__main__':main()
