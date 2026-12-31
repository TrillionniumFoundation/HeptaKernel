#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and inspect the versioned transfer; never execute generated code."""
from __future__ import annotations
import argparse, hashlib, json, os, shutil, stat, struct, subprocess, sys, time
from pathlib import Path
import author_disk_init_current_mm_usercopy_transfer_v1 as author
import bootstrap_hia_kernel as original_kernel
ROOT=Path(__file__).resolve().parents[1]
COMPILER_BYTES=870835
COMPILER_SHA='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
REPORT_SHA='dd3ca2d4499a2a0e47a413500ce8d50be1d157c72b2b803276fec466d221ca63'
sha=lambda b:hashlib.sha256(b).hexdigest()

def identity(path):
    p=Path(path).resolve(strict=True);raw=p.read_bytes()
    assert p.is_file() and not p.is_symlink()
    return dict(path=str(p),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(p.stat().st_mode))

def elf(raw):
    assert raw[:7]==b'\x7fELF\x02\x01\x01' and len(raw)>=64
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
    assert h[1:4]==(1,62,1) and h[4]==h[5]==0 and h[8]==64 and h[11]==64
    offset,count,strings=h[6],h[12],h[13]
    assert 0<strings<count<4096 and offset+64*count<=len(raw)
    headers=[struct.unpack_from('<IIQQQQIIQQ',raw,offset+64*i) for i in range(count)]
    def payload(row):
        return b'' if row[1]==8 else raw[row[4]:row[4]+row[5]]
    for row in headers:
        if row[1]!=8:assert row[4]+row[5]<=len(raw)
    names=payload(headers[strings])
    def string(data,at):
        assert 0<=at<len(data);end=data.index(b'\0',at);return data[at:end].decode('ascii')
    sections={}
    for index,row in enumerate(headers):
        name=string(names,row[0])
        assert name not in sections
        sections[name]=dict(index=index,type=row[1],flags=row[2],address=row[3],bytes=row[5],
          link=row[6],info=row[7],alignment=row[8],entry_bytes=row[9],payload=payload(row))
    symbols=[]
    for section in sections.values():
        if section['type']!=2:continue
        assert section['entry_bytes']==24 and section['bytes']%24==0
        linked=headers[section['link']];assert linked[1]==3;table=payload(linked)
        for at in range(0,section['bytes'],24):
            n,info,other,ndx,value,size=struct.unpack_from('<IBBHQQ',section['payload'],at)
            symbols.append(dict(name=string(table,n),info=info,other=other,section=ndx,value=value,bytes=size))
    assert symbols and '.text' in sections
    return sections,symbols

def rename_binding(raw,named):
    before,bs=elf(raw);after,ns=elf(named)
    removed=set(before)-set(after)
    assert not set(after)-set(before)
    # GNU objcopy removes the compiler's empty relocation section and renumbers
    # section headers. Neither operation may remove code, data or relocations.
    assert removed<=set(('.rela.text',))
    for name in removed:
        row=before[name]
        assert row['type']==4 and row['bytes']==0 and row['flags']==0
        assert row['payload']==b'' and row['info']==before['.text']['index']
        assert row['link']==before['.symtab']['index']
    checked=[]
    for name,a in before.items():
        if name in removed or name in ('.symtab','.strtab','.shstrtab'):continue
        b=after[name]
        fields=('type','flags','address','bytes','info','alignment','entry_bytes','payload')
        assert all(a[k]==b[k] for k in fields),(name,'section content/schema changed')
        assert a['link']==b['link']==0
        checked.append(dict(name=name,bytes=a['bytes'],sha256=sha(a['payload'])))
    assert all(s['bytes']==0 for s in before.values() if s['type'] in (4,9))
    assert not any(s['bytes'] and s['flags']&2 and n!='.text' for n,s in before.items())
    assert sum(r['name']=='f0' for r in bs)==1 and sum(r['name']==author.EXPORT for r in ns)==1
    expected=[dict(row,name=author.EXPORT) if row['name']=='f0' else row for row in bs]
    def normalized(symbol,sections):
        names={r['index']:n for n,r in sections.items()}
        return tuple(symbol[k] for k in ('name','info','other','value','bytes'))+(names.get(symbol['section'],symbol['section']),)
    assert sorted((normalized(s,before) for s in expected),key=repr)==sorted((normalized(s,after) for s in ns),key=repr)
    return dict(retained_non_symbol_section_payloads_and_schema_identical=True,
      all_symbol_records_bound=True,sole_symbol_name_change=['f0',author.EXPORT],
      removed_empty_relocation_sections=sorted(removed),section_indices_may_be_renumbered=True,
      symbol_records=len(bs),checked_sections=checked,text_sha256=sha(before['.text']['payload']),
      text_bytes=before['.text']['bytes'],relocations=0)

def run(output,args):
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.current-mm-transfer-static.v1',status='FAIL',
      source_only_validation=False,compiler_invocations=0,processes=[],
      generated_subject_executions=0,guest_executions=0,physical_memory_accesses=0,
      runtime_qualified=False,ordinary_native_admission_claimed=False,
      privileged_allowlist_changed=False,default_adoption_changed=False,
      full_kernel_link_claimed=False,complete_stack_proof_claimed=False,full_linux_acceptance='HOLD')
    try:
        compiler=args.compiler.resolve(strict=True);compiler_id=identity(compiler)
        assert (compiler_id['bytes'],compiler_id['sha256'])==(COMPILER_BYTES,COMPILER_SHA)
        receipt=compiler.parent/'report.json';assert sha(receipt.read_bytes())==REPORT_SHA
        qualification=original_kernel.validate_compiler(compiler.parent)
        retained=json.loads(receipt.read_bytes())
        assert retained['status']=='PASS' and retained['compiler_sha256']==COMPILER_SHA
        tools={name:Path(shutil.which(name)).resolve(strict=True) for name in ('nm','objcopy','ld')}
        source,abi=author.compose()
        assert source==author.SOURCE.read_bytes() and json.loads(author.ABI.read_bytes())==abi
        report.update(compiler=compiler_id,retained_kernel_qualification=identity(receipt),
          retained_qualification_reexecuted=False,original_read_only_kernel_validator=qualification,
          original_read_only_kernel_validator_executed=True,
          tools={name:identity(path) for name,path in tools.items()},binding=abi,source_only_validation=True)
        inputs=[author.SOURCE,author.ABI,Path(author.__file__),author.ORIGINAL,author.ORIGINAL_ABI,
          author.PLAN,author.OWNER,ROOT/'tools/author_disk_init_usercopy_transfer.py',Path(__file__),
          Path(original_kernel.__file__),original_kernel.LOCK]
        report['source_inputs']={}
        for path in inputs:
            row=identity(path);relative=path.resolve().relative_to(ROOT)
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(path.read_bytes());assert sha(target.read_bytes())==row['sha256']
            report['source_inputs'][str(relative)]=row
        raw_path=output/'native.o';named_path=output/'named.o';linked_path=output/'linked.o'
        allowed=[
          [str(compiler)],
          [str(tools['nm']),'-u',str(raw_path)],
          [str(tools['objcopy']),'--redefine-sym','f0='+author.EXPORT,str(raw_path),str(named_path)],
          [str(tools['nm']),'-u',str(named_path)],
          [str(tools['nm']),'-g','--defined-only',str(named_path)],
          [str(tools['ld']),'-r','-o',str(linked_path),str(named_path)],
          [str(tools['nm']),'-u',str(linked_path)]]
        def audit(event,data):
            if event=='subprocess.Popen':
                executable,argv=data[:2]
                if argv not in allowed or executable!=argv[0]:
                    raise RuntimeError('Unlisted process denied: '+repr(argv))
            elif event.startswith(('ctypes.','mmap.','socket.')) or event in ('os.system','os.posix_spawn','os.posix_spawnp'):
                raise RuntimeError('Native loading, transport or alternate process API denied: '+event)
        sys.addaudithook(audit)
        report['process_guard']='exact original compiler/nm/objcopy/ld-r argv; generated outputs never executable'
        def command(label,argv,input=None):
            argv=[str(x) for x in argv];assert argv in allowed
            if argv[0]==str(compiler):assert identity(compiler)==compiler_id
            else:assert identity(argv[0])==report['tools'][Path(argv[0]).name if Path(argv[0]).name in tools else
              next(n for n,p in tools.items() if str(p)==argv[0])]
            started=time.monotonic()
            r=subprocess.run(argv,input=input,capture_output=True,env={'PATH':''},cwd=output)
            (output/(label+'.stdout')).write_bytes(r.stdout);(output/(label+'.stderr')).write_bytes(r.stderr)
            record=dict(label=label,argv=argv,exit_code=r.returncode,seconds=time.monotonic()-started,
              stdin_sha256=None if input is None else sha(input),
              stdout=dict(bytes=len(r.stdout),sha256=sha(r.stdout)),stderr=dict(bytes=len(r.stderr),sha256=sha(r.stderr)))
            report['processes'].append(record)
            if argv[0]==str(compiler):report['compiler_invocations']+=1
            assert r.returncode==0,(label,r.returncode)
            return r.stdout
        copies=[command('compile-'+str(i),[compiler],source) for i in range(2)]
        assert copies[0]==copies[1];elf(copies[0]);raw_path.write_bytes(copies[0])
        assert not command('native-undefined',[tools['nm'],'-u',raw_path]).strip()
        command('rename',[tools['objcopy'],'--redefine-sym','f0='+author.EXPORT,raw_path,named_path])
        report['public_symbol_binding']=rename_binding(raw_path.read_bytes(),named_path.read_bytes())
        assert not command('named-undefined',[tools['nm'],'-u',named_path]).strip()
        public=command('public-symbols',[tools['nm'],'-g','--defined-only',named_path]).decode().splitlines()
        assert len(public)==1 and public[0].split()[1:]==['T',author.EXPORT],public
        command('relocatable-link',[tools['ld'],'-r','-o',linked_path,named_path])
        assert not command('linked-undefined',[tools['nm'],'-u',linked_path]).strip()
        a,_=elf(named_path.read_bytes());b,syms=elf(linked_path.read_bytes())
        assert a['.text']['payload']==b['.text']['payload']
        assert sum(s['name']==author.EXPORT and s['section']!=0 for s in syms)==1
        report.update(status='STATIC_COMPILED_LINKED',identical_empty_path_compiles=2,
          native=identity(raw_path),named=identity(named_path),linked=identity(linked_path),
          linked_text_exact=True,undefined_symbols=0,public_exports=[author.EXPORT])
    except BaseException as e:
        report['error']=repr(e);raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ('status','compiler_invocations','native','linked','undefined_symbols',
        'generated_subject_executions','guest_executions')}))
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    run(a.output.resolve(),a)
if __name__=='__main__':main()
