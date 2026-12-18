#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run unchanged physical brk plans on host and pinned Linux, then reread bytes.

Only heap/mmap address bases are normalized. HIA observations come from actual
physical traces. The observer consumes only requests, never expected results.
"""
from __future__ import annotations
import argparse,gzip,hashlib,importlib,json,shutil,stat,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Linux brk qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"tests/linux_reference/brk_coordinator_history.c"
LINKER=ROOT/"tests/linux_reference/brk_coordinator_history.ld"
SUPERVISOR=ROOT/"tests/linux_reference/brk_history_supervisor.c"
SCHEMA="heptakernel.linux-brk-coordinator-same-history.v1"
PAGE=4096;HEAP=0x40008000;HEAP_END=0x40048000;ANON=0x40200000;DONE=0x7fff0001
KERNEL_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
KERNEL_SHA="52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88"
CONFIG_SHA="b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8"
QEMU_SHA="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
WRAPPER_SHA="ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
VERIFY_SELECTED='''import hashlib,json,sys
from pathlib import Path
path=Path(sys.argv[1]).resolve();raw=path.read_bytes();selected=json.loads(raw)
origin=Path(selected["source_repository"]).resolve()
sys.path[:0]=[str(origin/"tests"),str(origin/"tools")]
import linux_ofd_nonblock_reference as baseline
assert Path(baseline.__file__).resolve()==origin/"tests/linux_ofd_nonblock_reference.py"
checked=baseline.verify_saved(selected)
assert selected["status"]=="PASS" and selected["selected_pinned_reference_qualified"] is True
assert selected["development_host_only"] is False and selected["host_effects_match_pinned"] is True
assert path.read_bytes()==raw
print(json.dumps(dict(status="PASS",selected_sha256=hashlib.sha256(raw).hexdigest(),
 source_repository=str(origin),reverification=checked,
 reference_kernel=selected["reference_kernel"],reference_configuration=selected["reference_configuration"],
 reference_build_report=selected["reference_build_report"]),sort_keys=True))
'''

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def artifacts(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}
def source_paths(hia,selected):
    return sorted({Path(__file__).resolve(),SOURCE,LINKER,SUPERVISOR,
                   *map(Path,hia["source_inputs"]),*map(Path,selected["source_inputs"])})
def sources(hia,selected):return {str(p):identity(p) for p in source_paths(hia,selected)}
def freeze(output,inputs):
    directory=output/"source-inputs";directory.mkdir();result={}
    for i,(name,row) in enumerate(sorted(inputs.items())):
        path=directory/(str(i).zfill(4)+"-"+Path(name).name)
        raw=Path(name).read_bytes();assert identity(name)==row
        path.write_bytes(raw);result[name]=identity(path)
    return result

def load_guest(path):
    path=Path(path).resolve();before=identity(path);report=json.loads(path.read_bytes())
    candidates=[Path(p) for p in report["source_inputs"] if Path(p).name=="test_guest_brk_coordinator_qemu.py"]
    assert len(candidates)==1
    script=candidates[0];assert identity(script)==report["source_inputs"][str(script)]
    sys.path.insert(0,str(script.parent))
    guest=importlib.import_module("test_guest_brk_coordinator_qemu")
    assert Path(guest.__file__).resolve()==script.resolve()
    assert guest.verify_saved(path)==report and identity(path)==before
    return guest,sys.modules["disk_init_brk_coordinator_build_support"],report

def command(output,label,argv,*,input_path=None,cwd=None,timeout=90,expected=0):
    directory=output/"commands";directory.mkdir(exist_ok=True)
    out=directory/(label+".stdout");err=directory/(label+".stderr")
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(Path(cwd or output).resolve()),
             stdin=identity(input_path) if input_path else None,started_ns=time.time_ns(),returncode=None)
    try:
        with out.open("wb") as stdout,err.open("wb") as stderr:
            if input_path:
                with Path(input_path).open("rb") as stdin:
                    done=subprocess.run(row["argv"],cwd=row["cwd"],stdin=stdin,stdout=stdout,stderr=stderr,timeout=timeout)
            else:done=subprocess.run(row["argv"],cwd=row["cwd"],stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=timeout)
        row["returncode"]=done.returncode
    finally:
        row.update(ended_ns=time.time_ns(),stdout=identity(out),stderr=identity(err))
        save(directory/(label+".json"),row)
    assert row["returncode"]==expected,(label,row["returncode"],row)
    assert err.read_bytes()==b"",(label,"stderr",err.read_text(errors="replace"))
    return row

def newc(entries):
    raw=bytearray()
    for ino,(name,mode,data,major,minor) in enumerate(entries+[("TRAILER!!!",0,b"",0,0)],1):
        name=name.encode()+b"\0"
        fields=(ino,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,major,minor,len(name),0)
        raw+=b"070701"+b"".join(f"{v:08x}".encode() for v in fields)+name
        raw+=bytes(-len(raw)%4)+data;raw+=bytes(-len(raw)%4)
    return bytes(raw+bytes(-len(raw)%512))

def initramfs(supervisor,observer,plan):
    rows=[(name,stat.S_IFDIR|0o755,b"",0,0) for name in ("dev","work")]
    rows += [("dev/console",stat.S_IFCHR|0o600,b"",5,1),
             ("init",stat.S_IFREG|0o755,supervisor,0,0),
             ("observer",stat.S_IFREG|0o755,observer,0,0),
             ("inputs.bin",stat.S_IFREG|0o400,plan,0,0)]
    return gzip.compress(newc(rows),mtime=0)

def compiler_arguments(gcc,observer,supervisor):
    common=[str(gcc),"-std=c11","-ffreestanding","-fno-builtin","-fno-stack-protector",
            "-fno-tree-loop-distribute-patterns","-fno-strict-aliasing","-fno-pie","-no-pie",
            "-nostdlib","-static","-Wl,--build-id=none"]
    return (common+["-O2","-Wl,-T,"+str(LINKER),str(SOURCE),"-o",str(observer)],
            common+["-Os","-Wl,-e,_start","-Wl,-z,noexecstack",str(SUPERVISOR),"-o",str(supervisor)])

def qemu_arguments(qemu,board,kernel,cpio,records):
    assert board in ("pc","q35")
    return [str(qemu),"-machine",board,"-cpu","qemu64,la57=off","-m","128M","-smp","1","-accel","tcg",
            "-nodefaults","-display","none","-serial","stdio","-monitor","none","-no-reboot",
            "-device","isa-debug-exit,iobase=0xf4,iosize=0x4","-chardev","file,id=records,path="+str(records),
            "-device","isa-debugcon,iobase=0xe8,chardev=records","-kernel",str(kernel),"-initrd",str(cpio),
            "-append","console=ttyS0 panic=-1 rdinit=/init no5lvl"]

def collection_marker(raw):
    lines=raw.splitlines();marker=b"HEPTAKERNEL_BRK_PINNED_HISTORY COLLECTION_COMPLETE"
    assert lines and lines[-1]==marker and lines.count(marker)==1

def decode_pinned(raw):
    assert len(raw)>=80
    magic,version,child,waited,status,count,a,b,c=struct.unpack_from("<8s8Q",raw)
    assert magic==b"BKPIN001" and version==1 and 1<child<(1<<31) and child==waited
    assert status==0 and (a,b,c)==(0,0,0) and count<=4194304
    assert len(raw)==80+count and raw[72+count:]==b"BKPEND01"
    return dict(child_pid=child,waited_pid=waited,actual_wait_status=status,actual_exit_status=0,
                observation_offset=72,observation_bytes=count,raw_bytes=len(raw),raw_sha256=sha(raw)),raw[72:72+count]

def decode_linux(raw,plan,observer,native):
    assert len(raw)>=526 and plan[:8]==b"BRKPLN01"
    n=struct.unpack_from("<Q",plan,8)[0];assert 1<=n<=41 and len(plan)==64+32*n
    rows=[struct.unpack_from("<4Q",plan,64+32*i) for i in range(n)]
    h=struct.unpack_from("<16Q",raw)
    assert raw[:8]==b"BRKLIN01" and h[1:7]==(1,n,len(plan),390,PAGE,64) and h[15]==1
    has_anon=any(r[0]!=0 and ANON<=r[1]<ANON+64*PAGE for r in rows)
    assert h[7]==int(has_anon)
    base,anon,data_bytes,limit,effective,old_soft,old_hard=h[8:15]
    assert 0<base<(1<<63) and base%PAGE==0
    assert (0<anon<(1<<63) and anon%PAGE==0) if has_anon else anon==0
    assert data_bytes>0 and data_bytes%PAGE==0 and limit==effective==data_bytes+32*PAGE and old_hard>=limit
    elf_raw=Path(observer).read_bytes();image=native.elf(elf_raw);symbols=image["symbols"]
    assert elf_raw[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<H",elf_raw,16)[0]==2
    assert symbols["__data_end"]["value"]-symbols["__data_start"]["value"]==data_bytes
    phoff=struct.unpack_from("<Q",elf_raw,32)[0];phsize,phnum=struct.unpack_from("<HH",elf_raw,54)
    assert phsize==56
    ph=[struct.unpack_from("<II6Q",elf_raw,phoff+i*phsize) for i in range(phnum)]
    assert all(r[0]!=3 for r in ph)
    loads=[r for r in ph if r[0]==1];assert len(loads)==2 and [r[1] for r in loads]==[5,6]
    assert loads[1][3]==symbols["__data_start"]["value"] and loads[1][5]==loads[1][6]==data_bytes
    uname=raw[128:518]
    kernel={name:uname[i*65:(i+1)*65].split(b"\0",1)[0].decode() for i,name in enumerate(
        ("sysname","nodename","release","version","machine","domainname"))}
    assert kernel["sysname"]=="Linux" and kernel["machine"]=="x86_64"
    assert raw[518:518+len(plan)]==plan
    def normalize(address):
        if address==0:return 0
        if base-1<=address<=base+64*PAGE+1:return HEAP+(address-base)
        if has_anon and anon<=address<anon+64*PAGE:return ANON+(address-anon)
        raise AssertionError(("unexpected actual Linux address",address,base,anon))
    expected=[(2 if r[0]==0 else 3,i,12 if r[0]==0 else 14) for i,r in enumerate(rows) if r[0] in (0,3)]
    expected.append((4,n,DONE));at=518+len(plan);semantic=[];headers=[]
    for ordinal,(kind,step,number) in enumerate(expected):
        assert at+128<=len(raw)
        v=struct.unpack_from("<16Q",raw,at);header_at=at;at+=128
        assert struct.pack("<Q",v[0])==b"BRKREC01" and v[1:5]==(ordinal,kind,step,number)
        result,current,rip,pages=v[5:9];signal,code,address,error=v[10:14]
        assert v[9]==anon and pages<=64 and v[14:]==(pages*PAGE,int(has_anon)*2*PAGE)
        current=normalize(current);assert HEAP<=current<=HEAP_END and pages==(current-HEAP+PAGE-1)//PAGE
        size=PAGE+v[14]+v[15];assert at+size<=len(raw)
        buffer=raw[at:at+PAGE];heap=raw[at+PAGE:at+PAGE+v[14]];anonymous=raw[at+PAGE+v[14]:at+size];at+=size
        if kind==2:result=normalize(result)
        elif kind==3:
            assert signal==11 and code==1 and error==result==4
            assert rip==symbols["linux_probe_fault"]["value"] and normalize(address)==rows[step][1]
        else:assert result==0
        semantic.append(dict(kind=kind,step=step,number=number,result=result,current=current,heap_pages=pages,
            buffer=buffer,heap=heap,anonymous=anonymous,
            fault_address=normalize(address) if kind==3 else None,error_code=error if kind==3 else None))
        headers.append(dict(offset=header_at,words=list(v),payload_bytes=size))
    assert raw[at:]==b"BRKEND01"
    return dict(kernel=kernel,actual_heap_base=base,actual_anonymous_base=anon,original_plan_bytes=len(plan),
        original_plan_sha256=sha(plan),data_segment_bytes=data_bytes,rlimit_data_requested=limit,
        rlimit_data_effective=effective,rlimit_data_old_soft=old_soft,rlimit_data_old_hard=old_hard,
        setup_brk_queries=1,target_brk_calls=sum(r[0]==0 for r in rows),real_SIGSEGV_observations=2,
        records=headers,raw_bytes=len(raw),raw_sha256=sha(raw),elf_data_file_bytes_equal_memory_bytes=True),semantic

def hia_semantics(guest,hia,variant,board):
    item=next(g for g in hia["guests"] if (g["variant"],g["board"])==(variant,board))
    path=Path(item["trace"]["path"]);assert identity(path)==item["trace"]
    s=guest.support;records=s.parse_records(path.read_bytes());assert records[0]["header"][2]==1
    result=[]
    for record in records[1:]:
        h=record["header"];owner,paging,pool=(record[k] for k in ("owner","paging","pool"))
        def physical(frame):
            assert frame%PAGE==0 and s.POOL_BASE<=frame<s.POOL_BASE+s.POOL_BYTES
            return pool[frame-s.POOL_BASE:frame-s.POOL_BASE+PAGE]
        def page(entry):
            assert entry&1
            return physical(entry&0x000ffffffffff000)
        pages=s.u64(owner,368)
        buffer=page(s.u64(paging,20480+5*8))
        heap=b"".join(page(s.u64(paging,20480+(8+i)*8)) for i in range(pages))
        anonymous=b""
        if variant=="retained-anon":
            table=32768+s.u64(owner,280)*PAGE
            anonymous=b"".join(page(s.u64(owner,table+i*8)) for i in (0,2))
        result.append(dict(kind=h[2],step=h[3],number=h[4],result=h[5],current=s.u64(owner,784),
            heap_pages=pages,buffer=buffer,heap=heap,anonymous=anonymous,
            fault_address=h[7] if h[2]==3 else None,error_code=h[8] if h[2]==3 else None))
    return result,item["trace"]

def comparison(actual,reference):
    assert len(actual)==len(reference)
    summaries=[]
    for i,(got,want) in enumerate(zip(actual,reference,strict=True)):
        assert set(got)==set(want)
        summary={}
        for key in got:
            a,b=got[key],want[key]
            if isinstance(a,bytes):
                assert isinstance(b,bytes)
                assert a==b,dict(record=i,field=key,actual_bytes=len(a),reference_bytes=len(b),
                    actual_sha256=sha(a),reference_sha256=sha(b))
                summary[key]=dict(bytes=len(a),sha256=sha(a))
            else:
                assert a==b,dict(record=i,field=key,actual=a,reference=b)
                summary[key]=a
        summaries.append(summary)
    return dict(status="MATCH",records=summaries,all_return_values_and_memory_bytes_equal=True,
        only_address_bases_normalized=True,expected_results_supplied_to_linux=False)

def scope():
    return dict(HIA_pool_pages=32,HIA_initial_claim_pages=6,HIA_anonymous_pages=[0,2],
        HIA_initial_free_pages=[26,24],Linux_RLIMIT_DATA_additional_pages=32,
        exact_resource_exhaustion_thresholds_claimed_equal=False,large_request_pages=64,
        both_profiles_refuse_authored_large_requests=True,expected_results_in_guest_inputs=False,
        new_HIA_guest_boots=0,default_runtime_qualified=False,full_linux_acceptance="HOLD")

def counts():
    return dict(host_processes=2,host_target_brk_calls=47,host_setup_brk_queries=2,
        pinned_linux_boots=4,pinned_target_brk_calls=94,pinned_setup_brk_queries=4,
        pinned_real_SIGSEGV_observations=8,original_HIA_guest_boots_reverified=4,new_HIA_guest_boots=0)

def qemu_identity(path):
    path=Path(path).resolve();launcher=identity(path)
    if launcher["sha256"]==QEMU_SHA:binary=path
    else:
        assert launcher["sha256"]==WRAPPER_SHA
        binary=path.parent/"usr/bin/qemu-system-x86_64"
    actual=identity(binary);assert actual["sha256"]==QEMU_SHA
    return launcher,actual

def run(output,hia_path,selected_path,qemu):
    output=Path(output).resolve();hia_path=Path(hia_path).resolve();selected_path=Path(selected_path).resolve()
    assert not output.is_relative_to(hia_path.parent) and not output.is_relative_to(selected_path.parent)
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="RUNNING",output=str(output),started_ns=time.time_ns(),commands=[],histories={})
    try:
        report["hia_report"]=identity(hia_path);report["selected_reference"]=identity(selected_path)
        guest,native,hia=load_guest(hia_path);selected=json.loads(selected_path.read_bytes())
        report["source_inputs"]=sources(hia,selected);report["source_snapshots"]=freeze(output,report["source_inputs"])
        (output/"verify-selected.py").write_text(VERIFY_SELECTED)
        qemu=Path(qemu).resolve();launch,binary=qemu_identity(qemu)
        report["tools"]={name:identity(shutil.which(name)) for name in ("gcc","nm","readelf")}
        report["tools"].update(python=identity(sys.executable),qemu=launch,qemu_binary=binary)
        tools=report["tools"]
        report["commands"].append(command(output,"selected-reference",[tools["python"]["path"],"-I","-S","-B",str(output/"verify-selected.py"),str(selected_path)],timeout=180))
        checked=json.loads((output/"commands/selected-reference.stdout").read_bytes())
        assert checked["status"]=="PASS" and checked["selected_sha256"]==report["selected_reference"]["sha256"]
        report["selected_reference_reverification"]=checked
        for key in ("reference_kernel","reference_configuration","reference_build_report"):
            report[key]=selected[key];assert identity(report[key]["path"])==report[key]==checked[key]
        assert report["reference_kernel"]["sha256"]==KERNEL_SHA and report["reference_configuration"]["sha256"]==CONFIG_SHA
        report["kernel_commit"]=KERNEL_COMMIT
        observer=output/"observer";supervisor=output/"supervisor"
        compile_observer,compile_supervisor=compiler_arguments(tools["gcc"]["path"],observer,supervisor)
        commands=[("compile-observer",compile_observer),
            ("observer-undefined",[tools["nm"]["path"],"-u",str(observer)]),
            ("observer-headers",[tools["readelf"]["path"],"-l",str(observer)]),
            ("compile-supervisor",compile_supervisor),
            ("supervisor-undefined",[tools["nm"]["path"],"-u",str(supervisor)]),
            ("supervisor-headers",[tools["readelf"]["path"],"-l",str(supervisor)]),
            ("qemu-version",[str(qemu),"--version"])]
        for label,argv in commands:
            report["commands"].append(command(output,label,argv))
            stdout=(output/"commands"/(label+".stdout")).read_bytes()
            if label.endswith("-undefined"):assert stdout==b""
            if label.endswith("-headers"):assert b"INTERP" not in stdout
            if label=="qemu-version":assert b"QEMU emulator version 10.0.13" in stdout
        report["observer"]=identity(observer);report["supervisor"]=identity(supervisor)
        for variant,rows in guest.support.plans().items():
            directory=output/variant;directory.mkdir()
            original=json.loads(Path(hia["programs"][variant]["path"]).read_bytes())["inputs"]["plan.bin"]
            assert identity(original["path"])==original
            plan=Path(original["path"]).read_bytes();assert plan==guest.support.encoded_plan(rows)
            (directory/"plan.bin").write_bytes(plan)
            item=dict(original_HIA_plan=original,plan=identity(directory/"plan.bin"),pinned={})
            report["histories"][variant]=item;save(output/"report.json",report)
            host_command=command(output,"host-"+variant,[str(observer)],input_path=directory/"plan.bin",cwd=directory)
            report["commands"].append(host_command)
            host_raw=Path(host_command["stdout"]["path"]).read_bytes()
            meta,host_semantic=decode_linux(host_raw,plan,observer,native)
            item["host"]=dict(observation=host_command["stdout"],decoded=meta,actual_process_returncode=host_command["returncode"],HIA={})
            cpio=directory/"initramfs.cpio.gz"
            cpio.write_bytes(initramfs(supervisor.read_bytes(),observer.read_bytes(),plan));item["initramfs"]=identity(cpio)
            for board in ("pc","q35"):
                hia_semantic,trace=hia_semantics(guest,hia,variant,board)
                item["host"]["HIA"][board]=dict(trace=trace,comparison=comparison(host_semantic,hia_semantic))
                records=directory/("records-"+board+".bin")
                row=command(output,"linux-"+variant+"-"+board,
                    qemu_arguments(qemu,board,report["reference_kernel"]["path"],cpio,records),timeout=120,expected=33)
                report["commands"].append(row)
                collection_marker(Path(row["stdout"]["path"]).read_bytes())
                envelope,observed=decode_pinned(records.read_bytes())
                extracted=directory/("observation-"+board+".bin");extracted.write_bytes(observed)
                decoded,semantics=decode_linux(observed,plan,observer,native)
                assert decoded["kernel"]["release"]=="7.3.4"
                item["pinned"][board]=dict(records=identity(records),observation=identity(extracted),envelope=envelope,
                    decoded=decoded,comparison_host=comparison(semantics,host_semantic),HIA_trace=trace,
                    comparison_HIA=comparison(semantics,hia_semantic))
                save(output/"report.json",report)
                print(json.dumps(dict(variant=variant,board=board,status="MATCH",target_brk_calls=decoded["target_brk_calls"],
                    real_SIGSEGV=decoded["real_SIGSEGV_observations"])),flush=True)
        assert sources(hia,selected)==report["source_inputs"]
        assert identity(hia_path)==report["hia_report"] and identity(selected_path)==report["selected_reference"]
        report.update(status="PASS",counts=counts(),scope=scope())
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        report["ended_ns"]=time.time_ns();report["artifacts"]=artifacts(output);save(output/"report.json",report)
    return report

def verify_saved(path):
    path=Path(path).resolve();before=identity(path);report=json.loads(path.read_bytes());output=path.parent
    assert report["schema"]==SCHEMA and report["status"]=="PASS" and Path(report["output"])==output
    for key in ("hia_report","selected_reference","reference_kernel","reference_configuration","reference_build_report","observer","supervisor"):
        assert identity(report[key]["path"])==report[key],key
    assert report["observer"]["path"]==str(output/"observer") and report["supervisor"]["path"]==str(output/"supervisor")
    assert report["kernel_commit"]==KERNEL_COMMIT
    assert report["reference_kernel"]["sha256"]==KERNEL_SHA and report["reference_configuration"]["sha256"]==CONFIG_SHA
    guest,native,hia=load_guest(report["hia_report"]["path"])
    selected=json.loads(Path(report["selected_reference"]["path"]).read_bytes())
    expected_sources=sources(hia,selected);assert expected_sources==report["source_inputs"]
    assert set(report["source_snapshots"])==set(expected_sources)
    for i,(name,item) in enumerate(sorted(expected_sources.items())):
        snapshot=output/"source-inputs"/(str(i).zfill(4)+"-"+Path(name).name)
        assert report["source_snapshots"][name]==identity(snapshot)
        assert snapshot.read_bytes()==Path(name).read_bytes()
    assert set(report["tools"])=={"gcc","nm","readelf","python","qemu","qemu_binary"}
    for item in report["tools"].values():assert identity(item["path"])==item
    tools=report["tools"];qemu=Path(tools["qemu"]["path"])
    assert qemu_identity(qemu)==(tools["qemu"],tools["qemu_binary"])
    assert (output/"verify-selected.py").read_text()==VERIFY_SELECTED
    checked=json.loads((output/"commands/selected-reference.stdout").read_bytes())
    assert checked==report["selected_reference_reverification"] and checked["status"]=="PASS"
    assert checked["selected_sha256"]==report["selected_reference"]["sha256"]
    assert checked["source_repository"]==selected["source_repository"]
    for key in ("reference_kernel","reference_configuration","reference_build_report"):
        assert checked[key]==report[key]==selected[key]
    selected_argv=[tools["python"]["path"],"-I","-S","-B",str(output/"verify-selected.py"),report["selected_reference"]["path"]]
    repeated=subprocess.run(selected_argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    assert repeated.returncode==0 and repeated.stderr==b"" and json.loads(repeated.stdout)==checked
    observer=Path(report["observer"]["path"]);supervisor=Path(report["supervisor"]["path"])
    compile_observer,compile_supervisor=compiler_arguments(tools["gcc"]["path"],observer,supervisor)
    expected=[("selected-reference",selected_argv,0,None,output),
        ("compile-observer",compile_observer,0,None,output),
        ("observer-undefined",[tools["nm"]["path"],"-u",str(observer)],0,None,output),
        ("observer-headers",[tools["readelf"]["path"],"-l",str(observer)],0,None,output),
        ("compile-supervisor",compile_supervisor,0,None,output),
        ("supervisor-undefined",[tools["nm"]["path"],"-u",str(supervisor)],0,None,output),
        ("supervisor-headers",[tools["readelf"]["path"],"-l",str(supervisor)],0,None,output),
        ("qemu-version",[str(qemu),"--version"],0,None,output)]
    for variant in guest.support.plans():
        directory=output/variant
        expected.append(("host-"+variant,[str(observer)],0,identity(directory/"plan.bin"),directory))
        for board in ("pc","q35"):
            expected.append(("linux-"+variant+"-"+board,qemu_arguments(qemu,board,report["reference_kernel"]["path"],
                directory/"initramfs.cpio.gz",directory/("records-"+board+".bin")),33,None,output))
    assert len(report["commands"])==len(expected)==14
    previous=report["started_ns"]
    for row,(label,argv,code,stdin,cwd) in zip(report["commands"],expected,strict=True):
        assert row==json.loads((output/"commands"/(label+".json")).read_bytes())
        assert row["label"]==label and row["argv"]==argv and row["returncode"]==code
        assert row["stdin"]==stdin and row["cwd"]==str(cwd)
        assert previous<=row["started_ns"]<=row["ended_ns"]<=report["ended_ns"];previous=row["ended_ns"]
        for stream in ("stdout","stderr"):
            assert row[stream]==identity(output/"commands"/(label+"."+stream))
        stdout=Path(row["stdout"]["path"]).read_bytes()
        assert Path(row["stderr"]["path"]).read_bytes()==b""
        if label.endswith("-undefined"):assert stdout==b""
        if label.endswith("-headers"):assert b"INTERP" not in stdout
        if label=="qemu-version":assert b"QEMU emulator version 10.0.13" in stdout
        if label.startswith("linux-"):collection_marker(stdout)
    assert set(report["histories"])==set(guest.support.plans())
    totals=dict(host_processes=0,host_target_brk_calls=0,host_setup_brk_queries=0,pinned_linux_boots=0,
        pinned_target_brk_calls=0,pinned_setup_brk_queries=0,pinned_real_SIGSEGV_observations=0,
        original_HIA_guest_boots_reverified=len(hia["guests"]),new_HIA_guest_boots=0)
    for variant,rows in guest.support.plans().items():
        directory=output/variant;item=report["histories"][variant]
        original=json.loads(Path(hia["programs"][variant]["path"]).read_bytes())["inputs"]["plan.bin"]
        assert item["original_HIA_plan"]==original==identity(original["path"])
        assert item["plan"]==identity(directory/"plan.bin")
        plan=(directory/"plan.bin").read_bytes()
        assert plan==Path(original["path"]).read_bytes()==guest.support.encoded_plan(rows)
        assert item["initramfs"]==identity(directory/"initramfs.cpio.gz")
        assert (directory/"initramfs.cpio.gz").read_bytes()==initramfs(supervisor.read_bytes(),observer.read_bytes(),plan)
        host=item["host"];host_path=output/"commands"/("host-"+variant+".stdout")
        assert host["observation"]==identity(host_path) and host["actual_process_returncode"]==0
        host_meta,host_semantic=decode_linux(host_path.read_bytes(),plan,observer,native)
        assert host["decoded"]==host_meta and set(host["HIA"])==set(item["pinned"])=={"pc","q35"}
        totals["host_processes"]+=1;totals["host_target_brk_calls"]+=host_meta["target_brk_calls"]
        totals["host_setup_brk_queries"]+=host_meta["setup_brk_queries"]
        for board in ("pc","q35"):
            hia_semantic,trace=hia_semantics(guest,hia,variant,board)
            assert host["HIA"][board]==dict(trace=trace,comparison=comparison(host_semantic,hia_semantic))
            pinned=item["pinned"][board];records=directory/("records-"+board+".bin")
            extracted=directory/("observation-"+board+".bin")
            assert pinned["records"]==identity(records) and pinned["observation"]==identity(extracted)
            envelope,raw=decode_pinned(records.read_bytes())
            assert pinned["envelope"]==envelope and extracted.read_bytes()==raw
            decoded,semantics=decode_linux(raw,plan,observer,native)
            assert decoded==pinned["decoded"] and decoded["kernel"]["release"]=="7.3.4"
            assert pinned["comparison_host"]==comparison(semantics,host_semantic)
            assert pinned["HIA_trace"]==trace and pinned["comparison_HIA"]==comparison(semantics,hia_semantic)
            totals["pinned_linux_boots"]+=1;totals["pinned_target_brk_calls"]+=decoded["target_brk_calls"]
            totals["pinned_setup_brk_queries"]+=decoded["setup_brk_queries"]
            totals["pinned_real_SIGSEGV_observations"]+=decoded["real_SIGSEGV_observations"]
    assert totals==report["counts"]==counts() and report["scope"]==scope()
    assert report["artifacts"]==artifacts(output)
    assert identity(path)==before and sources(hia,selected)==expected_sources
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("output","hia-report","linux-reference","qemu","verify-saved"):
        parser.add_argument("--"+name,type=Path)
    args=parser.parse_args()
    if args.verify_saved:report=verify_saved(args.verify_saved)
    else:
        assert args.output and args.hia_report and args.linux_reference and args.qemu
        report=run(args.output,args.hia_report,args.linux_reference,args.qemu)
        verify_saved(args.output/"report.json")
    print(json.dumps(dict(status=report["status"],counts=report["counts"],scope=report["scope"]),sort_keys=True))
if __name__=="__main__":main()
