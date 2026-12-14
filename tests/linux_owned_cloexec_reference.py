#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw FIOCLEX/FIONCLEX observations with separate target and alias flags."""
from __future__ import annotations
import argparse, gzip, json, shutil, stat, struct, sys, time
from pathlib import Path
import linux_owned_fionread_reference as pinned
if sys.flags.optimize or not __debug__:
    raise SystemExit("Reference qualification requires assertions")
PAGE, LOW, HIGH = 4096, 0x40210000, 0x140210000
U64, FIOCLEX, FIONCLEX, INPUT_BYTES = (1 << 64) - 1, 0x5451, 0x5450, 144
SOURCE = Path(__file__).resolve().parent / "linux_reference/owned_cloexec_init.c"
sha, identity, save, run = pinned.sha, pinned.identity, pinned.save, pinned.run

def row(label, **kw):
    value = dict(label=label, nr=16, kind=0, fd_high=0, commands=[FIOCLEX],
                 pointer=LOW+128, base=LOW, rights=[3,3,3], size=64, cursor=7,
                 flags=0, target_flags=0, alias_flags=0,
                 scope="regular-file-descriptor-cloexec")
    value.update(kw)
    return value

def cases():
    for kind in (0,1,2):
        for flags in (0,0xc00):
            for target in (0,1):
                for alias in (0,1):
                    for command in (FIOCLEX,FIONCLEX):
                        yield row(f"mode-{kind}-{flags}-bits-{target}-{alias}-{command}",
                                  kind=kind,flags=flags,target_flags=target,
                                  alias_flags=alias,commands=[command])
    for target in (0,1):
        for alias in (0,1):
            for sequence in ([FIOCLEX,FIOCLEX],[FIONCLEX,FIONCLEX],
                             [FIOCLEX,FIONCLEX,FIOCLEX],[FIONCLEX,FIOCLEX,FIONCLEX]):
                yield row(f"sequence-{target}-{alias}-{sequence}",commands=sequence,
                          target_flags=target,alias_flags=alias,flags=0xc00)
    for pointer in (0,1,PAGE-1,LOW-1,LOW+PAGE+128,HIGH+128,1<<47,(1<<63)-1,U64,0xffff800000000000):
        for command in (FIOCLEX,FIONCLEX):
            yield row(f"ignored-pointer-{pointer}-{command}",pointer=pointer,
                      rights=[0,4,1],commands=[command],target_flags=1,
                      alias_flags=1,flags=0xc00,scope="argument-pointer-ignored")
    for high in (1<<32,1<<63,0xffffffff00000000):
        for field in ("nr","fd_high","command"):
            for command in (FIOCLEX,FIONCLEX):
                kw = {field: (16|high if field=="nr" else high)}
                if field=="command": kw=dict(commands=[command|high])
                else: kw["commands"]=[command]
                yield row(f"independent-high-{field}-{high}-{command}",
                          alias_flags=1,pointer=U64,**kw)
    for kind in (3,4):
        for target in (0,1):
            for alias in (0,1):
                for command in (FIOCLEX,FIONCLEX,0x1234):
                    for pointer in (0,U64):
                        yield row(f"badfd-{kind}-{target}-{alias}-{command}-{pointer}",
                                  kind=kind,commands=[command],pointer=pointer,
                                  target_flags=target,alias_flags=alias,
                                  scope="descriptor-error-before-command-and-argument")
    for command in (0,0xffffffff,(1<<32)|0x1234):
        for pointer in (0,HIGH+128,U64):
            for target in (0,1):
                for alias in (0,1):
                    yield row(f"unknown-{command}-{pointer}-{target}-{alias}",
                              commands=[command],pointer=pointer,target_flags=target,
                              alias_flags=alias,scope="selected-unsupported-commands")
    for high in (1<<32,0xffffffff00000000):
        for command in (FIOCLEX,FIONCLEX):
            yield row(f"closed-high-{high}-{command}",kind=4,fd_high=high,
                      commands=[command],pointer=U64,target_flags=1,alias_flags=1)
    for size in (0,PAGE):
        for cursor in (0,(1<<63)-1):
            for target in (0,1):
                for alias in (0,1):
                    for command in (FIOCLEX,FIONCLEX):
                        yield row(f"file-shape-{size}-{cursor}-{target}-{alias}-{command}",
                                  size=size,cursor=cursor,commands=[command],
                                  target_flags=target,alias_flags=alias)

def input_words(r):
    commands=r["commands"]
    assert 1<=len(commands)<=3
    return (r["nr"],r["kind"],r["fd_high"],*commands,*([0]*(3-len(commands))),
            r["pointer"],r["base"],*r["rights"],r["size"],r["cursor"],r["flags"],
            r["target_flags"],r["alias_flags"],len(commands),0)

def encode(rows):
    raw=bytearray(struct.pack("<8s4Q",b"FCLREQ01",1,len(rows),INPUT_BYTES,0))
    for r in rows:
        values=input_words(r)
        assert len(values)==18 and all(0<=v<=U64 for v in values)
        raw+=struct.pack("<18Q",*values)
    return bytes(raw)

def expected_steps(r):
    target=-9 if r["kind"]==4 else r["target_flags"]
    result=[]
    for command in r["commands"]:
        before=target
        if r["kind"] in (3,4): code=-9
        elif (command&0xffffffff) in (FIOCLEX,FIONCLEX):
            code=0
            target=int((command&0xffffffff)==FIOCLEX)
        else: code=-25
        result.append(dict(result=code,target_before=before,target_after=target,
                           alias_before=r["alias_flags"],alias_after=r["alias_flags"]))
    return result

def signed(value):
    return value if value<1<<63 else value-(1<<64)

def decode(raw, rows):
    assert raw[:8]==b"FCLOBS01"
    assert struct.unpack_from("<6Q",raw,8)==(1,len(rows),INPUT_BYTES,3*PAGE,144,390)
    uts=raw[56:446]
    uname={name:uts[i*65:(i+1)*65].split(b"\0",1)[0].decode()
           for i,name in enumerate(("sysname","nodename","release","version","machine","domainname"))}
    at,results=446,[]
    pattern=pinned.pattern()
    for index,r in enumerate(rows):
        head=struct.unpack_from("<5Q",raw,at);at+=40
        assert head[0]==index and head[4]==len(r["commands"])
        target,alias,opened=head[1:4]
        assert 0<=opened<1<<32 and 0<=alias<1<<32 and opened!=alias
        assert target==(U64 if r["kind"]==3 else opened|r["fd_high"])
        assert struct.unpack_from("<18Q",raw,at)==input_words(r);at+=INPUT_BYTES
        for step,expected in enumerate(expected_steps(r)):
            record_at=at
            v=struct.unpack_from("<18Q",raw,at);at+=144
            assert v[:3]==(index,step,r["commands"][step])
            assert v[14:]==(0x01021994,r["size"],3*PAGE,144)
            before,after=raw[at:at+144],raw[at+144:at+288];at+=288
            memory=raw[at:at+3*PAGE];at+=3*PAGE
            content=raw[at:at+r["size"]];at+=r["size"]
            actual=dict(result=signed(v[3]),target_before=signed(v[4]),
                        target_after=signed(v[5]),alias_before=signed(v[6]),alias_after=signed(v[7]))
            mode=0 if r["kind"]==1 else 1 if r["kind"]==2 else 2
            checks={name:actual[name]==value for name,value in expected.items()}
            checks.update(shared_cursor=v[8]==v[9]==r["cursor"],
                          complete_ofd_flags=v[10]==v[11],access_mode=(v[10]&3)==mode,
                          requested_status_flags=(v[10]&0xc00)==r["flags"],
                          control_cursor=v[12]==v[13]==r["size"],
                          complete_stat=before==after and len(before)==144,
                          complete_memory=memory==pattern,
                          complete_file=content==bytes((97+13*i)&255 for i in range(r["size"])))
            results.append(dict(index=index,step=step,label=r["label"],command=r["commands"][step],
                raw_fd=target,raw_alias=alias,raw_opened_fd=opened,observed=actual,expected=expected,
                checks=checks,status="PASS" if all(checks.values()) else "FAIL",
                cursor_before=v[8],cursor_after=v[9],ofd_flags_before=v[10],ofd_flags_after=v[11],
                control_cursor_before=v[12],control_cursor_after=v[13],
                memory_sha256=sha(memory),file_sha256=sha(content),
                stat_before_sha256=sha(before),stat_after_sha256=sha(after),
                record_offset=record_at,scope=r["scope"]))
    assert raw[at:]==b"FCLEND01"
    return dict(status="PASS" if all(r["status"]=="PASS" for r in results) else "FAIL",
        kernel=uname,cases=len(rows),calls=len(results),rows=results,
        complete_memory_bytes_compared=len(results)*3*PAGE,
        complete_stat_bytes_compared=len(results)*288,
        complete_file_bytes_compared=sum(rows[r["index"]]["size"] for r in results),
        independent_target_and_alias_flags=True,
        seed_flag_combinations=sorted({(r["target_flags"],r["alias_flags"]) for r in rows}),
        ignored_argument_pointer_calls=sum(r["scope"]=="argument-pointer-ignored" for r in results),
        ebadf_returns=sum(r["observed"]["result"]==-9 for r in results),
        enotty_returns=sum(r["observed"]["result"]==-25 for r in results),
        successful_ioctls=sum(r["observed"]["result"]==0 for r in results),
        expected_results_in_collector_input=False)

def reject_corrupted(raw, rows):
    decoded=decode(raw,rows)
    assert decoded["status"]=="PASS"
    first=decoded["rows"][0]["record_offset"]
    offsets=dict(result=first+24,target_flags=first+40,alias_flags=first+56,
                 cursor=first+72,ofd_flags=first+88,stat=first+144,
                 memory=first+144+288,file=first+144+288+3*PAGE)
    samples={}
    for name,offset in offsets.items():
        damaged=bytearray(raw);damaged[offset]^=1;samples[name]=bytes(damaged)
    samples.update(truncated=raw[:-1],trailing=raw+b"\0")
    for name,damaged in samples.items():
        rejected=False
        try:rejected=decode(damaged,rows)["status"]=="FAIL"
        except (AssertionError,ValueError,struct.error):rejected=True
        assert rejected,name
    return dict(rejected=len(samples),controls=list(samples),new_executions=0)

def verify_saved(report):
    assert report["status"] in ("PASS","DEVELOPMENT_OBSERVED")
    for path,item in report["source_inputs"].items():
        assert identity(path)=={k:item[k] for k in ("path","bytes","sha256")}
        assert identity(item["snapshot"]["path"])==item["snapshot"]
    for item in report["tools"].values():
        assert identity(item["path"])==item
    for key in ("reference_kernel","reference_configuration","reference_build_report",
                "init","inputs","controls","initramfs"):
        assert identity(report[key]["path"])==report[key]
    pinned.verify_sources()
    rows=json.loads(Path(report["controls"]["path"]).read_bytes())
    count=0
    for name,campaign in report["campaigns"].items():
        assert identity(campaign["observation"]["path"])==campaign["observation"]
        decoded=decode(Path(campaign["observation"]["path"]).read_bytes(),rows)
        expected={k:v for k,v in campaign.items() if k not in ("observation","target_kernel_execution")}
        assert json.loads(json.dumps(decoded))==json.loads(json.dumps(expected))
        assert decoded["status"]=="PASS"
        count+=decoded["calls"]
    return dict(status="PASS",raw_ioctl_observations=count,new_native_hia_calls=0,
                new_linux_executions=0,source_inputs=len(report["source_inputs"]))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("repository","kernel-build","qemu","qemu-binary","output"):
        parser.add_argument("--"+name,type=Path)
    parser.add_argument("--host-only",action="store_true")
    parser.add_argument("--verify-report",type=Path)
    a=parser.parse_args()
    if a.verify_report is not None:
        print(json.dumps(verify_saved(json.loads(a.verify_report.read_bytes())),sort_keys=True))
        return
    for key,value in vars(a).items():
        if key not in ("host_only","verify_report"):
            assert value is not None,key
            setattr(a,key,value.resolve())
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.linux-owned-cloexec-reference.v1",status="FAIL",
        full_linux_acceptance="HOLD",runtime_qualified=False,native_hia_calls=0,
        heptakernel_guest_executions=0,development_host_only=a.host_only,commands=[],campaigns={},
        source_base="386a6bbf2d49c4d241cfb2bd12c2776b6f0e11d3",
        scope="Selected regular-file FIOCLEX/FIONCLEX and unsupported-command controls; target and alias descriptor flags observed separately.",
        expected_results_in_guest_inputs=False)
    def checkpoint():save(out/"report.json",report)
    try:
        lock_path=a.repository/"compatibility/linux-shmem-reference-lock.json"
        lock=json.loads(lock_path.read_bytes())
        kernel,config=a.kernel_build/"arch/x86/boot/bzImage",a.kernel_build/".config"
        build_path=a.kernel_build/"reference-build-report.json"
        built=json.loads(build_path.read_bytes())
        assert identity(kernel)["sha256"]==lock["bzImage_sha256"]==built["bzImage"]["sha256"]
        assert identity(config)["sha256"]==lock["configuration_sha256"]==built["resolved_config_sha256"]
        assert built["status"]=="PASS" and built["kernel_release"]==lock["kernel_release"]=="7.3.4"
        sources=[Path(__file__).resolve(),SOURCE,Path(pinned.__file__).resolve(),lock_path,
                 *sorted(p for p in pinned.LOCKED.rglob("*") if p.is_file())]
        report["source_inputs"]={}
        for i,path in enumerate(sources):
            snap=out/"sources"/f"{i:02d}-{path.name}";snap.parent.mkdir(exist_ok=True)
            snap.write_bytes(path.read_bytes())
            report["source_inputs"][str(path)]=dict(identity(path),snapshot=identity(snap))
        tools={name:identity(Path(shutil.which(name))) for name in ("gcc","nm","readelf")}
        tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
        assert tools["qemu_binary"]["sha256"]=="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
        report.update(tools=tools,reference_kernel=identity(kernel),reference_configuration=identity(config),
                      reference_build_report=identity(build_path),reference_sources=pinned.verify_sources())
        proc,cmd=run([a.qemu,"--version"],out,"qemu-version");report["commands"].append(cmd)
        assert proc.returncode==0 and b"10.0.13" in proc.stdout
        init=out/"init"
        argv=[tools["gcc"]["path"],"-std=c11","-Os","-ffreestanding","-fno-builtin",
              "-fno-stack-protector","-fno-tree-loop-distribute-patterns","-fno-strict-aliasing",
              "-fno-pie","-no-pie","-nostdlib","-static","-Wl,--build-id=none","-Wl,-e,_start",SOURCE,"-o",init]
        proc,cmd=run(argv,out,"compile");report["commands"].append(cmd)
        assert proc.returncode==0,proc.stderr
        proc,cmd=run([tools["nm"]["path"],"-u",init],out,"undefined");report["commands"].append(cmd)
        assert proc.returncode==0 and not proc.stdout.strip()
        proc,cmd=run([tools["readelf"]["path"],"-l",init],out,"program-headers");report["commands"].append(cmd)
        assert proc.returncode==0 and b"INTERP" not in proc.stdout
        rows=list(cases())
        assert 0<len(rows)<=512 and len({r["label"] for r in rows})==len(rows)
        payload=encode(rows);(out/"cases.bin").write_bytes(payload);save(out/"controls.json",rows)
        entries=[(name,stat.S_IFDIR|0o755,b"",0,0) for name in ("dev","proc")]
        entries+=[("dev/console",stat.S_IFCHR|0o600,b"",5,1),("init",stat.S_IFREG|0o755,init.read_bytes(),0,0),
                  ("cases.bin",stat.S_IFREG|0o400,payload,0,0)]
        initrd=out/"initramfs.cpio.gz";initrd.write_bytes(gzip.compress(pinned.newc(entries),mtime=0))
        report.update(init=identity(init),inputs=identity(out/"cases.bin"),controls=identity(out/"controls.json"),
            initramfs=identity(initrd),input_freeze_monotonic_ns=time.monotonic_ns(),
            cases=len(rows),raw_ioctls_per_execution=sum(len(r["commands"]) for r in rows))
        checkpoint()
        proc,cmd=run([init],out,"host",input=payload);report["commands"].append(cmd)
        assert proc.returncode==0 and b"HEPTAKERNEL_CLOEXEC_REFERENCE COMPLETE" in proc.stderr
        host=decode(proc.stdout,rows)
        report["campaigns"]["host"]=dict(host,observation=identity(out/"host.stdout"),target_kernel_execution=False)
        assert host["status"]=="PASS",[r for r in host["rows"] if r["status"]!="PASS"][:4]
        report["observation_corruption_controls"]=reject_corrupted(proc.stdout,rows)
        checkpoint()
        if not a.host_only:
            for board in ("pc","q35"):
                records=out/(board+"-records.bin")
                argv=[a.qemu,"-machine",board,"-cpu","qemu64,la57=off","-m","128M","-smp","1","-accel","tcg",
                    "-nodefaults","-display","none","-serial","stdio","-monitor","none","-no-reboot",
                    "-device","isa-debug-exit,iobase=0xf4,iosize=0x4","-chardev","file,id=records,path="+str(records),
                    "-device","isa-debugcon,iobase=0xe8,chardev=records","-kernel",kernel,"-initrd",initrd,
                    "-append","console=ttyS0 panic=-1 rdinit=/init no5lvl"]
                proc,cmd=run(argv,out,"linux-"+board,timeout=55);report["commands"].append(cmd);checkpoint()
                assert proc.returncode==33 and b"HEPTAKERNEL_CLOEXEC_REFERENCE COMPLETE" in proc.stdout
                result=decode(records.read_bytes(),rows)
                assert result["kernel"]["release"]==lock["kernel_release"] and result["status"]=="PASS"
                report["campaigns"][board]=dict(result,observation=identity(records),target_kernel_execution=True)
                checkpoint()
            fields=("observed","cursor_before","cursor_after","ofd_flags_before","ofd_flags_after",
                    "control_cursor_before","control_cursor_after","memory_sha256","file_sha256")
            select=lambda name:[{k:r[k] for k in fields} for r in report["campaigns"][name]["rows"]]
            assert select("pc")==select("q35")
            report["host_effects_match_pinned"]=select("host")==select("pc")
        report.update(status="DEVELOPMENT_OBSERVED" if a.host_only else "PASS",
            selected_pinned_reference_qualified=not a.host_only,
            host_linux_calls=report["campaigns"]["host"]["calls"],pinned_linux_boots=0 if a.host_only else 2,
            pinned_linux_calls=sum(report["campaigns"][b]["calls"] for b in ("pc","q35") if b in report["campaigns"]))
        report["complete_saved_observation_readback"]=verify_saved(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ("status","cases","raw_ioctls_per_execution","host_linux_calls",
                     "pinned_linux_boots","pinned_linux_calls","complete_saved_observation_readback")},sort_keys=True))

if __name__=="__main__":
    main()

