#!/usr/bin/env python3
"""Qualify isolated native scalar linking and unchanged ordinary Core output."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
from hia_link_scalar_support import PROVIDER, CALLER, elf, bundle, gate_call, run, sha, load_gate, link_and_observe
import bootstrap_hia_link_scalar as bootstrap
import bootstrap_hia_kernel as kernel_bootstrap
COMPILER = None
PROFILE = "hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf\n"


def module(name, parameters, return_type, body, *, imports="", effects=""):
    signature = ",".join(f"a{i}:{typ}" for i, typ in enumerate(parameters))
    return (PROFILE + f"exports({name})\n" + imports +
            f"fn {name}({signature}) -> ({return_type}) effects({effects}) entry(start)\n"
            f"block start({signature})\n" + body + "end\n").encode()


def compile_object(directory, name, source, *, compiler=None, accepted=True):
    if compiler is None:
        compiler = COMPILER
    prefix = directory / name
    prefix.with_suffix(".hepta").write_bytes(source)
    result = subprocess.run([str(compiler.resolve())], input=source, env={"PATH":""}, capture_output=True, timeout=60)
    prefix.with_suffix(".stdout").write_bytes(result.stdout)
    prefix.with_suffix(".stderr").write_bytes(result.stderr)
    receipt = dict(name=name, source_sha256=sha(source), compiler_sha256=sha(compiler.read_bytes()),
                   exit=result.returncode, output_bytes=len(result.stdout), output_sha256=sha(result.stdout))
    if accepted:
        assert result.returncode == 0 and result.stdout[:4] == b"\x7fELF", receipt
        prefix.with_suffix(".o").write_bytes(result.stdout)
    else:
        assert result.returncode == 2 and not result.stdout, receipt
    return prefix.with_suffix(".o"), receipt


def observe_generic(directory, objects, exported, parameter_types, result_type, vectors, *, pass_fds=()):
    shared = directory / (exported + ".so")
    raws = [p.read_bytes() for p in objects]
    command = ["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), *map(str, objects)]
    if pass_fds:
        subprocess.run(command, capture_output=True, check=True, timeout=60, pass_fds=pass_fds)
    else:
        run(command)
    assert not run(["nm", "-u", str(shared)]).strip()
    final = elf(shared.read_bytes())
    assert ".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"]
    text = final["sections"][".text"]
    bindings = []
    for path, raw in zip(objects, raws):
        original = elf(raw)
        entry_name, entry = next((name, row) for name, row in original["symbols"].items() if row["info"] == 18 and row["section"] == 1)
        base = final["symbols"][entry_name]["value"] - entry["value"]
        expected = bytearray(original["sections"][".text"]["data"])
        relocations = []
        for at in range(0, original["sections"][".rela.text"]["size"], 24):
            offset, info, addend = struct.unpack_from("<QQq", original["sections"][".rela.text"]["data"], at)
            target_name = original["records"][info >> 32]["name"]
            target = final["symbols"][target_name]["value"]
            assert info & 0xffffffff == 4 and addend == -4 and expected[offset-1] == 0xe8
            assert expected[offset:offset+4] == b"\0" * 4
            displacement = target + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into("<i", expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, displacement=displacement))
        assert text["data"][base-text["address"]:base-text["address"]+len(expected)] == bytes(expected)
        bindings.append(dict(object_sha256=sha(raw), original_text_sha256=sha(original["sections"][".text"]["data"]),
                             linked_text_sha256=sha(bytes(expected)), only_declared_rel32_changed=True, relocations=relocations))
    library = C.CDLL(str(shared.resolve()))
    function = getattr(library, exported)
    function.argtypes = parameter_types
    function.restype = result_type
    base = C.cast(function,C.c_void_p).value - final["symbols"][exported]["value"]
    assert C.string_at(base + text["address"], text["size"]) == text["data"]
    observations = []
    for arguments, expected in vectors:
        actual = function(*arguments)
        assert actual == expected, (exported, arguments, expected, actual)
        observations.append(dict(arguments=arguments, expected=expected, actual=actual))
    assert all(p.read_bytes() == raw for p, raw in zip(objects, raws))
    return dict(shared_sha256=sha(shared.read_bytes()), complete_loaded_text_unchanged=True,
                bindings=bindings, native_observations=observations, undefined_symbols=[])


def dependencies(require_integration=False):
    names = (
        "compatibility/hia-toolchain-lock.json", "compatibility/hia-kernel-toolchain-lock.json",
        "compatibility/hia-link-scalar-toolchain-lock.json", "tools/bootstrap_hia.py", "tools/bootstrap_hia_kernel.py",
        "tools/bootstrap_hia_link_scalar.py", "tools/hia_link_scalar_overlay.py",
        "tools/author_hia_scalar_prelink.py", "src/hia_scalar_prelink.hepta",
        "tests/hia_link_scalar_support.py", "tests/test_hia_link_scalar.py",
        "tests/test_hia_link_scalar_legacy.py", "tools/hia_link_scalar.mk",
        "docs/native-hia-scalar-link.md", "src/kernel.hepta", "src/vfs_open_owner.hepta",
        "src/vfs_iovec.hepta", "src/x86_vfs_scalar_syscalls.hepta",
        "src/x86_vfs_lifecycle_syscalls.hepta", "src/x86_vfs_dupfd_syscalls.hepta",
    )
    paths = {ROOT / name for name in names}
    integration = (ROOT / "Makefile", ROOT / ".github/workflows/native-hia-scalar-link.yml")
    if require_integration:
        assert all(p.is_file() for p in integration)
        assert "include tools/hia_link_scalar.mk" in (ROOT / "Makefile").read_text()
        paths.update(integration)
    assert all(p.is_file() for p in paths)
    return sorted(paths)


def tool_identities(args):
    paths = {"python":Path(sys.executable).resolve(), "core":args.core_compiler.resolve(),
             "link_compiler":(args.compiler_dir / "compiler-rebuilt-2").resolve(),
             "native_producer":(args.kernel_compiler_dir / "compiler-rebuilt-2").resolve()}
    for name in ("ld", "nm", "readelf", "objdump"):
        found = shutil.which(name)
        assert found, name
        paths[name] = Path(found).resolve()
    return {name:dict(path=str(path),sha256=sha(path.read_bytes())) for name,path in paths.items()}


def main():
    global COMPILER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--kernel-compiler-dir", type=Path, required=True)
    parser.add_argument("--require-integration", action="store_true")
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    qualification = bootstrap.validate_compiler(args.compiler_dir)
    producer_qualification = kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
    upstream = bootstrap.validate_upstream(args.root)
    COMPILER = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    assert sha(args.core_compiler.read_bytes()) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    gate_source = ROOT / "src/hia_scalar_prelink.hepta"
    assert sha(gate_source.read_bytes()) == bootstrap.load_lock()["prelink_source_sha256"]
    paths = dependencies(args.require_integration)
    frozen = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}
    for path in paths:
        target = args.output / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(path.read_bytes())
    tools = tool_identities(args)
    gate_lib, gate, gate_receipt = load_gate(args.output, gate_source, args.core_compiler)
    before = sha(COMPILER.read_bytes())
    assert before == "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"
    report = dict(schema="heptakernel.native-hia-scalar-link.v1", status="FAIL", full_linux_acceptance="HOLD",
                  native_compiler_sha256=before, native_prelink=gate_receipt,
                  source_inputs=frozen, tools=tools, bootstrap_qualification=qualification,
                  kernel_producer_qualification=producer_qualification, upstream=upstream,
                  guest_executions=0, privileged_subject_execution=False,
                  three_view_cross_object_abi_qualified=False, formal_compiler_or_object_provenance_proof=False,
                  compiler_refusals=[], gate_observations=[], actual_calls=[], native_emitter_controls=[])
    def save():
        (args.output / "report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    def admit(name, objects, expected):
        payload = bundle([p.read_bytes() for p in objects])
        (args.output / (name+".bundle")).write_bytes(payload)
        code, output, scratch = gate_call(gate,payload)
        (args.output / (name+".gate-output")).write_bytes(output)
        (args.output / (name+".gate-workspace")).write_bytes(scratch)
        row = dict(name=name, expected=expected, actual=code, input_sha256=sha(payload),
                   object_sha256=[sha(p.read_bytes()) for p in objects], output_sha256=sha(output),
                   workspace_sha256=sha(scratch),
                   read_only_elf_bundle_mapping=True, complete_input_unchanged=True,
                   refused_output_unchanged=output==b"\xa5"*256 if expected else None)
        report["gate_observations"].append(row)
        save()
        assert code == expected and (expected==0 or output==b"\xa5"*256), row
        if expected == 0:
            parsed = [elf(p.read_bytes()) for p in objects]
            record_count = sum(struct.unpack_from("<Q",item["sections"][".hia.abi"]["data"],16)[0] for item in parsed)
            relocation_count = sum(item["sections"][".rela.text"]["size"]//24 for item in parsed)
            assert output[:8] == b"HIALOK01"
            assert struct.unpack_from("<QQQ",output,8) == (len(objects),record_count,relocation_count)
            order = list(struct.unpack_from("<"+"Q"*len(objects),output,32))
            assert sorted(order) == list(range(len(objects))) and output[32+8*len(objects):] == b"\0"*(224-8*len(objects))
            row["native_acceptance"] = dict(objects=len(objects),records=record_count,relocations=relocation_count,order=order)
            save()
        return row
    try:
        generated = subprocess.run([sys.executable,"-I","-S","-B",str(ROOT/"tools/author_hia_scalar_prelink.py"),
                                    "--root",str(args.root.resolve()),"--output",str(args.output/"prelink-authoring")],
                                   capture_output=True,timeout=120)
        (args.output/"prelink-authoring.stdout").write_bytes(generated.stdout)
        (args.output/"prelink-authoring.stderr").write_bytes(generated.stderr)
        assert generated.returncode==0,generated.stderr.decode(errors="replace")
        assert (args.output/"prelink-authoring/prelink.hepta").read_bytes()==gate_source.read_bytes()
        report["prelink_source_reproduced_exactly"]=True
        refusals = {
            "import-seven":CALLER.replace(b"native_add(u64,u64)",b"native_add(u64,u64,u64,u64,u64,u64,u64)"),
            "provider-seven":module("native_add",["u64"]*7,"u64","  ret(a0)\n"),
            "view-import":CALLER.replace(b"native_add(u64,u64)",b"native_add(readbuf,u64)"),
            "owner-import":CALLER.replace(b"native_add(u64,u64)",b"native_add(buffer,u64)"),
            "view-export":module("view_length",["readbuf"],"usize","  result:usize = buffer.len(a0)\n  ret(result)\n",effects="read"),
            "alloc-effect":PROVIDER.replace(b"effects()",b"effects(alloc)"),
            "calloc-import":CALLER.replace(b"native_add",b"calloc"),
            "free-import":CALLER.replace(b"native_add",b"free"),
            "duplicate-import":CALLER.replace(b"import native_add(u64,u64) -> (u64) effects()\n",b"import native_add(u64,u64) -> (u64) effects()\n"*2),
            "import-local-collision":CALLER.replace(b"native_add",b"native_caller"),
            "wrong-argument-type":CALLER.replace(b"native_add(u64,u64)",b"native_add(u32,u64)"),
            "wrong-result-type":CALLER.replace(b"import native_add(u64,u64) -> (u64)",b"import native_add(u64,u64) -> (u32)"),
            "missing-caller-effect":CALLER.replace(b"import native_add(u64,u64) -> (u64) effects()",b"import native_add(u64,u64) -> (u64) effects(read)"),
            "ordinary-core-import":CALLER.replace(b"hepta.hia.program.link-scalar.v1",b"hepta.hia.program.v8"),
        }
        for name, raw in refusals.items():
            _, receipt = compile_object(args.output,name,raw,accepted=False)
            report["compiler_refusals"].append(receipt)
            save()
        provider, provider_receipt = compile_object(args.output,"provider",PROVIDER)
        caller, caller_receipt = compile_object(args.output,"caller",CALLER)
        report["primary_objects"]=[provider_receipt,caller_receipt]
        admit("accepted-original",[provider,caller],0)
        report["actual_calls"].append(dict(name="two-object-u64",receipt=link_and_observe(args.output,[provider,caller])))
        admit("missing-provider",[caller],10)
        admit("duplicate-provider",[provider,caller,provider],9)
        mismatches = {
            "return-width":module("native_add",["u64","u64"],"u32","  total:u64 = int.add.wrap(a0,a1)\n  value:u32 = int.cast(total) {\"mode\":\"wrap\"}\n  ret(value)\n"),
            "argument-width":module("native_add",["u32","u64"],"u64","  first:u64 = int.cast(a0) {\"mode\":\"wrap\"}\n  value:u64 = int.add.wrap(first,a1)\n  ret(value)\n"),
            "arity":module("native_add",["u64"],"u64","  ret(a0)\n"),
            "effects":PROVIDER.replace(b"effects()",b"effects(read)"),
        }
        for name, raw in mismatches.items():
            obj, receipt = compile_object(args.output,"provider-"+name,raw)
            admit("mismatch-"+name,[obj,caller],8)
        first = module("cycle_a",["u64"],"u64","  value:u64 = call(a0) {\"function\":\"cycle_b\"}\n  ret(value)\n",imports="import cycle_b(u64) -> (u64) effects()\n")
        second = module("cycle_b",["u64"],"u64","  value:u64 = call(a0) {\"function\":\"cycle_a\"}\n  ret(value)\n",imports="import cycle_a(u64) -> (u64) effects()\n")
        ca,_=compile_object(args.output,"cycle-a",first)
        cb,_=compile_object(args.output,"cycle-b",second)
        admit("cross-object-cycle",[ca,cb],11)
        legacy,_=compile_object(args.output,"legacy-seven-provider",refusals["provider-seven"].replace(b"hepta.hia.program.link-scalar.v1",b"hepta.hia.program.v8"))
        admit("legacy-provider-no-metadata",[legacy,caller],3)

        body = "  c1:u64 = const() {\"value\":3}\n  c2:u64 = const() {\"value\":5}\n  c3:u64 = const() {\"value\":7}\n  c4:u64 = const() {\"value\":11}\n  c5:u64 = const() {\"value\":13}\n"
        for i in range(1,6):
            body += f"  m{i}:u64 = int.mul.wrap(a{i},c{i})\n"
            body += f"  s{i}:u64 = int.add.wrap({'a0' if i==1 else 's'+str(i-1)},m{i})\n"
        body += "  ret(s5)\n"
        six_provider=module("six_target",["u64"]*6,"u64",body,effects="read")
        six_caller=module("six_caller",["u64"]*6,"u64","  value:u64 = call(a0,a1,a2,a3,a4,a5) {\"function\":\"six_target\"}\n  ret(value)\n",imports="import six_target(u64,u64,u64,u64,u64,u64) -> (u64) effects(read)\n",effects="read")
        six_a,_=compile_object(args.output,"six-provider",six_provider)
        six_b,_=compile_object(args.output,"six-caller",six_caller)
        admit("six-register-signature-effects",[six_a,six_b],0)
        vector=(0x100000001,0x200000003,0x400000005,0x800000007,0x100000000b,0x200000000d)
        expected=sum(a*w for a,w in zip(vector,(1,3,5,7,11,13))) & ((1<<64)-1)
        report["actual_calls"].append(dict(name="six-register-u64",receipt=observe_generic(args.output,[six_a,six_b],"six_caller",[C.c_uint64]*6,C.c_uint64,[(vector,expected)])))
        empty_a,_=compile_object(args.output,"void-provider",module("void_target",[],"","  ret()\n"))
        empty_b,_=compile_object(args.output,"void-caller",module("void_caller",[],"u64","  _ = call() {\"function\":\"void_target\"}\n  value:u64 = const() {\"value\":4294967297}\n  ret(value)\n",imports="import void_target() -> () effects()\n"))
        admit("zero-argument-void-return",[empty_a,empty_b],0)
        report["actual_calls"].append(dict(name="zero-argument-void",receipt=observe_generic(args.output,[empty_a,empty_b],"void_caller",[],C.c_uint64,[((),4294967297)])))
        signed_a,_=compile_object(args.output,"signed-provider",module("signed_target",["i64"],"i64","  ret(a0)\n"))
        signed_b,_=compile_object(args.output,"signed-caller",module("signed_caller",["i64"],"i64","  value:i64 = call(a0) {\"function\":\"signed_target\"}\n  ret(value)\n",imports="import signed_target(i64) -> (i64) effects()\n"))
        admit("signed-scalar-signature",[signed_a,signed_b],0)
        report["actual_calls"].append(dict(name="signed-i64",receipt=observe_generic(args.output,[signed_a,signed_b],"signed_caller",[C.c_int64],C.c_int64,[((-1,),-1),((-(1<<63),),-(1<<63))])))

        for control, expected_code in (("wrong-relocation-addend",7),("wrong-metadata-symbol",5),
                                       ("wrong-metadata-name",6),("wrong-metadata-call-count",7)):
            candidate = args.output / ("compiler-source-"+control)
            command = [sys.executable,"-I","-S","-B",str(ROOT/"tools/hia_link_scalar_overlay.py"),
                       "--root",str(args.root.resolve()),"--output",str(candidate),"--control",control]
            authored = subprocess.run(command,capture_output=True,timeout=60)
            (args.output/(control+".author.stdout")).write_bytes(authored.stdout)
            (args.output/(control+".author.stderr")).write_bytes(authored.stderr)
            assert authored.returncode==0
            producer=args.kernel_compiler_dir.resolve()/"compiler-rebuilt-2"
            seed=(candidate/"candidate-seed.hepta").read_bytes()
            generated=subprocess.run([str(producer)],input=seed,env={"PATH":""},capture_output=True,timeout=60)
            (args.output/(control+".compiler.stdout")).write_bytes(generated.stdout)
            (args.output/(control+".compiler.stderr")).write_bytes(generated.stderr)
            assert generated.returncode==0 and generated.stdout[:4]==b"\x7fELF"
            compiler=args.output/(control+".compiler")
            compiler.write_bytes(generated.stdout);compiler.chmod(0o755)
            subject,receipt=compile_object(args.output,control,CALLER,compiler=compiler)
            assert elf(subject.read_bytes())["sections"][".text"]["data"]==elf(caller.read_bytes())["sections"][".text"]["data"]
            admit(control,[provider,subject],expected_code)
            report["native_emitter_controls"].append(dict(name=control,expected_gate_status=expected_code,
                seed_source_sha256=sha(seed),producer_sha256=sha(producer.read_bytes()),compiler_sha256=sha(generated.stdout),
                subject=receipt,subject_text_unchanged=True,object_produced_by_native_hia=True,machine_code_patched=False))
            save()
        assert sha(COMPILER.read_bytes())==before
        legacy = subprocess.run([sys.executable,"-I","-S","-B",str(ROOT/"tests/test_hia_link_scalar_legacy.py"),
                                 "--core-compiler",str(args.core_compiler.resolve()),"--compiler",str(COMPILER),
                                 "--output",str(args.output/"legacy")],capture_output=True,timeout=300)
        (args.output/"legacy.stdout").write_bytes(legacy.stdout)
        (args.output/"legacy.stderr").write_bytes(legacy.stderr)
        assert legacy.returncode==0,legacy.stderr.decode(errors="replace")
        legacy_report=json.loads((args.output/"legacy/report.json").read_bytes())
        assert legacy_report["status"]=="PASS"
        report["legacy"]={"report_sha256":sha((args.output/"legacy/report.json").read_bytes()),
                          "cases":len(legacy_report["rows"]),"all_recorded_outputs_and_refusals_identical":True}
        assert {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}==frozen
        assert tool_identities(args)==tools and bootstrap.validate_upstream(args.root)==upstream
        assert bootstrap.validate_compiler(args.compiler_dir)==qualification
        report["inputs_and_tools_reread_unchanged"]=True
        report["status"]="PASS"
    except Exception as error:
        report["error"]=repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status="PASS",compiler_refusals=len(report["compiler_refusals"]),gate_observations=len(report["gate_observations"]),
                          actual_call_profiles=len(report["actual_calls"]),native_emitter_controls=len(report["native_emitter_controls"]),guest_executions=0)))


if __name__=="__main__":
    main()
