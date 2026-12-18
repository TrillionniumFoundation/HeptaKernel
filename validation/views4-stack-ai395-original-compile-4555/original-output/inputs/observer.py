#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Double-compile four fixed views-profile VFS providers with the original qualified compiler."""
from pathlib import Path
import ast,hashlib,json,os,platform,re,resource,stat,struct,subprocess,sys,time,traceback
ROOT = Path("/var/tmp/heptakernel-8180-views4-stack-01")
SOURCE_ROOT = ROOT / "source"
RESTORED = ROOT / "restored"
HELPER = ROOT / "helpers/original-frame-helpers.py"
OUTPUT = ROOT / "output"
FIXED = {
  "original04": {
    "source": "5c9693c9093125b8d28cca4d6400505b3cc2da6f",
    "symbol": "vfs_dupfd_syscalls"
  },
  "original15": {
    "source": "2343fe7bca9feda5e0f815b806a728534808d119",
    "symbol": "open_owner"
  },
  "original19": {
    "source": "e614c437791bdf994099308a4d5610e255460174",
    "symbol": "ram_file_positional"
  },
  "original21": {
    "source": "72a17b38ccc03d72c786d57ee137d68c6560f74a",
    "symbol": "open_owner_rwf"
  }
}
COMPILER_BLOB = "56a78bd57f33313b8ecbec3a87cf10794940956f"
HELPER_BLOB = "9db079c9cea596c818119c425f3d9ce5ee15a585"
PRIOR_BLOB = "d14416ff0c043df0a1601db5f5aefe31740ab074"
MAX_ALL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
INPUTS = {}
COMMANDS = []
REPORT = {"schema":"heptakernel.vfs-four-original-views-double-compile.v1","status":"STARTED","commands":COMMANDS,"actual_HIA_compiler_calls":0,"actual_native_entries":0,"actual_Analyzer_calls":0,"host_kernel_activation":False,"guest_executions":0,"objects":{},"actual_stack":None,"whole_linux_acceptance":"HOLD"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path, blob=None):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "ordinary input " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
         == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         "stable whole read " + str(path))
    got = identity(raw)
    if blob is not None:
        need(got["git_blob"] == blob, "fixed original " + str(path))
    return raw, {**got, "mode": stat.S_IMODE(after.st_mode)}

def take(path, blob=None):
    raw, row = read(path, blob)
    name = str(path)
    need(name not in INPUTS or INPUTS[name] == row, "changed input")
    INPUTS[name] = row
    return raw

def save(name, raw, mode=0o600):
    budget(len(raw))
    path = OUTPUT / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    need(read(path)[0] == raw, "saved whole original")
    return identity(raw)

def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def original_helpers(raw):
    names = {"need", "identity", "write_new", "source_signatures", "canonical_object", "compiler_call"}
    constants = {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}
    nodes = []
    seen_functions, seen_constants = set(), set()
    for node in ast.parse(raw).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
            seen_functions.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                nodes.append(node)
                seen_constants.add(node.targets[0].id)
    need(seen_functions == names and seen_constants == constants, "complete original helper closure")
    ns = dict(re=re, struct=struct, hashlib=hashlib, subprocess=subprocess, time=time)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<unchanged-original-frame-helpers>", "exec"), ns)
    REPORT["unchanged_original_helper_AST"] = [
        {"name": node.name if isinstance(node, ast.FunctionDef) else node.targets[0].id,
         "lineno": node.lineno, "end_lineno": node.end_lineno,
         "AST_sha256": hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()}
        for node in nodes]
    return ns

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "output symlink")
        if path.is_dir():
            continue
        _, row = read(path)
        result[str(path.relative_to(root))] = row
    return result

def budget(pending=0):
    outputs = inventory(OUTPUT) if OUTPUT.exists() else {}
    all_files = dict(INPUTS)
    all_files.update({str(OUTPUT / key): row for key, row in outputs.items()})
    need(all(row["bytes"] <= MAX_FILE for row in all_files.values()), "64MiB member cap")
    size = sum(row["bytes"] for row in all_files.values())
    need(size + pending <= MAX_ALL, "complete charged input/output128MiB budget")
    return {"charged_files": len(all_files), "bytes": size, "pending": pending,
            "maximum": MAX_ALL, "member_maximum": MAX_FILE}

def verify_inputs():
    for name, expected in INPUTS.items():
        need(read(Path(name))[1] == expected, "final unchanged input " + name)

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize, "Python -I -S -B without optimization")
    need(os.geteuid() == 1000, "unprivileged original account")
    need(not OUTPUT.exists(), "fresh output, no replay")
    os.umask(0o077)
    sources = {name: take(SOURCE_ROOT / (name + ".hepta"), row["source"]) for name,row in FIXED.items()}
    helper_raw = take(HELPER, HELPER_BLOB)
    prior_raw = take(RESTORED / "original-views-report.json", PRIOR_BLOB)
    prior = json.loads(prior_raw)
    need(prior["status"] == "PASS" and len(prior["compiler_inputs"]) == 43, "original43 qualification")
    ordinary = RESTORED / "ordinary"
    need({str(p.relative_to(ordinary)) for p in ordinary.rglob("*") if p.is_file()}
         == set(prior["compiler_inputs"]), "whole43 set")
    for name,wanted in prior["compiler_inputs"].items():
        raw = take(ordinary / name, wanted["git_blob"])
        need(identity(raw) == {key:wanted[key] for key in identity(raw)}, "whole43 identity")
    release = json.loads(take(ordinary / "report.json"))
    need(release["status"] == "PASS" and release["native_successor_rebuilds"] == 3
         and release["all_four_native_executables_byte_identical"] is True, "original fixed-point receipt")
    compiler_raw = take(ordinary / "compiler-rebuilt-2", COMPILER_BLOB)
    own = take(Path(__file__).resolve())
    need(identity(own)["git_blob"] == os.environ["HEPTAKERNEL_OBSERVER_GIT_BLOB"], "frozen observer")
    python = Path(sys.executable).resolve(strict=True)
    python_identity = identity(take(python))
    REPORT.update(python_version=sys.version,platform=platform.platform(),
                  python={"path":str(python),**python_identity},whole_system_libraries_custody_claim=False,
                  original_compiler=identity(compiler_raw),original_toolchain_files=43,
                  original_helper=identity(helper_raw),observer=identity(own))
    OUTPUT.mkdir(mode=0o700)
    save("inputs/observer.py",own)
    save("inputs/original-frame-helper.py",helper_raw)
    save("inputs/ordinary-qualification.json",prior_raw)
    helper = original_helpers(helper_raw)
    budget(len(compiler_raw))
    compiler = OUTPUT / "inputs/original-compiler"
    helper["write_new"](compiler,compiler_raw,0o500)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
    resource.setrlimit(resource.RLIMIT_CPU,(120,120))
    for name,row in FIXED.items():
        data = sources[name]
        expected_prefix = ("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports("
                           + row["symbol"] + ")\n").encode()
        need(data.startswith(expected_prefix) and b"\nimport " not in data,"fixed views provider declaration")
        save("inputs/"+name+".hepta",data)
        output = OUTPUT / name
        output.mkdir(mode=0o700)
        first = helper["compiler_call"](compiler,data,output,name+"-compile-1",REPORT)
        second = helper["compiler_call"](compiler,data,output,name+"-compile-2",REPORT)
        need(first == second,"two complete original compiler outputs")
        metadata = {"source_export_order":[row["symbol"]],"source_import_order":[],"imports":{},
                    "exports":{row["symbol"]:{"parameters":[6,7,7],"result":3,"effects":14,"call_sites":0}}}
        config = {"section":".hia.abi","external_calls":0,"records":1,"magic":"HIALVW01","contract":1}
        observed = helper["canonical_object"](first,metadata,config)
        save(name+"/candidate.o",first)
        REPORT["objects"][name] = {"source":identity(data),"object":identity(first),
                                  "canonical_object":observed,"symbol":row["symbol"]}
        REPORT["actual_HIA_compiler_calls"] += 2
    need(len(REPORT["objects"]) == 4 and REPORT["actual_HIA_compiler_calls"] == 8,"complete fixed campaign")
    verify_inputs()
    REPORT["all_fixed_inputs_and_43_toolchain_files_reread"] = True
    REPORT["inputs"] = INPUTS
    REPORT["artifacts_before_report"] = inventory(OUTPUT)
    REPORT["budget_before_report"] = budget()
    REPORT["status"] = "FOUR_ORIGINAL_VIEWS_DOUBLE_COMPILE_CANONICAL_OBJECT_PASS"
    save("report.json",serial(REPORT))
    budget()
    print(json.dumps({"status":REPORT["status"],"report":identity(read(OUTPUT/"report.json")[0]),
                      "actual_HIA_compiler_calls":REPORT["actual_HIA_compiler_calls"],
                      "actual_native_entries":0,"actual_Analyzer_calls":0},sort_keys=True))

try:
    main()
except BaseException as error:
    REPORT.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),
                                     "traceback":traceback.format_exc()},inputs=INPUTS)
    REPORT["actual_HIA_compiler_calls"] = sum(row.get("started") is True for row in COMMANDS)
    if OUTPUT.is_dir() and not (OUTPUT/"report.json").exists():
        save("report.json",serial(REPORT))
    print(json.dumps({"status":"FAIL","error":REPORT["error"],
                      "original_outputs_preserved":True,"automatic_retry":False},sort_keys=True))
    raise SystemExit(1)
