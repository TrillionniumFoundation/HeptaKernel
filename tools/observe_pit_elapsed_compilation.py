#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the new pure PIT elapsed arithmetic module; never run its output."""
import argparse
import ast
import builtins
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys

COMPILER = {"bytes":810457,"sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f"}
INPUTS = json.loads(r'''[
  {
    "path": "src/net_pit_elapsed_timespec64.hepta.in",
    "bytes": 2414,
    "sha256": "30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb",
    "git_blob": "1a98880b51f4113e8b719c85857a0e7aba2820b9"
  },
  {
    "path": "src/linux_ns_time_pair.hepta.in",
    "bytes": 3657,
    "sha256": "eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969",
    "git_blob": "e43b9d61a39a7d3c27772270493eeedefb920d49"
  },
  {
    "path": "tools/build_hia_libraries.py",
    "bytes": 33011,
    "sha256": "415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f",
    "git_blob": "9409ff448da41343935c761ab458cefb1dce706a"
  },
  {
    "path": "validation/net-pit-elapsed-timespec64-source-8180/abi.json",
    "bytes": 4230,
    "sha256": "0e6c33f7a3813d5c77d2ea7dc2ddb827110d80fd7908a68feb83cd1700e4e9f4",
    "git_blob": "9f70bb4aa078d1bd404a4e3838206ee72001a348"
  }
]''')
SPECS = json.loads(r'''[
  {
    "id": "pit-elapsed-timespec64",
    "path": "src/net_pit_elapsed_timespec64.hepta.in",
    "exports": [
      {
        "name": "native_pit_epoch_elapsed_lower_timespec64",
        "parameters": [
          7,
          1,
          1,
          1
        ],
        "result": 3,
        "effects": 12,
        "call_sites": 0
      }
    ],
    "imports": [
      {
        "name": "native_linux_ns_to_timespec64",
        "parameters": [
          7,
          1
        ],
        "result": 3,
        "effects": 12,
        "call_sites": 1
      }
    ]
  }
]''')
MAX_STREAM = 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read(path, maximum=MAX_STREAM):
    need(path.is_file() and not path.is_symlink(), "ordinary complete input file")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "bounded whole input")
    return raw

def write_new(path, raw, mode=0o600):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    need(read(path) == raw, "complete new file readback")

def save_report(path, report):
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    need(len(raw) < MAX_STREAM, "bounded result report")
    path.write_bytes(raw)
    need(read(path) == raw, "whole report readback")

def child_limits():
    for kind, limit in ((resource.RLIMIT_AS,512*1024*1024),
                        (resource.RLIMIT_CPU,30),
                        (resource.RLIMIT_FSIZE,MAX_STREAM),
                        (resource.RLIMIT_CORE,0)):
        _soft, hard = resource.getrlimit(kind)
        limit = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        resource.setrlimit(kind, (limit, limit))

def original_relocations(raw, spec):
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    section_at = header[6]
    need(section_at <= len(raw) and len(raw)-section_at == 512, "complete object section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, section_at+i*64) for i in range(8)]
    row = sections[6]
    expected_count = sum(item["call_sites"] for item in spec["imports"])
    need(row[5] == 24*expected_count and row[4] <= len(raw) and row[5] <= len(raw)-row[4],
         "source-declared external call count")
    records = []
    for i in range(expected_count):
        offset, info, addend = struct.unpack_from("<QQq", raw, row[4]+24*i)
        index = info >> 32
        import_index = index - 2 - len(spec["exports"])
        need(0 <= import_index < len(spec["imports"]) and info & 0xffffffff == 4 and addend == -4,
             "source-declared typed import symbol")
        records.append({"offset":offset,"import":spec["imports"][import_index]["name"],
                        "type":4,"addend":-4})
    return records

def pure_canonical_verifier(raw):
    text = raw.decode("utf-8")
    parsed = ast.parse(text, filename="fixed-canonical-verifier", mode="exec")
    functions = {"need", "identity", "canonical_object"}
    constants = {"ELF_HEADER", "SECTION", "SYMBOL", "RELA"}
    selected, seen = [], set()
    forbidden = {"subprocess", "resource", "os", "signal", "time", "sys", "Path",
                 "open", "eval", "exec", "compile", "__import__"}
    for node in parsed.body:
        name = None
        if isinstance(node, ast.FunctionDef) and node.name in functions:
            name = node.name
            need(not node.decorator_list and node.returns is None, "plain data function")
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                need(arg.annotation is None, "no evaluated annotations")
            for value in [*node.args.defaults, *node.args.kw_defaults]:
                if value is not None:
                    ast.literal_eval(value)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1 and
              isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
            name = node.targets[0].id
        if name is not None:
            need(name not in seen, "unique selected declaration")
            need(not any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(node)),
                 "no selected imports")
            need(not any(isinstance(n, ast.Name) and n.id in forbidden for n in ast.walk(node)),
                 "data-only selected declarations")
            seen.add(name)
            selected.append(node)
    need(seen == functions | constants, "exact canonical declarations")
    allowed = ("all", "bytearray", "bytes", "dict", "enumerate", "int", "len",
               "list", "range", "set", "str", "tuple", "type", "ValueError", "zip")
    scope = {"__builtins__": {name: getattr(builtins, name) for name in allowed},
             "hashlib": hashlib, "struct": struct}
    exec(compile(ast.Module(body=selected, type_ignores=[]), "<canonical data declarations>",
                 "exec", dont_inherit=True, optimize=0), scope)
    need(not any(name in scope for name in ("build", "run_compiler", "main", "limits",
                                           "load_manifest", "source_path")),
         "original builder execution functions absent")
    return scope

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and
         sys.flags.dont_write_bytecode and not sys.flags.optimize and __debug__,
         "isolated Linux Python -I -S -B")
    need(os.uname().machine == "x86_64", "native x86_64 assembler host")
    repo, compiler_path, output = args.repo.resolve(), args.compiler.resolve(), args.output.absolute()
    need(not output.exists() and not output.is_symlink(), "fresh compilation directory")
    source_bytes = {}
    for row in INPUTS:
        raw = read(repo / row["path"])
        need(identity(raw) == {k:row[k] for k in ("bytes","sha256","git_blob")}, "pinned source input")
        source_bytes[row["path"]] = raw
    compiler = read(compiler_path)
    need(identity(compiler) == COMPILER, "exact retained ordinary views assembler")
    need(compiler[:4] == b"\x7fELF" and struct.unpack_from("<H",compiler,18)[0] == 62,
         "x86_64 compiler format")
    verifier = pure_canonical_verifier(source_bytes["tools/build_hia_libraries.py"])
    output.mkdir()
    own_source = read(Path(__file__).resolve())
    write_new(output / "observer.py", own_source)
    write_new(output / "compiler", compiler, 0o500)
    report = {"schema":"heptakernel.pit-elapsed-compilation.v1","status":"STARTED",
              "compiler":COMPILER,"observer":identity(own_source),"inputs":INPUTS,
              "commands":[],"components":[],"planned_compiler_calls":2,
              "per_compiler_wall_seconds":45,"per_compiler_CPU_seconds":30,
              "stream_byte_limit":MAX_STREAM,"linker_calls":0,"generated_object_entries":0,
              "kernel_native_calls":0,"guest_calls":0,"default_image_changed":False,
              "relocation_offset_scope":"Observed offsets checked against exact source-declared import/count/type/opcode; not an independent source-to-machine-code proof.",
              "runtime_qualified":False,
              "canonical_verifier_scope":"Three original pure functions and four struct constants only; original builder module and execution entry points are not imported."}
    report_path = output / "report.json"
    save_report(report_path,report)
    try:
        for spec in SPECS:
            source = source_bytes[spec["path"]]
            source_path = output / (spec["id"]+".hepta.in")
            write_new(source_path,source,0o400)
            objects=[]
            for ordinal in (1,2):
                need(len(report["commands"]) < 2, "two new PIT compiler invocations only")
                prefix=spec["id"]+"-"+str(ordinal)
                stdout=output/(prefix+".o")
                stderr=output/(prefix+".stderr")
                row={"component":spec["id"],"ordinal":ordinal,"argv":[str(output/"compiler")],
                     "cwd":str(output),"environment":{"PATH":""},"stdin":identity(source),
                     "attempted":True,"returncode":None}
                report["commands"].append(row)
                save_report(report_path,report)
                with stdout.open("xb") as out, stderr.open("xb") as err:
                    result=subprocess.run([str(output/"compiler")], input=source, stdout=out, stderr=err,
                                          cwd=output,env={"PATH":""},timeout=45,check=False,
                                          preexec_fn=child_limits)
                row["returncode"]=result.returncode
                raw,errors=read(stdout),read(stderr)
                row["stdout"],row["stderr"]=identity(raw),identity(errors)
                save_report(report_path,report)
                need(result.returncode == 0 and not errors, "successful compiler and empty complete stderr")
                need(len(raw) >= 576 and raw[:4] == b"\x7fELF", "complete ELF object")
                objects.append(raw)
            need(objects[0] == objects[1], "two identical complete assembler outputs")
            metadata={"source_export_order":[x["name"] for x in spec["exports"]],
                      "source_import_order":[x["name"] for x in spec["imports"]],
                      "exports":{x["name"]:x for x in spec["exports"]},
                      "imports":{x["name"]:x for x in spec["imports"]}}
            config={"section":".hia.abi","magic":"HIALVW01","contract":1,
                    "records":len(spec["exports"])+len(spec["imports"]),
                    "external_calls":sum(x["call_sites"] for x in spec["imports"])}
            relocation_records=original_relocations(objects[0],spec)
            canonical=verifier["canonical_object"](objects[0],metadata,config,relocation_records)
            report["components"].append({"id":spec["id"],"source":identity(source),
                                        "object":identity(objects[0]),"identical_rebuild":True,
                                        "canonical":canonical})
            save_report(report_path,report)
        for path,raw in source_bytes.items():
            need(read(repo/path) == raw, "whole original source unchanged")
        need(read(compiler_path) == compiler and read(output/"compiler") == compiler, "whole compiler unchanged")
        need(read(Path(__file__).resolve()) == own_source, "whole observer unchanged")
        for row in report["commands"]:
            prefix=row["component"]+"-"+str(row["ordinal"])
            need(identity(read(output/(prefix+".o"))) == row["stdout"] and
                 identity(read(output/(prefix+".stderr"))) == row["stderr"], "whole output streams unchanged")
        need(len(report["commands"]) == 2 and len(report["components"]) == 1, "complete planned build")
        report.update(status="PASS_COMPILATION_ONLY",complete_input_and_output_readback=True,
                      actual_compiler_calls=2,all_stderr_empty=True,first_failure=None)
        save_report(report_path,report)
        print(json.dumps({"status":report["status"],"compiler_calls":2,
                          "components":[x["id"] for x in report["components"]],
                          "generated_object_entries":0,"runtime_qualified":False}))
    except BaseException as error:
        report.update(status="FAILED",first_failure={"type":type(error).__name__,"message":str(error)},
                      actual_compiler_calls=None,compiler_attempts=len(report["commands"]),
                      known_completed_compiler_calls=sum(row["returncode"] is not None for row in report["commands"]),
                      incomplete_attempts_are_not_replayed=True)
        save_report(report_path,report)
        raise

if __name__ == "__main__":
    main()
