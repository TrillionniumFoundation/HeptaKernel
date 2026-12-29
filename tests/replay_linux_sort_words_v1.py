#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay frozen sorting evidence with paired subprocess/posix-spawn auditing."""
from __future__ import annotations
import argparse, ctypes as C, os
from pathlib import Path
import subprocess, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import test_linux_sort_words_v1_native as acquisition

SCHEMA="heptakernel.linux-sort-words-replay.v2"
def replay(report_path,output):
    output.mkdir(parents=True,exist_ok=False)
    decoder=acquisition.native.trusted_decoder()
    decoder_path=Path(decoder["path"]).resolve()
    observations={"decoder_processes":[],"decoder_posix_spawns":[],
                  "blocked_execution_probes":[]}
    state={"pending":None}
    def decoder_command(executable,argv):
        args=list(argv)
        if Path(executable).resolve()!=decoder_path or not args:
            raise PermissionError("Saved replay allows only the pinned static decoder")
        if Path(args[0]).resolve()!=decoder_path:
            raise PermissionError("Static decoder argv[0] differs")
        fixed=["-D","-z","-w","-b","binary","-m","i386:x86-64","-M",
               "intel","--insn-width=16"]
        if len(args)!=13 or args[1:11]!=fixed:
            raise PermissionError("Static decoder options differ")
        if not args[11].startswith("--adjust-vma=") or not args[11][13:].isdigit():
            raise PermissionError("Static decoder base differs")
        path=Path(args[12])
        if not path.is_absolute() or path.name!="text.bin" or not path.is_file():
            raise PermissionError("Static decoder input differs")
        return args
    def hook(event,args):
        if event=="subprocess.Popen":
            command=decoder_command(args[0],args[1])
            acquisition.same(acquisition.identity(decoder_path),decoder,
                             "Static decoder identity changed")
            observations["decoder_processes"].append(command)
            state["pending"]=command
        elif event=="os.posix_spawn":
            command=decoder_command(args[0],args[1])
            if state["pending"]!=command:
                raise PermissionError("Unpaired decoder spawn")
            acquisition.same(acquisition.identity(decoder_path),decoder,
                             "Static decoder identity changed before spawn")
            observations["decoder_posix_spawns"].append(command)
            state["pending"]=None
        elif event.startswith("os.exec") or event.startswith("os.spawn") or event=="os.system":
            raise PermissionError("Saved replay blocks execution")
        elif event in ("ctypes.dlopen","ctypes.dlsym"):
            raise PermissionError("Saved replay blocks target library loading")
    sys.addaudithook(hook)
    try:
        probes=(
          ("target-library",lambda:C.CDLL("never-load-sort-replay.so")),
          ("subprocess-target",lambda:subprocess.run([sys.executable,"-c","raise SystemExit(99)"],check=False)),
          ("direct-spawn-target",lambda:os.posix_spawn(sys.executable,[sys.executable,"-c","raise SystemExit(99)"],{})),
          ("wrong-decoder-options",lambda:subprocess.run([str(decoder_path),"--version"],check=False)),
        )
        for label,probe in probes:
            try:probe()
            except PermissionError:observations["blocked_execution_probes"].append(label)
            else:raise ValueError("Execution blocker did not reject "+label)
        result=acquisition.verify_report(acquisition.strict(report_path.read_bytes()))
        acquisition.same(observations["blocked_execution_probes"],
                         [label for label,_ in probes],"Missing refusal probe")
        acquisition.same(len(observations["decoder_processes"]),4,
                         "Unexpected static decoder count")
        # CPython may use fork/exec internally instead of its posix_spawn fast path.
        for command in observations["decoder_posix_spawns"]:
            acquisition.native.require(command in observations["decoder_processes"],
                                       "Spawn lacks a matching admitted subprocess")
        acquisition.native.require(len(observations["decoder_posix_spawns"])<=4,
                                   "Unexpected duplicate decoder spawn")
        result.update(schema=SCHEMA,input=acquisition.identity(report_path),
                      verifier=acquisition.identity(acquisition.__file__),
                      replay_driver=acquisition.identity(__file__),
                      decoder=decoder,execution_guard=observations,scope=acquisition.SCOPE)
    except BaseException as error:
        result=dict(schema=SCHEMA,status="FAIL",error=repr(error),
                    input=acquisition.identity(report_path),
                    verifier=acquisition.identity(acquisition.__file__),
                    replay_driver=acquisition.identity(__file__),
                    decoder=decoder,execution_guard=observations,scope=acquisition.SCOPE)
        raise
    finally:acquisition.saved(output/"report.json",result)
    print(acquisition.encoded({k:v for k,v in result.items()
          if k not in ("execution_guard","input","scope","verifier","replay_driver","decoder")}))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    replay(args.report.resolve(),args.output.resolve())
if __name__=="__main__":main()
