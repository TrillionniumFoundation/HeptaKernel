#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run one independently archived CAS32 provider and atomic32 component campaign."""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 core CI campaign requires assertions')
sys.dont_write_bytecode = True
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import traceback
import types

def main():
    if len(sys.argv)!=2:
        raise SystemExit('usage: run_linux_atomic32_core_ci_v1.py EVIDENCE_ROOT')
    root=Path(sys.argv[1]).resolve(strict=True);checkout=Path.cwd().resolve()
    path=checkout/'tools/read_linux_atomic32_core_ci_v1.py'
    decoder=types.ModuleType('_atomic32_core_ci_decoder');decoder.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),decoder.__dict__)
    frozen=decoder.source_readback(root,checkout)
    output=root/'atomic32-core';output.mkdir(mode=0o700,exist_ok=False)
    commands=output/'commands';commands.mkdir(mode=0o700)
    report=dict(schema='heptakernel.atomic32-core-ci-commands.v1',status='FAIL',commands=[],
        source_inputs=frozen,source_inputs_unchanged=False,campaign='independent-new-github-ci',
        execution_totals='UNKNOWN_UNTIL_INDEPENDENT_READBACK',guest_execution_requested=False)
    report_path=output/'operation.json'
    def save():
        report_path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    def put(path,raw):
        with path.open('xb') as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
        return decoder.identity(path)
    def run(plan):
        label=plan['label'];argv=plan['argv']
        row=dict(label=label,argv=argv,cwd=str(checkout),started=False,exit_code=None,
            timeout_seconds=plan['timeout_seconds'],timed_out=False,start_new_session=True,
            process_group_stopped=False,stdout_captured=False,stderr_captured=False,
            stdin_policy='DEVNULL')
        report['commands'].append(row)
        row['argv_file']=put(commands/(label+'.argv.json'),(json.dumps(argv)+'\n').encode())
        save();process=None;started=time.monotonic_ns()
        if 'guard_output' in plan:
            decoder.require(not Path(plan['guard_output']).exists(), 'Guard output exists before command')
        try:
            process=subprocess.Popen(argv,cwd=checkout,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            row['started']=True;save()
            try:
                stdout,stderr=process.communicate(timeout=plan['timeout_seconds'])
            except subprocess.TimeoutExpired:
                row['timed_out']=True
                os.killpg(process.pid,signal.SIGKILL)
                stdout,stderr=process.communicate()
            row['exit_code']=process.returncode
            for name,raw in (('stdout',stdout),('stderr',stderr)):
                row[name]=put(commands/(label+'.'+name),raw)
                row[name+'_captured']=True
            row['exitcode_file']=put(commands/(label+'.exitcode'),(str(process.returncode)+'\n').encode())
        except OSError as error:
            row['launch_error']=repr(error);raise
        finally:
            if process is not None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                if process.poll() is None:process.wait(timeout=10)
                try:os.killpg(process.pid,0)
                except ProcessLookupError:row['process_group_stopped']=True
            row['duration_monotonic_ns']=time.monotonic_ns()-started;save()
        decoder.require(row['process_group_stopped'] is True and row['timed_out'] is False,
            'Command process group or timeout failed: '+label)
        decoder.require(row['exit_code']==plan['exit_code'],'Unexpected command exit: '+label)
        if 'guard_output' in plan:
            decoder.require(stdout==b'' and stderr.decode()==plan['guard_stderr'],'Guard exact streams: '+label)
            decoder.require(not Path(plan['guard_output']).exists(),'Guard created output: '+label)
            row.update(guard_refused_before_output=True,guard_new_compiler_invocations=0,guard_new_native_calls=0)
            save()
        # A control Make exit of 2 alone is not an accepted negative test.
        # The independent reader requires exact raw returned counterexamples.
        print(json.dumps(dict(label=label,exit_code=row['exit_code'],
            stdout=row['stdout'],stderr=row['stderr']),sort_keys=True),flush=True)
    save()
    try:
        for plan in decoder.plans(root,checkout):run(plan)
        decoder.require(decoder.source_readback(root,checkout)==frozen,'Source inputs changed')
        report['source_inputs_unchanged']=True
        report['status']='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK'
    except BaseException as error:
        report.update(error=repr(error),traceback=traceback.format_exc())
    finally:
        save()
    return 0 if report['status']=='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK' else 1

if __name__=='__main__':
    raise SystemExit(main())
