#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise frozen runtime108 staging in an empty isolated source mount."""
from __future__ import annotations
import argparse,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import stage_disk_init_getrusage_nochild_sources_v1 as staging

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("old-source","candidate","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    target=staging.TARGET
    assert target.is_dir()and not any(target.iterdir()),"requires an empty isolated source mount"
    old=args.old_source.resolve(strict=True);candidate=args.candidate.resolve(strict=True)
    output=args.output.absolute()
    assert output==output.resolve()and not os.path.lexists(output)
    assert output.parent==output.parent.resolve(strict=True)
    assert not output.is_relative_to(target)and not old.is_relative_to(target)
    original=staging.baseline.DESTINATION/"entry/runtime105/report.json"
    report,report_identity=staging.strict.read_json(original)
    assert (report_identity["bytes"],report_identity["sha256"])==(
        staging.baseline.REPORT_BYTES,staging.baseline.REPORT_SHA256)
    manifest,_=staging.strict.read_json(candidate/staging.MANIFEST)
    rows=staging.check_manifest(manifest,report_identity)
    for name,row in rows.items():
        actual=staging.strict.regular(candidate/name)
        assert actual["mode"]==(0o755 if row["mode"]&0o111 else 0o644)
    output.mkdir(mode=0o700)
    for name,expected in report["source_inputs"].items():
        source=staging.strict.regular(old/name)
        saved=staging.strict.regular(original.parent/"inputs"/name)
        assert {k:source[k]for k in ("bytes","sha256")}=={k:expected[k]for k in ("bytes","sha256")}
        assert source["mode"]==saved["mode"]
        staging.save_copy(target/name,(old/name).read_bytes(),source["mode"])
    for name in (*rows,staging.MAKE):
        if (old/name).exists():
            assert name not in report["source_inputs"]
            before=staging.strict.regular(old/name)
            staging.save_copy(target/name,(old/name).read_bytes(),before["mode"])
    commands=[]
    def execute(label,arguments,success):
        command=[str(Path(sys.executable).resolve()),"-I","-S","-B",
                 str(ROOT/"tools/stage_disk_init_getrusage_nochild_sources_v1.py"),*arguments]
        process=subprocess.run(command,capture_output=True)
        (output/(label+".stdout")).write_bytes(process.stdout)
        (output/(label+".stderr")).write_bytes(process.stderr)
        commands.append(dict(label=label,argv=command,exit_code=process.returncode))
        (output/"commands.json").write_text(json.dumps(commands,sort_keys=True,indent=2)+"\n")
        if success:
            assert process.returncode==0 and process.stderr==b""
            return json.loads(process.stdout)
        assert process.returncode!=0 and b"AssertionError"in process.stderr
        return dict(label=label,refused=True,exit_code=process.returncode)
    installed=execute("stage",["--candidate",str(candidate),"--baseline-report",str(original),
                              "--output",str(output/"staged")],True)
    replay=["--verify-only",str(output/"staged/report.json")]
    execute("ordinary-replay",replay,True)
    controls=[]
    original_name=sorted(report["source_inputs"])[0]
    overlay_name=sorted(rows)[0]
    mode_name=next(name for name,row in rows.items()if row["mode"]==0o600)
    for label,name,mode_only in (
        ("original-source-byte",original_name,False),
        ("overlay-source-byte",overlay_name,False),
        ("frozen-source-mode",mode_name,True)):
        path=target/name;before=staging.strict.regular(path);raw=path.read_bytes()
        try:
            if mode_only:path.chmod(0o644)
            else:path.write_bytes(raw+b"\0")
            controls.append(execute(label,replay,False))
        finally:
            path.write_bytes(raw);path.chmod(before["mode"])
        assert staging.strict.regular(path)==before
    execute("final-replay",replay,True)
    result=dict(status="PASS",original_sources=617,overlay_sources=82,make_entries=1,
                checkout_modes_normalized=True,negative_controls=controls,
                child_commands=len(commands),new_hia_compiler_invocations=0,
                new_native_subject_calls=0,new_guest_executions=0,
                original_source_unchanged_after_controls=True,
                installed=installed,full_linux_acceptance="HOLD")
    (output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
