#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline CI boundary checks; two ordinary Python process controls, no HIA."""
import ast, contextlib, copy, io, json, os, sys, tarfile, tempfile, unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import run_ext2_dir_fd_stat_owner_v1_ci as ci

def fixture(items):
    output=io.BytesIO();rows={}
    with tarfile.open(fileobj=output,mode="w:xz") as archive:
        for name,body,kind in items:
            info=tarfile.TarInfo(name);info.mode=0o600;info.type=kind
            if kind==tarfile.REGTYPE:
                info.size=len(body);archive.addfile(info,io.BytesIO(body))
            else:
                info.linkname="elsewhere";archive.addfile(info)
            rows[name]=dict(bytes=len(body),mode=0o600,sha256=ci.sha(body),git_blob=ci.git_blob(body))
    return output.getvalue(),rows


@contextlib.contextmanager
def control_directory(label):
    retained=os.environ.get("DIRFD_STAT_V1_CI_CONTROL_OUTPUT")
    if retained:
        root=Path(retained)
        assert root.is_absolute() and root.resolve()==root and not root.is_relative_to(ROOT)
        path=root/label;path.mkdir(parents=True,exist_ok=False,mode=0o700)
        yield str(path)
    else:
        with tempfile.TemporaryDirectory() as path:
            yield path

class ContractTests(unittest.TestCase):
    def test_complete_archive_identity(self):
        raw,rows=fixture([("qualified-tools/core/tool",b"abc",tarfile.REGTYPE),
                          ("historical/report",b"FAIL",tarfile.REGTYPE)])
        contents,total=ci.validated_members(raw,rows,maximum_payload=7)
        self.assertEqual(contents,{"qualified-tools/core/tool":b"abc","historical/report":b"FAIL"})
        self.assertEqual(total,7)

    def test_archive_member_rejections(self):
        cases=[
          [("../escape",b"x",tarfile.REGTYPE)],
          [("/absolute",b"x",tarfile.REGTYPE)],
          [("./alias",b"x",tarfile.REGTYPE)],
          [("tool",b"",tarfile.SYMTYPE)],
          [("tool",b"",tarfile.LNKTYPE)],
          [("tool",b"",tarfile.FIFOTYPE)],
          [("tool",b"x",tarfile.REGTYPE),("tool",b"x",tarfile.REGTYPE)]]
        for items in cases:
            with self.subTest(items=items):
                raw,rows=fixture(items)
                with self.assertRaises(AssertionError):ci.validated_members(raw,rows,maximum_payload=128)

    def test_archive_bytes_mode_inventory_limits(self):
        raw,rows=fixture([("tool",b"abc",tarfile.REGTYPE)])
        changes=[{},dict(rows,missing=rows["tool"]),{"tool":dict(rows["tool"],sha256="0"*64)},
          {"tool":dict(rows["tool"],bytes=2)},{"tool":dict(rows["tool"],mode=0o755)}]
        for expected in changes:
            with self.subTest(expected=expected):
                with self.assertRaises(AssertionError):ci.validated_members(raw,expected,maximum_payload=128)
        with self.assertRaises(AssertionError):ci.validated_members(raw,rows,maximum_payload=2)

    def test_command_order_and_original_cli(self):
        output=Path("/ordinary-ci-test")
        commands=ci.command_plan(output)
        self.assertEqual([name for name,_ in commands],
          ["author","author-controls","ci-controls","source","restore","build","native","saved"])
        for name,argv in commands:
            self.assertEqual(argv[:4],[sys.executable,"-I","-S","-B"])
            self.assertNotIn("--kernel-compiler-dir",argv)
            self.assertFalse(any("qemu" in word for word in argv))
        by=dict(commands)
        self.assertIn("--source-only",by["source"])
        self.assertEqual(by["build"][by["build"].index("--core-compiler")+1],
          str(output/"tools/qualified-tools/core/native-compiler-rebuilt-2"))
        self.assertIn("--views-compiler-dir",by["build"]);self.assertIn("--disjoint-compiler-dir",by["build"])
        self.assertEqual(by["native"][by["native"].index("--graph-report")+1],str(output/"graph/report.json"))
        self.assertEqual(by["saved"][by["saved"].index("--verify-only")+1],str(output/"native/report.json"))
        for word in ("--core-compiler","--views-compiler-dir","--disjoint-compiler-dir","--graph-report"):
            self.assertNotIn(word,by["saved"])

    def test_nonzero_process_keeps_raw_failure(self):
        with control_directory("nonzero") as name:
            output=Path(name)
            argv=[sys.executable,"-I","-S","-B","-c","import sys;print('actual-before-exit');sys.stderr.write('actual-stderr\\n');sys.exit(7)"]
            with self.assertRaises(AssertionError):
                ci.run_stage(output,"nonzero",argv,timeout=10,environment=dict(os.environ))
            row=json.loads((output/"commands/nonzero.json").read_bytes())
            self.assertEqual((row["status"],row["exit_code"],row["timed_out"]),("FAIL",7,False))
            self.assertEqual((output/"commands/nonzero.stdout").read_bytes(),b"actual-before-exit\n")
            self.assertEqual((output/"commands/nonzero.stderr").read_bytes(),b"actual-stderr\n")

    def test_timeout_keeps_partial_stream(self):
        with control_directory("timeout") as name:
            output=Path(name)
            argv=[sys.executable,"-I","-S","-B","-c","import time;print('actual-before-timeout',flush=True);time.sleep(20)"]
            with self.assertRaises(ci.subprocess.TimeoutExpired):
                ci.run_stage(output,"timeout",argv,timeout=1,environment=dict(os.environ))
            row=json.loads((output/"commands/timeout.json").read_bytes())
            self.assertEqual(row["status"],"FAIL");self.assertTrue(row["timed_out"])
            self.assertTrue(row["started"]);self.assertIsNotNone(row["exit_code"])
            self.assertEqual((output/"commands/timeout.stdout").read_bytes(),b"actual-before-timeout\n")

    def test_failure_archive_does_not_promote(self):
        with control_directory("failure-archive") as name:
            output=Path(name)/"failure";output.mkdir()
            ci.save(output/"report.json",dict(status="FAIL",error="synthetic packaging fixture"))
            (output/"actual.stdout").write_bytes(b"partial\0bytes")
            original=(output/"report.json").read_bytes()
            ci.archive_output(output)
            report=json.loads((Path(name)/"failure-archive-manifest.json").read_bytes())
            self.assertEqual(report["status"],"ARCHIVE_INTEGRITY_PASS")
            self.assertEqual(report["source_campaign_status"],"FAIL")
            self.assertEqual((output/"report.json").read_bytes(),original)
            self.assertEqual(set(report["members"]),{"report.json","actual.stdout"})

    def test_triggers_cover_current_inputs(self):
        workflow=(ROOT/ci.WORKFLOW).read_text()
        triggers=[]
        for line in workflow.splitlines():
            if line.startswith("      - '"):triggers.append(ast.literal_eval(line.strip()[2:]))
        required={p.relative_to(ROOT).as_posix() for p in ci.input_paths()}-{"Makefile"}
        self.assertEqual(set(triggers),required)
        self.assertTrue(all(triggers.count(name)==2 for name in required))
        self.assertIn("cancel-in-progress: false",workflow)
        self.assertNotIn("workflow_dispatch:",workflow)
        self.assertIn("if: always()",workflow)
        self.assertIn("--archive-only",workflow)
        self.assertIn("actions/upload-artifact@",workflow)

    def test_make_saved_is_independent(self):
        make=(ROOT/ci.MAKE).read_text()
        start=make.index("verify-ext2-dir-fd-stat-owner-v1-saved:\n")
        saved=make[start:]
        self.assertIn("--verify-only",saved)
        self.assertNotIn("--graph-report",saved)
        self.assertNotIn("--core-compiler",saved)
        self.assertIn("DIRFD_STAT_V1_CORE_COMPILER ?=\n",make)
        self.assertIn("-I -S -B",saved)
        self.assertIn("include "+ci.MAKE,(ROOT/"Makefile").read_text())


    def test_author_stage_executes_exact_cli_without_writing_sources(self):
        with control_directory("author-cli") as name:
            output=Path(name)
            before={p.relative_to(ROOT).as_posix():ci.identity(p) for p in ci.input_paths()}
            ci.save(output/"source-before.json",before)
            label,argv=ci.command_plan(output)[0]
            self.assertEqual(label,"author")
            # Execute first: an unsupported flag must retain the real parser failure.
            row=ci.run_stage(output,"author-cli",argv,timeout=120,environment=dict(os.environ))
            self.assertEqual(row["exit_code"],0)
            self.assertEqual(argv,[sys.executable,"-I","-S","-B",str(ROOT/ci.AUTHOR)])
            proof=json.loads((output/"commands/author-cli.stdout").read_bytes())
            self.assertTrue(proof["source_exact"] and proof["abi_exact"])
            self.assertEqual((proof["context_bytes"],proof["output_bytes"],proof["stat_bytes"]),(1336192,4096,144))
            after={p.relative_to(ROOT).as_posix():ci.identity(p) for p in ci.input_paths()}
            self.assertEqual(before,after)
            ci.save(output/"source-identities.json",dict(before=before,after=after,
              exact_default_author_cli=True,new_hia_compiles=0,new_subject_calls=0))

if __name__=="__main__":
    unittest.main()
