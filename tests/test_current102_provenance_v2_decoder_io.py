#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual small ELF/objdump controls for the opt-in decoder IO experiment."""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import current102_provenance_v2_runtime as base
import current102_provenance_v2_decoder_io as reviewed

CONTROL = [None]
EVIDENCE = None
OBSERVATIONS = []
def control(event, args):
    function = CONTROL[0]
    if function is not None:
        function(event, args)
sys.addaudithook(control)

def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def instructions(value):
    return [(x.address,x.raw.hex(),x.operation,x.operands) for x in value.values()]

def record(name, value, streams=None):
    OBSERVATIONS.append(dict(test=name, **value))
    if EVIDENCE is not None:
        (EVIDENCE / (name + ".json")).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
        for label, raw in (streams or {}).items():
            (EVIDENCE / (name + "." + label)).write_bytes(raw)


class RealDecoderIOTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.units = base.SourceUnits(ROOT, base.author.check(ROOT)).prepare()
        cls.decoder = cls.units.modules["check_disk_init_boot_stack"]
        cls.campaign_source_bytes = dict(cls.units.source_bytes)
        for path in (Path(__file__), Path(base.__file__), Path(reviewed.__file__),
                     Path(base.spool.__file__), Path(base.author.__file__),
                     ROOT / "compatibility/current102-provenance-v2-source-contract.json",
                     ROOT / "arch/x86_64/disk_init_callback_dispatch_boot.S",
                     ROOT / "arch/x86_64/disk_init_boot.ld"):
            cls.campaign_source_bytes[str(path.resolve())] = path.read_bytes()
        record("source_closure", dict(
            published_prototype_commit="9e737c69646258a067da6d4e73445a0e1be1d5a1",
            original_reader_cohort_commit="17708b0b761c011e14e29fe0118a0cc1d7fc402c",
            original_private_modules=len(cls.units.modules),
            derived_source_units=len(cls.units.contract["units"]),
            inputs={path:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
                    for path,raw in cls.campaign_source_bytes.items()},
            scope="Complete currently loaded Python graph; source and reader IO controls only",
            full_image_differential_qualified=False))
        cls.fixture_dir = tempfile.TemporaryDirectory(prefix="hepta-decoder-fixtures-")
        cls.directory = Path(cls.fixture_dir.name)
        cls.tools = {name:Path(shutil.which(name)).resolve() for name in ("as","ld","objcopy","objdump")}
        cls.assembly = (".section .text\n.global tiny_entry\n.type tiny_entry,@function\ntiny_entry:\n"
                        " push %rbp\n mov %rsp,%rbp\n sub $16,%rsp\n xor %eax,%eax\n"
                        " add $16,%rsp\n pop %rbp\n ret\n.size tiny_entry,.-tiny_entry\n"
                        ".section .note.GNU-stack,\"\",@progbits\n")
        (cls.directory/"tiny.S").write_text(cls.assembly)
        (cls.directory/"empty.S").write_text(".section .text\n.section .note.GNU-stack,\"\",@progbits\n")
        (cls.directory/"bulk.S").write_text(".section .text\n.global bulk\nbulk:\n.rept 65536\nnop\n.endr\n"
                                          ".section .note.GNU-stack,\"\",@progbits\n")
        a,l,c = (str(cls.tools[name]) for name in ("as","ld","objcopy"))
        d = cls.directory
        commands = [
          [a,"--64","-o",str(d/"tiny.o"),str(d/"tiny.S")],
          [l,"-nostdlib","-z","noexecstack","-Ttext=0x100000","-e","tiny_entry",
           "-o",str(d/"tiny.elf"),str(d/"tiny.o")],
          [c,"-O","elf32-i386",str(d/"tiny.elf"),str(d/"tiny32.elf")],
          [a,"--64","-o",str(d/"bulk.o"),str(d/"bulk.S")],
          [l,"-nostdlib","-z","noexecstack","-Ttext=0x100000","-e","bulk",
           "-o",str(d/"bulk.elf"),str(d/"bulk.o")],
          [a,"--64","-o",str(d/"empty.o"),str(d/"empty.S")]]
        cls.commands = []
        for ordinal, argv in enumerate(commands):
            result = subprocess.run(argv,capture_output=True,timeout=30,check=False)
            cls.commands.append(dict(argv=argv,returncode=result.returncode,
                                     stdout_hex=result.stdout.hex(),stderr_hex=result.stderr.hex()))
            if result.returncode:raise RuntimeError("Real small ELF fixture compilation failed")
        cls.baseline = {}
        for name in ("tiny.o","tiny.elf","tiny32.elf"):
            parsed = cls.decoder.elf((d/name).read_bytes()); text=parsed["sections"][".text"]
            cls.baseline[name]=instructions(cls.decoder.decode(text["data"],text["address"],cls.tools["objdump"]))
        if EVIDENCE is not None:
            (EVIDENCE/"fixtures").mkdir()
            for p in d.iterdir():shutil.copy2(p,EVIDENCE/"fixtures"/p.name)
        record("fixture",dict(commands=cls.commands,tools={k:identity(p) for k,p in cls.tools.items()},
                             artifacts={p.name:identity(p) for p in d.iterdir()},original_baseline=cls.baseline,
                             source_cohort=dict(prototype_commit="9e737c69646258a067da6d4e73445a0e1be1d5a1",
                                 contract=identity(ROOT/"compatibility/current102-provenance-v2-source-contract.json")),
                             full_image_differential_qualified=False,native_fixture_executions=0))

    @classmethod
    def tearDownClass(cls):
        CONTROL[0]=None
        for path,raw in cls.campaign_source_bytes.items():
            assert Path(path).read_bytes()==raw,path
        record("source_final_reread",dict(complete_source_files=len(cls.campaign_source_bytes),
            all_complete_source_bytes_unchanged=True,full_image_differential_qualified=False))
        cls.units.close();cls.fixture_dir.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-decoder-control-")
        self.directory = Path(self.temp.name)

    def tearDown(self):
        CONTROL[0]=None
        self.temp.cleanup()

    @contextlib.contextmanager
    def epoch(self, factory=reviewed.DecoderReadEpoch):
        old = tempfile.tempdir
        with tempfile.TemporaryDirectory(dir=self.directory,prefix="epoch-") as scratch:
            value=factory(scratch,self.units)
            for path,raw in self.campaign_source_bytes.items():value.seed(path,raw)
            tempfile.tempdir=str(value.derived_directory)
            try:
                with value:yield value
            finally:tempfile.tempdir=old

    def decode(self, name="tiny.elf", *, path=None, address=None, tool=None):
        tool = self.tools["objdump"] if tool is None else tool
        tool.read_bytes()
        path = (self.directory/name if (self.directory/name).exists() else Path(self.fixture_dir.name)/name) if path is None else path
        parsed=self.decoder.elf(path.read_bytes()); section=parsed["sections"][".text"]
        return self.decoder.decode(section["data"],section["address"] if address is None else address,tool)

    def test_all_24_real_predecessor_readers_share_epoch_with_actual_decoder(self):
        definitions = (
            ("exec_fetch","usercopy",77), ("exec_prepare","exec_fetch",78),
            ("memory_start","exec_prepare",79), ("memory_admit","memory_start",80),
            ("exec_start","memory_admit",81), ("stack_start","exec_start",82),
            ("context_start","stack_start",83), ("pages_start","context_start",84),
            ("anon_start","pages_start",85), ("paging_start","anon_start",86),
            ("fault_publish","paging_start",87), ("exit_publish","fault_publish",88),
            ("callback_observe","exit_publish",89), ("callback_finish","callback_observe",90),
            ("stop_start","callback_finish",91), ("activation_start","stop_start",92),
            ("paging_activate","activation_start",93), ("descriptor_start","paging_activate",94),
            ("device_prepare","descriptor_start",95), ("import_prepare","device_prepare",96),
            ("syscall_start","import_prepare",97), ("timer_activate","syscall_start",98),
            ("loader_alias_start","timer_activate",99), ("callback_dispatch","loader_alias_start",100))
        fixtures=[]
        for role,child,count in definitions:
            name="disk_init_"+role+("_build_support" if role=="exec_fetch" else "_runtime_build_support")
            module=self.units.modules[name]
            output=self.directory/"synthetic-reader-inputs"/role
            path=output/(child.replace("_","-")+"-runtime")/"report.json"
            path.parent.mkdir(parents=True)
            value=dict(schema=module.base.SCHEMA,status="COMPILED",output=str(path.parent),
                object_paths=["synthetic-object-"+str(i)+".o" for i in range(count)],
                object_sha256=[hashlib.sha256(("synthetic-object-"+str(i)).encode()).hexdigest() for i in range(count)],
                linked_object_count=count)
            raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
            path.write_bytes(raw)
            receipt=dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            field="preserved_"+child+"_runtime_report"
            built=dict(schema=module.SCHEMA,status="COMPILED",output=str(output),
                **{role+"_predecessor_storage":"sha256-bound-json-report",field:receipt})
            saved=None
            if EVIDENCE is not None:
                saved=EVIDENCE/"reader-fixtures"/(role+".json")
                saved.parent.mkdir(exist_ok=True)
                saved.write_bytes(raw)
                self.assertEqual(saved.read_bytes(),raw)
            fixtures.append(dict(owner=name,module=module,built=built,expected=value,field=field,
                receipt=receipt,saved_copy=str(saved) if saved else None))
        declared={name for name,row in self.units.contract["units"].items()
                  if row["movements"].get("Keep the exact predecessor reader and bind its complete result to this invocation.",0)}
        self.assertEqual({row["owner"] for row in fixtures},declared)
        self.assertEqual(len(fixtures),24)
        calls=[];streams={}
        with self.epoch() as epoch:
            first={}
            for row in fixtures:
                result=row["module"].read_preserved_runtime(row["built"])
                self.assertEqual(result,row["expected"])
                first[row["owner"]]=result
                calls.append(dict(owner=row["owner"],phase="before_decoder",outcome="READ_EXACT_FIXTURE"))
            for name in ("tiny.o","tiny.elf","tiny32.elf"):
                self.assertEqual(instructions(self.decode(name)),self.baseline[name])
            for row in fixtures:
                result=row["module"].read_preserved_runtime(row["built"])
                self.assertEqual(result,row["expected"])
                self.assertIsNot(result,first[row["owner"]])
                calls.append(dict(owner=row["owner"],phase="after_decoder",outcome="READ_EXACT_FIXTURE_AGAIN"))
                wrong=dict(row["built"])
                wrong[row["field"]]=dict(row["receipt"],sha256="0"*64)
                with self.assertRaises(AssertionError):
                    row["module"].read_preserved_runtime(wrong)
                calls.append(dict(owner=row["owner"],phase="wrong_receipt",outcome="ORIGINAL_ASSERTION_REJECTED"))
            proof=epoch.finish()
            inputs={name:{k:row[k] for k in ("bytes","sha256")} for name,row in epoch.records.items()}
            self.assertEqual(base.fingerprint(inputs),proof["input_manifest_sha256"])
            self.assertEqual(proof["final_complete_rereads"],proof["input_files"])
            self.assertEqual(proof["reviewed_decoder_io"]["reviewed_decoder_runs"],3)
            for index,row in enumerate(proof["reviewed_decoder_io"]["runs"]):
                for channel in ("stdout","stderr"):
                    streams[str(index)+"."+channel]=epoch.store.get(row[channel]["blob"])
        record(self._testMethodName,dict(readers=len(fixtures),actual_original_reader_calls=len(calls),
            positive_calls=48,wrong_receipt_rejections=24,calls=calls,proof=proof,input_manifest=inputs,
            fixtures=[{key:row[key] for key in ("owner","built","expected","receipt","saved_copy")} for row in fixtures],
            fixture_scope="Synthetic receipt IO only; referenced object paths are intentionally not compiled objects",
            full_image_differential_qualified=False,full_node_qualification=False,
            actual_decoder_elf_kinds=["ET_REL64","ET_EXEC64","ET_EXEC32"]),streams)

    def test_three_real_elf_kinds_match_unchanged_original(self):
        streams={}
        with self.epoch() as epoch:
            result={name:instructions(self.decode(name)) for name in ("tiny.o","tiny.elf","tiny32.elf")}
            self.assertEqual(result,self.baseline)
            proof=epoch.finish()
            for index,row in enumerate(proof["reviewed_decoder_io"]["runs"]):
                for label in ("stdout","stderr"):
                    streams[str(index)+"."+label]=epoch.store.get(row[label]["blob"])
        self.assertEqual(proof["final_complete_rereads"],proof["input_files"])
        self.assertEqual(proof["reviewed_decoder_io"]["reviewed_decoder_runs"],3)
        self.assertTrue(epoch.decoder_io.closed)
        self.assertIsNone(epoch.decoder_io.process)
        self.assertEqual(epoch.decoder_io.owned_descriptors,[])
        record(self._testMethodName,dict(proof=proof,result=result),streams)

    def test_real_objdump_nonzero_is_not_a_success_even_if_caught(self):
        with self.assertRaises(subprocess.CalledProcessError) as old:
            text=self.decoder.elf((Path(self.fixture_dir.name)/"empty.o").read_bytes())["sections"][".text"]
            self.decoder.decode(text["data"],text["address"],self.tools["objdump"])
        with self.epoch() as epoch:
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                self.decode("empty.o")
            self.assertEqual(caught.exception.returncode,old.exception.returncode)
            self.assertTrue(epoch.failed)
            failures=list(epoch.decoder_io.failures)
            with self.assertRaises(base.VerificationError):epoch.finish()
        record(self._testMethodName,dict(returncode=caught.exception.returncode,failures=failures,
            original_exception_type=type(old.exception).__name__,candidate_exception_type=type(caught.exception).__name__,
            finish_rejected=True),dict(stdout=caught.exception.stdout.encode(),stderr=caught.exception.stderr.encode()))

    def test_preexisting_regular_pipe_and_duplicate_fds_are_refused(self):
        regular=os.open(Path(self.fixture_dir.name)/"tiny.elf",os.O_RDONLY)
        first,second=os.pipe();duplicate=os.dup(first)
        try:
            for name,fd in (("regular",regular),("pipe",first),("duplicate",duplicate)):
                with self.subTest(kind=name),self.epoch() as epoch:
                    with self.assertRaises(base.VerificationError):
                        with open(fd,"rb",closefd=False) as stream:stream.read(1)
                    self.assertTrue(epoch.failed)
                    with self.assertRaises(base.VerificationError):epoch.finish()
        finally:
            for fd in (regular,first,second,duplicate):os.close(fd)

    def test_unreviewed_subprocess_cannot_launch(self):
        with self.epoch() as epoch:
            with self.assertRaises(base.VerificationError):
                subprocess.run([str(self.tools["objdump"]),"--version"],capture_output=True,check=True)
            self.assertEqual(epoch.decoder_io.child_launches,0)
            with self.assertRaises(base.VerificationError):epoch.finish()

    def test_unreviewed_low_level_reads_and_mmap_are_refused_here(self):
        fd=os.open(Path(self.fixture_dir.name)/"tiny.elf",os.O_RDONLY)
        operations=(lambda:os.read(fd,1),lambda:os.pread(fd,1,0),lambda:mmap.mmap(fd,1,access=mmap.ACCESS_READ))
        try:
            for operation in operations:
                with self.subTest(operation=operation),self.epoch() as epoch:
                    with self.assertRaises(base.VerificationError):operation()
                    with self.assertRaises(base.VerificationError):epoch.finish()
        finally:os.close(fd)

    def test_same_fifo_duplicate_during_real_capture_poison_is_sticky(self):
        errors=[]
        def intercept(event,args):
            if event=="open" and type(args[0]) is int and args[1]=="r" and not epoch._internal:
                CONTROL[0]=None
                copied=os.dup(args[0])
                try:
                    try:
                        with open(copied,"rb",closefd=False) as stream:stream.read(1)
                    except base.VerificationError as error:errors.append(str(error))
                finally:os.close(copied)
        with self.epoch() as epoch:
            CONTROL[0]=intercept
            actual=instructions(self.decode())
            CONTROL[0]=None
            self.assertEqual(actual,self.baseline["tiny.elf"])
            self.assertEqual(len(errors),1)
            self.assertEqual(epoch.decoder_io.child_launches,1)
            self.assertTrue(epoch.failed)
            with self.assertRaises(base.VerificationError):epoch.finish()
        record(self._testMethodName,dict(errors=errors,original_decode_completed=True,
                                         real_subprocess_started=True,finish_rejected=True))

    def test_fd_number_reused_for_another_fifo_is_refused_before_launch(self):
        replacement,writer=os.pipe();target=[]
        def intercept(event,args):
            if event=="open" and type(args[0]) is int and args[1]=="r" and not epoch._internal:
                CONTROL[0]=None
                target.append(args[0])
                os.dup2(replacement,args[0])
        try:
            with self.epoch() as epoch:
                CONTROL[0]=intercept
                with self.assertRaises(base.VerificationError):self.decode()
                CONTROL[0]=None
                self.assertTrue(target)
                self.assertEqual(epoch.decoder_io.child_launches,0)
                with self.assertRaises(base.VerificationError):epoch.finish()
        finally:
            CONTROL[0]=None
            for fd in [replacement,writer,*target]:
                try:os.close(fd)
                except OSError:pass
        record(self._testMethodName,dict(replaced_descriptor=target,subprocess_launched=False,
                                         reused_pipe_refused=True))

    def test_real_decoder_observer_interruption_cannot_finish(self):
        interrupted=[]
        class InterruptedEpoch(reviewed.DecoderReadEpoch):
            def _profile_event(self, frame, event, value):
                super()._profile_event(frame,event,value)
                if event=="c_call" and value is os.read and frame.f_code is self.decoder_io.code["communicate"]:
                    interrupted.append(self.decoder_io.process["object"].pid)
                    raise KeyboardInterrupt("controlled failure after real objdump launch")
        with self.epoch(InterruptedEpoch) as epoch:
            with self.assertRaises(KeyboardInterrupt):self.decode("bulk.elf")
            self.assertTrue(interrupted)
            self.assertEqual(epoch.decoder_io.child_launches,1)
            self.assertTrue(epoch.failed)
            with self.assertRaises(base.VerificationError):epoch.finish()
        for pid in interrupted:
            with self.assertRaises(ChildProcessError):os.waitpid(pid,os.WNOHANG)
        record(self._testMethodName,dict(interrupted_real_child_pids=interrupted,
            injected_observer_interrupt_at_original_communicate_read=True,
            original_decoder_and_stdlib_unmodified=True,children_reaped=True,finish_rejected=True))

    def test_unread_decoder_tool_is_not_admitted(self):
        with self.epoch() as epoch:
            parsed=self.decoder.elf((Path(self.fixture_dir.name)/"tiny.elf").read_bytes())
            text=parsed["sections"][".text"]
            with self.assertRaisesRegex(base.VerificationError,"prior complete read"):
                self.decoder.decode(text["data"],text["address"],self.tools["objdump"])
            with self.assertRaises(base.VerificationError):epoch.finish()

    def test_tool_mutation_after_capture_is_refused(self):
        tool=self.directory/"objdump";shutil.copy2(self.tools["objdump"],tool)
        fd=os.open(tool,os.O_WRONLY)
        try:
            with self.epoch() as epoch:
                raw=tool.read_bytes()
                text=self.decoder.elf((Path(self.fixture_dir.name)/"tiny.elf").read_bytes())["sections"][".text"]
                os.pwrite(fd,bytes([raw[-1]^1]),len(raw)-1)
                with self.assertRaisesRegex(base.VerificationError,"changed"):
                    self.decoder.decode(text["data"],text["address"],tool)
                self.assertEqual(epoch.decoder_io.child_launches,0)
                with self.assertRaises(base.VerificationError):epoch.finish()
        finally:os.close(fd)

    def test_final_complete_readback_rejects_elf_change_after_decoding(self):
        path=self.directory/"tiny.elf";shutil.copy2(Path(self.fixture_dir.name)/"tiny.elf",path)
        fd=os.open(path,os.O_WRONLY)
        try:
            with self.epoch() as epoch:
                raw=path.read_bytes()
                self.assertEqual(instructions(self.decode(path=path)),self.baseline["tiny.elf"])
                os.pwrite(fd,bytes([raw[-1]^1]),len(raw)-1)
                with self.assertRaises(ValueError):epoch.finish()
        finally:os.close(fd)
        record(self._testMethodName,dict(original_decode_completed=True,
            complete_elf_final_reread_rejected=True,mutation="preexisting writer changed final byte after decode"))

    def test_new_invocation_reads_new_elf_and_reuses_no_pipe_capability(self):
        path=self.directory/"tiny.elf";shutil.copy2(Path(self.fixture_dir.name)/"tiny.elf",path)
        with self.epoch() as first:
            before=instructions(self.decode(path=path));old=first.finish()
        self.assertEqual(first.decoder_io.owned_descriptors,[])
        with self.assertRaises(base.VerificationError):first.decoder_io.stable()
        raw=bytearray(path.read_bytes())
        offset=self.decoder.elf(bytes(raw))["sections"][".text"]["offset"]
        raw[offset]=0x90
        path.write_bytes(raw)
        with self.epoch() as second:
            after=instructions(self.decode(path=path));new=second.finish()
        self.assertNotEqual(before,after)
        self.assertNotEqual(old["input_manifest_sha256"],new["input_manifest_sha256"])
        self.assertEqual(old["reviewed_decoder_io"]["reviewed_decoder_runs"],1)
        self.assertEqual(new["reviewed_decoder_io"]["reviewed_decoder_runs"],1)
        record(self._testMethodName,dict(old_input_manifest=old["input_manifest_sha256"],
            new_input_manifest=new["input_manifest_sha256"],before=before,after=after,
            independent_decoder_invocations=2,old_capability_expired=True))

    def test_original_sealed_alias_and_private_path_readers_still_work(self):
        snapshot=self.units.modules["hia_object_snapshot"]
        path=Path(self.fixture_dir.name)/"tiny.elf"
        with self.epoch() as epoch:
            self.tools["objdump"].read_bytes()
            with snapshot.sealed_objects([path]) as sealed:
                image=self.decoder.elf(sealed["paths"][0].read_bytes())
                section=image["sections"][".text"]
                actual=self.decoder.decode(section["data"],section["address"],self.tools["objdump"])
                self.assertEqual(instructions(actual),self.baseline["tiny.elf"])
            scratch=epoch.derived_directory/"control.bin"
            scratch.write_bytes(b"complete private output")
            self.assertEqual(scratch.read_bytes(),b"complete private output")
            proof=epoch.finish()
        self.assertGreaterEqual(proof["sealed_alias_observations"],2)
        self.assertGreaterEqual(proof["scratch_outputs"],2)
        record(self._testMethodName,dict(sealed_alias_observations=proof["sealed_alias_observations"],
            scratch_outputs=proof["scratch_outputs"],input_files=proof["input_files"],
            final_complete_rereads=proof["final_complete_rereads"]))


def main():
    global EVIDENCE
    parser=argparse.ArgumentParser()
    parser.add_argument("--evidence",type=Path)
    args,rest=parser.parse_known_args()
    if args.evidence is not None:
        EVIDENCE=args.evidence.resolve()
        EVIDENCE.mkdir(parents=True,exist_ok=False)
        scratch=EVIDENCE/"scratch"
        scratch.mkdir()
        tempfile.tempdir=str(scratch)
    program=unittest.main(argv=[sys.argv[0],*rest],exit=False,verbosity=2)
    result=program.result
    if EVIDENCE is not None:
        sources={str(p.relative_to(ROOT)):identity(p) for p in (
            Path(__file__).resolve(),Path(base.__file__).resolve(),Path(reviewed.__file__).resolve(),
            ROOT/"tools/check_disk_init_boot_stack.py")}
        summary=dict(schema="heptakernel.current102-provenance-v2-real-decoder-tests.v1",
            status="PASS" if result.wasSuccessful() else "FAIL",tests=result.testsRun,
            failures=len(result.failures),errors=len(result.errors),source_inputs=sources,
            python=identity(sys.executable),observations=OBSERVATIONS,
            full_image_differential_qualified=False,production_route_integrated=False,
            historical_reports_modified=False,native_fixture_executions=0,
            bootstrap_runs=0,guest_executions=0,
            timeout_branch_source_reviewed_not_executed=True,
            observation_scope="reviewed exact original decoder and this thread's observed IO events")
        (EVIDENCE/"summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
    raise SystemExit(0 if result.wasSuccessful() else 1)

if __name__=="__main__":main()
