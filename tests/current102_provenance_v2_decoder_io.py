#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in exact original-decoder IO experiment; no production entry uses it."""
from __future__ import annotations
import fcntl
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import types
import current102_provenance_v2_runtime as base

# Explicitly reviewed CPython/Linux cohort, not a portable stdlib claim.
SOURCES = {
    "decoder": (33004, "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"),
    "subprocess": (88747, "85d29b2bf0249f5436838298c9a60ee93508b1102e9ac43b001f8a7e7ae8f375"),
    "tempfile": (35406, "3ec83814c27f9f99f97a3c016baa398616111d50d0627d99612c8376c69447f1"),
    "shutil": (56608, "cf66ce85b08ad910dcf69a3aacba077b59c8f1902debe95ceae1167656ca6aef"),
    "contextlib": (27637, "8b7a477f978a8532852fd81e241c78182516bc4975d672d580a5848a76e11eb6"),
}
require = base.require


def _codes(code):
    yield code
    for value in code.co_consts:
        if isinstance(value, types.CodeType):
            yield from _codes(value)


def _fd(fd, access):
    require(type(fd) is int and fd > 2, "Reviewed pipe descriptor is invalid")
    st = os.fstat(fd)
    require(stat.S_ISFIFO(st.st_mode) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == access,
            "Channel is not the recorded directional FIFO")
    return (st.st_dev, st.st_ino, st.st_mode, access)


# Exact definitions within the complete hash-locked source cohort above.
# Popen includes platform branches with repeated qualnames, so the pinned
# definition line is part of the locator; live function metadata is not a locator.
FUNCTION_LOCATORS = {
    "decoder": (("decode", 101),),
    "subprocess": (("run", 506), ("Popen.__init__", 807),
        ("Popen._get_handles", 1688), ("Popen._execute_child", 1791),
        ("Popen._communicate", 2062), ("Popen.communicate", 1165),
        ("Popen._close_pipe_fds", 1282), ("Popen.__exit__", 1092),
        ("Popen.wait", 1259), ("Popen._wait", 2021),
        ("Popen._translate_newlines", 1085)),
    "tempfile": (("TemporaryDirectory.__exit__", 1027),
        ("TemporaryDirectory.cleanup", 1031), ("TemporaryDirectory._rmtree", 948)),
    "shutil": (("rmtree", 711), ("_rmtree_safe_fd", 642)),
    "contextmanager": ("contextmanager", 272),
    "contextmanager_wrapper": ("contextmanager.<locals>.helper", 299),
}

def _definition(compiled, locator):
    name, first_line = locator
    matches = [code for code in compiled
               if code.co_qualname == name and code.co_firstlineno == first_line]
    require(len(matches) == 1, "Reviewed source definition is not unique: " + name)
    return matches[0]


def _function_locations(module, locator, function):
    """Bind only the enumerated namespace path, including owning class links."""
    owner = module
    locations = []
    parts = locator[0].split(".")
    for name in parts[:-1]:
        descriptor = vars(owner).get(name)
        require(type(descriptor) is type, "Reviewed IO namespace owner is not its source class")
        locations.append((owner, name, descriptor))
        owner = descriptor
    name = parts[-1]
    descriptor = vars(owner).get(name)
    actual = descriptor.__func__ if isinstance(descriptor, (classmethod, staticmethod)) else descriptor
    require(actual is function and type(function) is types.FunctionType and
            function.__globals__ is module.__dict__,
            "Reviewed IO function globals or namespace differ from the source module: " + locator[0])
    locations.append((owner, name, descriptor))
    return locations


def _module_functions(module, raw, wrapper_code):
    """Match live source functions to compile-only code; never execute candidate bytes."""
    path = str(Path(module.__file__).resolve())
    tree = __import__("ast").parse(raw)
    compiled = list(_codes(compile(raw, path, "exec", dont_inherit=True)))
    expected, classes = {}, set()
    def declare(body, prefix=""):
        for node in body:
            if isinstance(node, (__import__("ast").FunctionDef, __import__("ast").AsyncFunctionDef)):
                locator = prefix + node.name
                require(locator not in expected, "Ambiguous source-function locator: " + locator)
                matches = [code for code in compiled if code.co_qualname == locator]
                require(len(matches) == 1, "Source function has no unique compiled definition: " + locator)
                first_line = min([node.lineno] + [item.lineno for item in node.decorator_list])
                require(matches[0].co_firstlineno == first_line,
                        "Compiled function does not belong to its AST definition: " + locator)
                expected[locator] = matches[0]
            elif isinstance(node, __import__("ast").ClassDef):
                locator = prefix + node.name
                require(locator not in classes, "Ambiguous source-class locator: " + locator)
                classes.add(locator)
                declare(node.body, locator + ".")
    declare(tree.body)
    records, locations, wrappers = [], [], []
    bound, bound_classes = set(), set()
    def bind(fn, owner, name, locator):
        require(locator in expected and locator not in bound,
                "Live function has no unique source locator: " + locator)
        expected_code = expected[locator]
        locations.append((owner, name, vars(owner)[name]))
        if fn.__code__ != expected_code:
            inner = getattr(fn, "__wrapped__", None)
            require(type(inner) is types.FunctionType,
                    "Live function code does not match complete source: " + module.__name__ + "." + name)
            require(fn.__code__ == wrapper_code and
                    fn.__globals__ is base.contextlib.__dict__ and
                    fn.__closure__ is not None and len(fn.__closure__) == 1 and
                    fn.__closure__[0].cell_contents is inner,
                    "Unreviewed source-function wrapper: " + module.__name__ + "." + name)
            wrappers.append((fn, inner))
            records.append((fn, fn.__code__))
            fn = inner
        require(fn.__globals__ is module.__dict__ and fn.__code__ == expected_code,
                "Live function code does not match complete source: " + module.__name__ + "." + locator)
        records.append((fn, fn.__code__))
        bound.add(locator)
    def namespace(owner, prefix=""):
        for name, descriptor in tuple(vars(owner).items()):
            value = descriptor.__func__ if isinstance(descriptor, (classmethod, staticmethod)) else descriptor
            locator = prefix + name
            if type(value) is types.FunctionType and value.__module__ == module.__name__:
                bind(value, owner, name, locator)
            elif type(value) is type and value.__module__ == module.__name__:
                require(locator in classes and locator not in bound_classes,
                        "Live class has no unique source locator: " + locator)
                bound_classes.add(locator)
                locations.append((owner, name, value))
                namespace(value, locator + ".")
    namespace(module)
    require(records and bound == set(expected) and bound_classes == classes,
            "Live source namespace does not cover every declared function and class")
    # Literal policy tables and schemas cannot silently retain another file's values.
    literals = []
    for node in tree.body:
        if not isinstance(node, __import__("ast").Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, __import__("ast").Name) or not target.id.isupper():
            continue
        try:
            expected_value = __import__("ast").literal_eval(node.value)
        except (ValueError, TypeError):
            continue
        require(vars(module).get(target.id) == expected_value, "Live literal policy differs from complete source")
        literals.append((module, target.id, base.spool.encode(expected_value)))
    return records, locations, wrappers, literals


class ReviewedDecoderIO:
    def __init__(self, epoch, units):
        require(sys.platform == "linux" and sys.implementation.name == "cpython",
                "Reviewed decoder IO requires CPython/Linux")
        self.epoch, self.thread = epoch, threading.get_ident()
        self.owner = units.modules["check_disk_init_boot_stack"]
        self.decoder = self.owner.decode
        self.functions = dict(decode=self.decoder, run=subprocess.run,
            init=subprocess.Popen.__init__, handles=subprocess.Popen._get_handles,
            execute=subprocess.Popen._execute_child, communicate=subprocess.Popen._communicate,
            rmtree=shutil._rmtree_safe_fd)
        checked = dict(
            decoder=[self.decoder],
            subprocess=list(self.functions.values())[1:6] + [
                subprocess.Popen.communicate, subprocess.Popen._close_pipe_fds,
                subprocess.Popen.__exit__, subprocess.Popen.wait,
                subprocess.Popen._wait, subprocess.Popen._translate_newlines],
            tempfile=[tempfile.TemporaryDirectory.__exit__, tempfile.TemporaryDirectory.cleanup,
                      tempfile.TemporaryDirectory._rmtree.__func__],
            shutil=[shutil.rmtree, shutil._rmtree_safe_fd])
        self.function_records, self.source_inputs = [], {}
        self.io_locations = []
        for role, module in dict(decoder=self.owner, subprocess=subprocess,
                                 tempfile=tempfile, shutil=shutil).items():
            path = Path(module.__file__).resolve()
            raw = path.read_bytes()
            require((len(raw), base.digest(raw)) == SOURCES[role], "Unreviewed IO source: " + role)
            if role == "decoder":
                require(units.source_bytes.get(str(path)) == raw,
                        "Decoder was not compiled from these same private source bytes")
            compiled = list(_codes(compile(raw, str(path), "exec", dont_inherit=True)))
            require(len(checked[role]) == len(FUNCTION_LOCATORS[role]),
                    "Reviewed IO function locator count differs: " + role)
            for function, locator in zip(checked[role], FUNCTION_LOCATORS[role]):
                expected_code = _definition(compiled, locator)
                require(type(function) is types.FunctionType and function.__code__ == expected_code,
                        "Live IO code differs from its exact source definition: " + role + "." + locator[0])
                self.io_locations.extend(_function_locations(module, locator, function))
                self.function_records.append((function, function.__code__))
            epoch.seed(path, raw)
            self.source_inputs[role] = dict(path=str(path), bytes=len(raw), sha256=base.digest(raw))
        self.code = {name: fn.__code__ for name, fn in self.functions.items()}
        context_path = Path(base.contextlib.__file__).resolve()
        context_raw = context_path.read_bytes()
        require((len(context_raw), base.digest(context_raw)) == SOURCES["contextlib"],
                "Unreviewed source wrapper implementation")
        context_codes = list(_codes(compile(context_raw, str(context_path), "exec", dont_inherit=True)))
        require(base.contextlib.contextmanager.__code__ ==
                _definition(context_codes, FUNCTION_LOCATORS["contextmanager"]),
                "Live contextmanager implementation differs from its exact source definition")
        wrapper_code = _definition(context_codes, FUNCTION_LOCATORS["contextmanager_wrapper"])
        self.io_locations.extend(_function_locations(base.contextlib, FUNCTION_LOCATORS["contextmanager"],
                                                     base.contextlib.contextmanager))
        self.function_records.append((base.contextlib.contextmanager, base.contextlib.contextmanager.__code__))
        epoch.seed(context_path, context_raw)
        self.source_inputs["contextlib"] = dict(path=str(context_path), bytes=len(context_raw),
                                               sha256=base.digest(context_raw))
        self.source_locations, self.source_wrappers, self.source_literals = [], [], []
        for role, module in (("helper", sys.modules[__name__]), ("base", base), ("spool", base.spool)):
            path = Path(module.__file__).resolve()
            raw = path.read_bytes()
            records, locations, wrappers, literals = _module_functions(module, raw, wrapper_code)
            self.function_records.extend(records)
            self.source_locations.extend(locations)
            self.source_wrappers.extend(wrappers)
            self.source_literals.extend(literals)
            epoch.seed(path, raw)
            self.source_inputs[role] = dict(path=str(path), bytes=len(raw), sha256=base.digest(raw))
        self.popen_class = subprocess.Popen
        self.primitives = dict(pipe=os.pipe, read=os.read, pread=os.pread, fork_exec=subprocess._fork_exec)
        require(all(type(x) is types.BuiltinFunctionType for x in self.primitives.values()),
                "IO primitives are not the actual built-in operations")
        self.active, self.process, self.completed = None, None, []
        self.failures = []
        self.owned_descriptors = []
        self.children = []
        self.closed = False
        self.integer_opens = self.pipe_reads = self.cleanup_opens = self.child_launches = 0

    def stable(self):
        require(not self.closed and threading.get_ident() == self.thread and
                threading.active_count() == 1, "IO invocation or thread changed")
        require(self.owner.decode is self.decoder and subprocess.Popen is self.popen_class and
                subprocess.run is self.functions["run"] and
                subprocess.Popen.__init__ is self.functions["init"] and
                subprocess.Popen._get_handles is self.functions["handles"] and
                subprocess.Popen._execute_child is self.functions["execute"] and
                subprocess.Popen._communicate is self.functions["communicate"] and
                shutil._rmtree_safe_fd is self.functions["rmtree"] and
                all(fn.__code__ is code for fn, code in self.function_records) and
                os.pipe is self.primitives["pipe"] and os.read is self.primitives["read"] and
                os.pread is self.primitives["pread"] and subprocess._fork_exec is self.primitives["fork_exec"],
                "Live decoder or IO bindings changed")
        require(all(vars(owner).get(name) is value for owner, name, value in self.io_locations),
                "Reviewed IO namespace binding changed")
        require(all(vars(owner).get(name) is value for owner, name, value in self.source_locations) and
                all(getattr(wrapper, "__wrapped__", None) is inner and wrapper.__closure__[0].cell_contents is inner
                    for wrapper, inner in self.source_wrappers) and
                all(base.spool.encode(vars(owner).get(name)) == value for owner, name, value in self.source_literals),
                "Live source namespace, wrapper, or literal binding changed")

    def read(self, path, *, captured=False):
        path = Path(path)
        if captured:
            require(str(path.resolve(strict=True)) in self.epoch.records,
                    "Decoder tool lacks a prior complete read in this invocation")
        with self.epoch.quiet():
            raw = base._REAL_READ_BYTES(path)
        self.epoch._observe(path, raw)
        return raw

    def same_process(self, frame):
        require(self.process is not None and frame.f_locals.get("self") is self.process["object"],
                "IO belongs to another Popen object")
        return self.process

    def pair(self, first, second):
        require(first != second, "Pipe endpoints reused one descriptor")
        read, write = _fd(first, os.O_RDONLY), _fd(second, os.O_WRONLY)
        require(read[:2] == write[:2] and all(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
                                             for fd in (first, second)),
                "Pipe endpoints or close-on-exec differ")
        return read, write

    def decoder_call(self, frame):
        self.stable()
        require(self.active is None and self.process is None, "Nested decoder is unsupported")
        v = frame.f_locals
        raw, address, tool = v["raw"], v["base"], Path(v["objdump"])
        require(type(raw) is bytes and type(address) is int and
                tool.is_absolute() and tool == tool.resolve(strict=True), "Unreviewed decoder arguments")
        tool_raw = self.read(tool, captured=True)
        self.active = dict(frame=id(frame), base=address, tool=str(tool),
            tool_bytes=len(tool_raw), tool_sha256=base.digest(tool_raw),
            text=self.epoch.store.put(raw, dict(kind="original-decoder-argument",
                                               source=self.source_inputs["decoder"])),
            text_bytes=len(raw), run=None, directory=None, completed=None)

    def run_call(self, frame):
        self.stable()
        a = self.active
        require(a is not None and frame.f_back.f_code is self.code["decode"] and
                id(frame.f_back) == a["frame"] and a["run"] is None,
                "Only the exact active original decoder may capture a subprocess")
        v, caller = frame.f_locals, frame.f_back.f_locals
        path = Path(caller["path"]); directory = path.parent
        require(path.name == "text.bin" and path == path.resolve(strict=True) and
                directory.parent == self.epoch.derived_directory and
                directory.name.startswith("hepta-boot-stack-") and directory == Path(caller["directory"]),
                "Input is not this decoder's fresh private text path")
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid(),
                "Decoder directory is not private")
        argv = [a["tool"], "-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                "--insn-width=16", "--adjust-vma=" + str(a["base"]), str(path)]
        require(v["popenargs"] == (argv,) and v["input"] is None and v["capture_output"] is True and
                v["timeout"] == 60 and v["check"] is True and v["kwargs"] == {"text": True},
                "Decoder argv or subprocess options changed")
        self.epoch.store.equals(a["text"], self.read(path))
        self.read(a["tool"], captured=True)
        a.update(run=id(frame), argv=argv, directory=str(directory),
                 directory_identity=(st.st_dev, st.st_ino), input=str(path))

    def init_call(self, frame):
        a, v = self.active, frame.f_locals
        require(a is not None and frame.f_back.f_code is self.code["run"] and
                id(frame.f_back) == a["run"] and self.process is None,
                "Popen construction is outside the active decoder call")
        require(type(v["self"]) is self.popen_class and v["args"] == a["argv"] and
                v["stdin"] is None and v["stdout"] == subprocess.PIPE and v["stderr"] == subprocess.PIPE and
                v["text"] is True and v["shell"] is False and v["close_fds"] is True and
                v["pass_fds"] == () and all(v[k] is None for k in
                    ("cwd", "env", "preexec_fn", "executable", "encoding", "errors")),
                "Popen is not the reviewed two-output decoder instance")
        self.process = dict(object=v["self"], handles_pipes=0, error_pipes=0, pending_pipe=None,
                            wrapped=set(), fds={}, error_fd=None, audit=False, fork=False)
        self.children.append(v["self"])

    def handles_return(self, frame, result):
        p = self.same_process(frame)
        require(frame.f_back.f_code is self.code["init"] and type(result) is tuple and len(result) == 6 and
                result[:2] == (-1, -1) and len(set(result[2:])) == 4 and
                p["handles_pipes"] == 2 and p["pending_pipe"] is None,
                "Expected two freshly created output pipes")
        for role, pair in (("stdout", result[2:4]), ("stderr", result[4:6])):
            identities = self.pair(*pair)
            p["fds"][pair[0]] = dict(role=role, identity=identities[0], writer=pair[1])
            self.owned_descriptors.extend(zip(pair, identities, strict=True))
        require(len({x["identity"][:2] for x in p["fds"].values()}) == 2, "Streams reused one FIFO")

    def pipe_event(self, frame, event):
        p = self.same_process(frame)
        require(frame.f_code in (self.code["handles"], self.code["execute"]),
                "Pipe creation is outside the reviewed Popen methods")
        kind = "handles_pipes" if frame.f_code is self.code["handles"] else "error_pipes"
        if event == "c_call":
            require(p["pending_pipe"] is None and p[kind] < (2 if kind == "handles_pipes" else 1),
                    "Unexpected additional pipe creation")
            p["pending_pipe"] = (id(frame), kind)
        elif event == "c_return":
            require(p["pending_pipe"] == (id(frame), kind), "Pipe return lacks its creation call")
            p[kind] += 1
            p["pending_pipe"] = None
        else:
            self.epoch.failed = True

    def fork(self, frame):
        p = self.same_process(frame)
        require(frame.f_code is self.code["execute"] and p["audit"] and not p["fork"] and
                p["error_pipes"] == 1 and p["pending_pipe"] is None and p["wrapped"] == set(p["fds"]),
                "Fork lacks its exact fresh pipe construction")
        v = frame.f_locals
        first, second = v["errpipe_read"], v["errpipe_write"]
        read, write = self.pair(first, second)
        require(first not in p["fds"] and read[:2] not in {x["identity"][:2] for x in p["fds"].values()} and
                v["args"] == self.active["argv"] and v["pass_fds"] == () and
                v["executable_list"] == (os.fsencode(self.active["tool"]),),
                "Exec-error channel or executable differs")
        p["error_fd"], p["fork"] = (first, read), True
        self.owned_descriptors.extend(((first, read), (second, write)))

    def read_pipe(self, frame):
        p = self.same_process(frame)
        if frame.f_code is self.code["execute"]:
            require(p["fork"] and p["error_fd"] is not None, "Exec-error read lacks the actual fork")
            fd, expected = p["error_fd"]
            require(frame.f_locals.get("errpipe_read") == fd and _fd(fd, os.O_RDONLY) == expected,
                    "Exec-error pipe was replaced or reused")
        elif frame.f_code is self.code["communicate"]:
            key, popen = frame.f_locals["key"], p["object"]
            require(p["fork"] and key.fd in p["fds"] and key.fileobj is getattr(popen, p["fds"][key.fd]["role"]) and
                    key.fileobj.fileno() == key.fd and not key.fileobj.closed and
                    _fd(key.fd, os.O_RDONLY) == p["fds"][key.fd]["identity"],
                    "Output read is not the same Popen object's still-open FIFO")
        else:
            raise base.UnsupportedInputRead("os.read is outside the reviewed decoder channel")
        self.pipe_reads += 1

    def run_return(self, value):
        if value is None:
            # Preserve the original exception; catching it cannot certify this epoch.
            self.epoch.failed = True
            process = self.process["object"] if self.process is not None else None
            self.failures.append(dict(pid=getattr(process, "pid", None),
                returncode=getattr(process, "returncode", None), complete_capture_qualified=False))
            return
        p, a = self.process, self.active
        require(p is not None and a is not None and p["fork"] and p["audit"] and
                type(value) is subprocess.CompletedProcess and value.args == a["argv"] and
                type(value.returncode) is int and value.returncode == 0,
                "Decoder subprocess did not complete successfully")
        popen = p["object"]
        require(popen.returncode == 0 and popen.stdin is None and popen.stdout.closed and popen.stderr.closed and
                set(popen._fileobj2output) == {popen.stdout, popen.stderr},
                "Both captured output streams did not finish")
        streams = {}
        for role in ("stdout", "stderr"):
            stream = getattr(popen, role)
            chunks = popen._fileobj2output[stream]
            require(type(chunks) is list and chunks and all(type(x) is bytes for x in chunks) and
                    chunks[-1] == b"" and stream.errors == "strict", "Capture lacks a complete strict EOF")
            raw = b"".join(chunks)
            text = raw.decode(stream.encoding, "strict").replace("\r\n", "\n").replace("\r", "\n")
            require(type(getattr(value, role)) is str and text == getattr(value, role),
                    "Decoded output differs from its full captured bytes")
            blob = self.epoch.store.put(raw, dict(kind="original-decoder-stream", role=role,
                                                command=a["argv"], source=self.source_inputs["decoder"]))
            streams[role] = dict(blob=blob, bytes=len(raw), sha256=base.digest(raw))
        self.epoch.store.equals(a["text"], self.read(a["input"]))
        self.read(a["tool"], captured=True)
        a["completed"] = dict(command=a["argv"], pid=popen.pid, returncode=value.returncode,
                             stdout=streams["stdout"], stderr=streams["stderr"],
                             pipe_identity=[dict(fd=fd, **row) for fd,row in p["fds"].items()])

    def profile(self, frame, event, value):
        code = frame.f_code
        if event.startswith("c_"):
            if value is self.primitives["pipe"] and self.active is not None:
                self.pipe_event(frame, event)
            elif event == "c_call" and value is self.primitives["fork_exec"]:
                self.fork(frame)
            elif event == "c_call" and value is self.primitives["read"]:
                self.read_pipe(frame)
            elif event == "c_call" and value is self.primitives["pread"]:
                raise base.UnsupportedInputRead("pread is outside the reviewed reader set")
            return
        if event == "call":
            if code is self.code["decode"]:
                self.decoder_call(frame)
            elif code is self.code["run"]:
                self.run_call(frame)
            elif code is self.code["init"]:
                self.init_call(frame)
        elif event == "return":
            if code is self.code["handles"]:
                if value is None:
                    self.epoch.failed = True
                else:
                    self.handles_return(frame, value)
            elif code is self.code["run"]:
                self.run_return(value)
            elif code is self.code["decode"]:
                if value is None:
                    self.epoch.failed = True
                else:
                    require(self.active is not None and self.active["frame"] == id(frame) and
                            self.active["completed"] is not None and type(value) is dict,
                            "Decoder did not complete its original byte-coverage checks")
                    row = self.active["completed"]
                    row.update(text_bytes=self.active["text_bytes"], original_decoder_returned=True)
                    self.completed.append(row)
                self.active, self.process = None, None

    def audit(self, event, arguments, frame):
        if event == "subprocess.Popen":
            self.stable()
            p = self.same_process(frame)
            require(frame.f_code is self.code["execute"] and self.active is not None and
                    arguments == (self.active["tool"], self.active["argv"], None, None) and
                    p["wrapped"] == set(p["fds"]) and not p["audit"], "Unreviewed subprocess launch")
            p["audit"] = True
            self.child_launches += 1
            return True
        if event == "mmap.__new__":
            raise base.UnsupportedInputRead("mmap is outside the reviewed reader set")
        if event != "open":
            return False
        path, mode, flags = arguments
        if type(path) is int:
            self.stable()
            p = self.same_process(frame)
            require(frame.f_code is self.code["init"] and path in p["fds"] and
                    path not in p["wrapped"] and mode == "r" and flags == os.O_CLOEXEC and
                    _fd(path, os.O_RDONLY) == p["fds"][path]["identity"],
                    "Integer FD is not this decoder's fresh unwrapped output pipe")
            p["wrapped"].add(path)
            self.integer_opens += 1
            return True
        if frame.f_code is self.code["rmtree"] and self.active is not None:
            a = self.active
            require(type(path) is str and path == a["directory"] and mode is None and
                    flags == (os.O_CLOEXEC | os.O_NONBLOCK) and frame.f_locals.get("dirfd") is None and
                    frame.f_locals.get("orig_entry") is None, "Cleanup is outside the exact decoder directory")
            p = Path(path); st = p.lstat()
            require(p.parent == self.epoch.derived_directory and p.resolve(strict=True) == p and
                    stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == a["directory_identity"],
                    "Decoder cleanup directory was replaced")
            self.cleanup_opens += 1
            return True
        return False

    def finish(self):
        self.stable()
        require(self.active is None and self.process is None and self.child_launches == len(self.completed) and
                self.integer_opens == 2 * len(self.completed) and self.cleanup_opens == len(self.completed),
                "Capability or incomplete subprocess remains active")
        return dict(schema="heptakernel.current102-provenance-v2-decoder-io.v1",
                    original_decoder_source_unchanged=True, reviewed_decoder_runs=len(self.completed),
                    pipe_open_observations=self.integer_opens, original_channel_read_calls=self.pipe_reads,
                    private_directory_opens=self.cleanup_opens, observed_subprocess_launches=self.child_launches,
                    source_inputs=self.source_inputs, runs=self.completed, global_io_interception=False,
                    exact_io_namespace_bindings=len(self.io_locations),
                    production_route_integrated=False, full_image_differential_qualified=False)

    def close(self):
        self.closed = True
        # SIGALRM is a parent-only interruption; the unchanged Popen KeyboardInterrupt
        # path can leave its child to finish independently. A failed experiment owns
        # that exact process object and reaps it before releasing references.
        for child in self.children:
            if getattr(child, "_child_created", False) and child.returncode is None:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
            for role in ("stdin", "stdout", "stderr"):
                stream = getattr(child, role, None)
                if stream is not None and not stream.closed:
                    stream.close()
        self.children = []
        # An observer exception can precede Popen's own FD-wrapper cleanup.
        # Close only a still-identical endpoint actually created in this call.
        for fd, expected in self.owned_descriptors:
            try:
                if _fd(fd, expected[3]) == expected:
                    os.close(fd)
            except (OSError, base.VerificationError):
                pass
        self.owned_descriptors = []
        self.active, self.process = None, None
        self.completed, self.function_records = [], []
        self.failures = []
        self.functions, self.code = {}, {}
        self.source_locations, self.source_wrappers, self.source_literals = [], [], []
        self.io_locations = []


class DecoderReadEpoch(base.ReadEpoch):
    """Additive opt-in API. Published base class and public image entry are unchanged."""
    def __init__(self, scratch, units):
        super().__init__(scratch)
        self.decoder_io = ReviewedDecoderIO(self, units)
        for path in (Path(__file__).resolve(), Path(base.__file__).resolve(), Path(sys.executable).resolve()):
            self.seed(path, path.read_bytes())

    def _profile_event(self, frame, event, value):
        self.decoder_io.profile(frame, event, value)
        super()._profile_event(frame, event, value)

    def _audit(self, event, arguments):
        if not self.active or self._internal or event not in ("open", "subprocess.Popen", "mmap.__new__"):
            return
        try:
            require(threading.get_ident() == self._thread, "Reviewed IO moved to another thread")
            if not self.decoder_io.audit(event, arguments, sys._getframe(2)):
                super()._audit(event, arguments)
        except BaseException:
            self.failed = True
            raise

    def finish(self):
        self.assert_active()
        reviewed = self.decoder_io.finish()
        result = super().finish()
        result["reviewed_decoder_io"] = reviewed
        return result

    def __exit__(self, *exc):
        try:
            return super().__exit__(*exc)
        finally:
            self.decoder_io.close()
