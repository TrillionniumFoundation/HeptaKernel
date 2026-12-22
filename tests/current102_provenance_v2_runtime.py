#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experimental fresh-invocation checker. Never replaces a historical verifier."""
from __future__ import annotations
import argparse
import ast
import builtins
import contextlib
import fcntl
import hashlib
import importlib
import json
import locale
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import types
import weakref

if sys.flags.optimize or not __debug__:
    raise SystemExit("Provenance v2 requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_current102_provenance_v2 as author
import current102_provenance_v2_spool as spool

SCHEMA = "heptakernel.current102-provenance-v2-experimental-readback.v1"
_REAL_READ_BYTES = Path.read_bytes
_READ_BYTES_CODE = Path.read_bytes.__code__
_READ_TEXT_CODE = Path.read_text.__code__
# Same Linux UAPI values as the pinned hia_object_snapshot owner.
_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_ALL_SEALS = (getattr(fcntl, "F_SEAL_SEAL", 1) | getattr(fcntl, "F_SEAL_SHRINK", 2) |
              getattr(fcntl, "F_SEAL_GROW", 4) | getattr(fcntl, "F_SEAL_WRITE", 8))


class VerificationError(ValueError):
    pass


class UnsupportedInputRead(VerificationError):
    pass


def require(value, message):
    if not value:
        raise VerificationError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":"),
                             allow_nan=False).encode())


class ReadEpoch:
    """Observe actual complete reader returns and spool them within this call."""
    def __init__(self, scratch):
        self.scratch = Path(scratch).resolve()
        self.records = {}
        self.outputs = {}
        self.transients = []
        self.phase = "VERIFY"
        self.active = False
        self.closed = False
        self.failed = False
        self._internal = False
        self._readers = set()
        self._written = set()
        self._thread = threading.get_ident()
        self._prior_profile = None
        self._callback = self._profile
        self.final_rereads = 0
        suffix = os.urandom(12).hex()
        self.derived_directory = self.scratch / ("derived-" + suffix)
        self.derived_directory.mkdir(mode=0o700)
        self.store = spool.BlobStore(self.scratch / ("snapshots-" + suffix), quiet=self.quiet)

    @contextlib.contextmanager
    def quiet(self):
        previous = self._internal
        self._internal = True
        try:
            yield
        finally:
            self._internal = previous

    def seed(self, path, raw):
        require(not self.closed, "Read epoch is closed")
        self._observe(Path(path), raw, seeded=True)

    def _path(self, path):
        raw = os.fspath(path)
        if raw.startswith("/proc/self/fd/") and raw.rsplit("/", 1)[1].isdigit():
            return "sealed", raw
        return "file", str(Path(raw).resolve(strict=True))

    def _observe(self, path, raw, *, seeded=False):
        require(type(raw) is bytes, "A byte reader returned another type")
        kind, key = self._path(path)
        if kind == "sealed":
            fd = int(key.rsplit("/", 1)[1])
            require(fcntl.fcntl(fd, _GET_SEALS) & _ALL_SEALS == _ALL_SEALS,
                    "Transient input descriptor is not fully sealed")
            size, value = len(raw), digest(raw)
            candidates = [row for row in self.records.values()
                          if row["bytes"] == size and row["sha256"] == value]
            require(any(self.store.get(row["blob"]) == raw for row in candidates),
                    "Sealed alias has no complete original input in this invocation")
            st = os.fstat(fd)
            self.transients.append(dict(descriptor=key, device=st.st_dev,
                                        inode=st.st_ino, bytes=size, sha256=value))
            return
        p = Path(key)
        if p.is_relative_to(self.derived_directory):
            require(key in self._written, "Scratch input was not created by this invocation")
            previous = self.outputs.get(key)
            if previous is None:
                self.outputs[key] = self.store.put(raw, dict(kind="derived-output", path=key))
            else:
                self.store.equals(previous, raw)
            return
        row = self.records.get(key)
        if row is None:
            require(self.phase != "BIND" or seeded,
                    "Private binder attempted an input absent from this invocation's qualification: " + key)
            blob = self.store.put(raw, dict(kind="observed-input", path=key))
            self.records[key] = dict(blob=blob, reads=1, bytes=len(raw), sha256=digest(raw))
        else:
            try:
                self.store.equals(row["blob"], raw)
            except ValueError as error:
                raise VerificationError("Input bytes changed during this invocation: " + key) from error
            row["reads"] += 1

    def _profile(self, frame, event, value):
        if not self.active or self._internal:
            return
        try:
            self._profile_event(frame, event, value)
        except BaseException:
            self.failed = True
            raise

    def _profile_event(self, frame, event, value):
        code = frame.f_code
        if code not in (_READ_BYTES_CODE, _READ_TEXT_CODE):
            return
        identity = id(frame)
        if event == "call":
            self._readers.add(identity)
            return
        if event != "return":
            return
        self._readers.discard(identity)
        if value is None:
            return
        path = frame.f_locals["self"]
        if code is _READ_BYTES_CODE:
            self._observe(path, value)
            return
        require(type(value) is str, "A text reader returned another type")
        encoding = frame.f_locals.get("encoding")
        if encoding in (None, "locale"):
            encoding = locale.getencoding()
        errors = frame.f_locals.get("errors") or "strict"
        require(errors == "strict", "Lossy text reads are not qualified")
        with self.quiet():
            raw = _REAL_READ_BYTES(path)
        text = raw.decode(encoding, errors).replace("\r\n", "\n").replace("\r", "\n")
        require(text == value, "Text reader result does not match the complete current input bytes")
        self._observe(path, raw)

    def _audit(self, event, arguments):
        if not self.active or self._internal or event != "open":
            return
        try:
            self._audit_open(arguments)
        except BaseException:
            self.failed = True
            raise

    def _audit_open(self, arguments):
        require(threading.get_ident() == self._thread,
                "Verification input access moved to an unobserved thread")
        path, mode, flags = arguments
        if isinstance(path, int):
            raise UnsupportedInputRead(
                "Integer file-descriptor open is outside the reviewed pathname-reader set")
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise UnsupportedInputRead("Unknown open target")
        name = os.fsdecode(path)
        writable = (isinstance(mode, str) and any(x in mode for x in "wax+")) or (
            type(flags) is int and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT |
                                          os.O_TRUNC | os.O_APPEND))
        if writable:
            key = str(Path(name).resolve())
            require(Path(key).is_relative_to(self.derived_directory) and key not in self.records,
                    "Verifier attempted a write outside its fresh derived-output directory")
            self._written.add(key)
            return
        if not self._readers:
            raise UnsupportedInputRead("Input read is outside an observed complete Path reader: " + name)

    def __enter__(self):
        require(not self.closed and not self.active, "Read epoch is not fresh")
        require(threading.active_count() == 1, "Experimental checker requires one Python thread")
        self._prior_profile = sys.getprofile()
        require(self._prior_profile is None, "An existing profile callback must not be replaced")
        reference = weakref.ref(self)
        def audit(event, arguments):
            owner = reference()
            if owner is not None:
                owner._audit(event, arguments)
        sys.addaudithook(audit)
        self.active = True
        sys.setprofile(self._callback)
        return self

    def assert_active(self):
        require(self.active and not self.closed and not self.failed and
                sys.getprofile() is self._callback,
                "Complete input observation was interrupted or failed")

    def finish(self):
        self.assert_active()
        require(self.phase == "VERIFY" and not self._readers,
                "Cannot finish during a private binding or incomplete read")
        for name, row in self.records.items():
            with self.quiet():
                require(str(Path(name).resolve(strict=True)) == name,
                        "An input pathname changed during final readback")
            self.store.compare_file(row["blob"], name)
            self.final_rereads += 1
        require(self.final_rereads == len(self.records), "Final input inventory was not reread")
        return dict(
            input_files=len(self.records),
            complete_input_bytes=sum(row["bytes"] for row in self.records.values()),
            observed_complete_reads=sum(row["reads"] for row in self.records.values()),
            final_complete_rereads=self.final_rereads,
            sealed_alias_observations=len(self.transients),
            scratch_outputs=len(self.outputs),
            raw_input_buffers_retained_in_registry=0,
            observation_scope="complete Path.read_bytes/read_text returns",
            global_io_interception=False,
            input_manifest_sha256=fingerprint({
                name: {k: row[k] for k in ("bytes", "sha256")} for name, row in self.records.items()}),
            private_snapshot_bytes=self.store.total_bytes,
            maximum_single_snapshot_bytes=self.store.maximum_blob_bytes)

    def __exit__(self, *exc):
        self.active = False
        sys.setprofile(self._prior_profile)
        self.closed = True
        self.records.clear()
        self.outputs.clear()
        self.transients.clear()
        self._readers.clear()
        self._written.clear()
        self.store.close()

class SourceUnits:
    """Load fresh private namespaces; never alter a legacy module or sys.modules key."""
    def __init__(self, root, contract):
        self.root = Path(root).resolve()
        self.contract = contract
        self.modules = {}
        self.functions = {}
        self.segments = {}
        self.plans = {}
        self.source_bytes = {}
        self.registered = []
        self._loading = set()
        self._serial = os.urandom(16).hex()

    def _locate(self, name):
        if "." in name:
            return None
        for directory in ("tests", "tools"):
            path = self.root / directory / (name + ".py")
            if path.is_file():
                return path
        return None

    def _import(self, name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and self._locate(name) is not None:
            return self.load(name)
        return builtins.__import__(name, globals, locals, fromlist, level)

    def load(self, name):
        if name in self.modules:
            return self.modules[name]
        path = self._locate(name)
        require(path is not None, "Private source module is absent: " + name)
        require(name not in self._loading, "Unsupported cyclic private import: " + name)
        self._loading.add(name)
        raw = path.read_bytes()
        relative = str(path.relative_to(self.root))
        if relative in author.PINNED:
            expected = author.PINNED[relative]
            require(len(raw) == expected["bytes"] and digest(raw) == expected["sha256"],
                    "Original source changed before private compilation")
        self.source_bytes[str(path)] = raw
        private_name = "_hepta_provenance_v2_" + self._serial + "_" + name
        require(private_name not in sys.modules, "Private module name collision")
        module = types.ModuleType(private_name)
        module.__file__ = str(path)
        module.__package__ = ""
        private_builtins = dict(vars(builtins))
        private_builtins["__import__"] = self._import
        module.__dict__["__builtins__"] = private_builtins
        sys.modules[private_name] = module
        self.registered.append(private_name)
        try:
            exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
            self.modules[name] = module
        finally:
            self._loading.remove(name)
        return module

    def prepare(self):
        # A fresh outer import resolves all repo dependencies through this
        # invocation's private import graph, including dataclass module names.
        self.load(author.OUTER)
        for name, detail in self.contract["units"].items():
            original = self.load(name)
            path = self.root / detail["derived"]["path"]
            raw = path.read_bytes()
            require(len(raw) == detail["derived"]["bytes"] and
                    digest(raw) == detail["derived"]["sha256"], "Derived source changed before compilation")
            self.source_bytes[str(path)] = raw
            tree = ast.parse(raw)
            definitions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
            for function_name in detail["functions"]:
                node = definitions[function_name]
                future = ast.ImportFrom(module="__future__",
                    names=[ast.alias(name="annotations")], level=0)
                code_tree = ast.fix_missing_locations(ast.Module(body=[future, node], type_ignores=[]))
                namespace = dict(original.__dict__)
                exec(compile(code_tree, str(path), "exec", dont_inherit=True), namespace)
                self.functions[name, function_name] = namespace[function_name]
                if name != author.OUTER:
                    plan, segments = author.continuation_functions(node)
                    require(plan == detail["continuations"][function_name],
                            "Continuation source contract differs")
                    self.plans[name, function_name] = plan
                    for label, definition in segments.items():
                        future = ast.ImportFrom(module="__future__",
                            names=[ast.alias(name="annotations")], level=0)
                        tree = ast.fix_missing_locations(ast.Module(
                            body=[future, definition], type_ignores=[]))
                        globals_ = dict(original.__dict__)
                        exec(compile(tree, str(path), "exec", dont_inherit=True), globals_)
                        self.segments[name, function_name, label] = globals_[definition.name]
        return self

    def close(self):
        for name in self.registered:
            sys.modules.pop(name, None)
        self.registered.clear()
        self.functions.clear()
        self.segments.clear()
        self.plans.clear()
        self.modules.clear()
        self.source_bytes.clear()


class Invocation:
    """Execute exact prefixes/children/suffixes with no suspended report frames."""
    def __init__(self, units, epoch, chain=None):
        self.units = units
        self.epoch = epoch
        self.chain = tuple(author.CHAIN if chain is None else chain)
        self.nodes = {}
        self.packet_rows = {}
        self.verification_order = []
        self.binding_order = []
        self.binding_completion = []
        self.qualified = False
        self.closed = False
        self._binding_active = False
        self._active_stage = None
        self.predecessor_reader_calls = 0

    def _live(self):
        require(not self.closed, "Invocation capability has expired")
        self.epoch.assert_active()

    def _origin(self, name, role):
        unit = self.units.contract["units"][name]
        return dict(owner=name, role=role, source_unit=unit["derived"]["path"],
                    source_sha256=unit["derived"]["sha256"])

    def _node_bytes(self, built):
        require(type(built) is dict, "A provenance node is not a JSON object")
        return json.dumps(spool.encode(built), sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode()

    def _capture_node(self, name, built):
        require(name not in self.nodes, "A provenance node was captured more than once")
        row = self.epoch.store.put(self._node_bytes(built), self._origin(name, "node-input"))
        self.nodes[name] = dict(payload=row, complete=False)

    def _state(self, name, built):
        self._live()
        require(name in self.nodes, "Node lacks a capture in this invocation")
        try:
            self.epoch.store.equals(self.nodes[name]["payload"], self._node_bytes(built))
        except ValueError as error:
            raise VerificationError("Qualified report data changed: " + name) from error
        return self.nodes[name]

    def _packet(self, name, function, packet):
        plan = self.units.plans[name, function]
        require(plan["kind"] == "prefix-child-suffix" and type(packet) is dict and
                set(packet) == {"child", "state", "args", "kwargs"}, "Continuation packet shape differs")
        require(packet["child"] == plan["child"] and type(packet["state"]) is dict and
                set(packet["state"]) == set(plan["state_names"]) and
                type(packet["args"]) is tuple and len(packet["args"]) == len(plan["child_arguments"]) and
                type(packet["kwargs"]) is dict and
                list(packet["kwargs"]) == [row["name"] for row in plan["child_keywords"]],
                "Continuation state, arguments or keyword order differs")
        self._state(name, packet["state"]["built"])
        return plan

    def _save_packet(self, name, function, packet):
        self._packet(name, function, packet)
        key = (name, function)
        require(key not in self.packet_rows, "A continuation was saved twice")
        origin = self._origin(name, function + "-continuation")
        row = self.epoch.store.put_values(packet, origin)
        self.packet_rows[key] = row

    def _restore_packet(self, name, function):
        key = (name, function)
        require(key in self.packet_rows, "Continuation capture is absent")
        packet = self.epoch.store.get_values(
            self.packet_rows[key], self._origin(name, function + "-continuation"))
        self._packet(name, function, packet)
        child = packet["child"]
        require(self.nodes[child]["complete"] is True, "Required child provenance did not complete")
        self._state(child, packet["args"][0])
        return packet

    def _stage(self, name, function, label, *args, **kwargs):
        require(self._active_stage is None, "A Python continuation frame was retained")
        self._active_stage = (name, function, label)
        try:
            if label == "terminal":
                return self.units.functions[name, function](*args, _v2=self, **kwargs)
            return self.units.segments[name, function, label](*args, _v2=self, **kwargs)
        finally:
            self._active_stage = None

    def _complete_provenance(self, name, built, returned):
        require(returned is built, "Node body returned another report")
        row = self._state(name, built)
        require(not row["complete"], "A complete provenance node was executed twice")
        index = self.chain.index(name)
        if index + 1 < len(self.chain):
            require(self.nodes[self.chain[index + 1]]["complete"] is True,
                    "Required predecessor body did not complete")
        row["complete"] = True
        self.verification_order.append(name)

    def qualify(self, built):
        self._live()
        require(not self.nodes and not self.qualified, "Public provenance phase is not fresh")
        current_args, current_kwargs = (built,), {}
        for index, name in enumerate(self.chain):
            self._capture_node(name, current_args[0])
            plan = self.units.plans[name, "verify_build"]
            if plan["kind"] == "terminal":
                require(index == len(self.chain) - 1, "Provenance terminated before the final node")
                returned = self._stage(name, "verify_build", "terminal", *current_args, **current_kwargs)
                self._complete_provenance(name, current_args[0], returned)
                del returned
                current_args, current_kwargs = (), {}
                break
            packet = self._stage(name, "verify_build", "prefix", *current_args, **current_kwargs)
            self._save_packet(name, "verify_build", packet)
            require(packet["child"] == self.chain[index + 1], "Provenance child owner differs")
            current_args, current_kwargs = packet["args"], packet["kwargs"]
            del packet  # Its full parent environment now exists only in a checked private file.
        for name in reversed(self.chain[:-1]):
            packet = self._restore_packet(name, "verify_build")
            returned = self._stage(name, "verify_build", "suffix",
                **packet["state"], _v2_child_result=None)
            self._complete_provenance(name, packet["state"]["built"], returned)
            del returned, packet
        require(self.verification_order == list(reversed(self.chain)) and
                all(row["complete"] for row in self.nodes.values()),
                "Complete provenance-node execution inventory differs")
        self.qualified = True
        return built

    def predecessor(self, parent, built):
        self._state(parent, built)
        require(parent in self.chain[:-1] and self._active_stage is not None and
                self._active_stage[0] == parent and self._active_stage[2] == "prefix",
                "Original predecessor reader moved outside its exact prefix")
        child = self.chain[self.chain.index(parent) + 1]
        # Execute the COMPLETE unmodified reader in each original prefix.
        value = self.units.modules[parent].read_preserved_runtime(built)
        self.predecessor_reader_calls += 1
        if self._binding_active:
            require(self.nodes[child]["complete"] is True, "Predecessor is not qualified")
            self._state(child, value)
        return value

    def verify_child(self, *args, **kwargs):
        raise VerificationError("Direct child recursion is not a staged verifier entry")

    def bind_child(self, *args, **kwargs):
        raise VerificationError("Direct child recursion is not a staged binder entry")

    def require_qualified(self, name, built):
        self._live()
        require(self.qualified and self._binding_active, "Private binder lacks complete provenance")
        require(self._state(name, built)["complete"] is True, "Node verification did not complete")
        return built

    def bind_top(self, built, linked, image):
        self._live()
        require(self._binding_active and not self.binding_order,
                "Original-prefix binding must occur once inside the outer binder")
        self._state(self.chain[0], built)
        current_args, current_kwargs = (built, linked, image), {}
        result = None
        for index, name in enumerate(self.chain):
            self.require_qualified(name, current_args[0])
            self.binding_order.append(name)
            plan = self.units.plans[name, "linked_binding"]
            if plan["kind"] == "terminal":
                require(index == len(self.chain) - 1, "Binding terminated before the final node")
                result = self._stage(name, "linked_binding", "terminal", *current_args, **current_kwargs)
                self._state(name, current_args[0])
                self.binding_completion.append(name)
                current_args, current_kwargs = (), {}
                break
            packet = self._stage(name, "linked_binding", "prefix", *current_args, **current_kwargs)
            self._save_packet(name, "linked_binding", packet)
            require(packet["child"] == self.chain[index + 1], "Binding child owner differs")
            self.require_qualified(packet["child"], packet["args"][0])
            current_args, current_kwargs = packet["args"], packet["kwargs"]
            del packet
        for name in reversed(self.chain[:-1]):
            packet = self._restore_packet(name, "linked_binding")
            child = packet["child"]
            require(self.binding_completion[-1] == child,
                    "Parent binding resumed without the exact completed child")
            result = self._stage(name, "linked_binding", "suffix",
                **packet["state"], _v2_child_result=result)
            self._state(name, packet["state"]["built"])
            self.binding_completion.append(name)
            del packet
        require(self.binding_order == list(self.chain) and
                self.binding_completion == list(reversed(self.chain)),
                "Complete two-image binding execution inventory differs")
        return result

    def read_inputs(self, *args):
        self._live()
        return self.units.functions[author.OUTER, "read_inputs"](*args, _v2=self)

    def linked_binding(self, *args):
        self._live()
        require(self.qualified and not self._binding_active and not self.binding_order,
                "Outer binding phase is not fresh and qualified")
        self._binding_active = True
        previous = self.epoch.phase
        self.epoch.phase = "BIND"
        try:
            return self.units.functions[author.OUTER, "linked_binding"](*args, _v2=self)
        finally:
            self.epoch.phase = previous
            self._binding_active = False

    def finish(self):
        self._live()
        require(self.qualified and not self._binding_active and self._active_stage is None and
                self.verification_order == list(reversed(self.chain)) and
                self.binding_order == list(self.chain) and
                self.binding_completion == list(reversed(self.chain)),
                "Complete verification and binding did not finish")
        return dict(provenance_nodes=len(self.nodes),
            verification_completion_order=list(self.verification_order),
            binding_entry_order=list(self.binding_order),
            binding_completion_order=list(self.binding_completion),
            original_predecessor_reader_calls=self.predecessor_reader_calls,
            continuation_snapshots=len(self.packet_rows),
            suspended_python_frames_retained=0,
            decoded_native_reports_retained_in_registry=0,
            complete_provenance_bodies_executed_once=True,
            complete_binding_suffixes_executed_once=True,
            relocated_self_verification_guards=len(self.chain),
            cross_invocation_verification_results_reused=False)

    def close(self):
        self.closed = True
        self.qualified = False
        self.nodes.clear()
        self.packet_rows.clear()
        self._active_stage = None


def verify_image(report_path, *, root=ROOT):
    """Experimental entry point; no caller can inject verifier functions or a prior PASS."""
    root = Path(root).resolve()
    contract = author.check(root)
    old_path = list(sys.path)
    old_temp = tempfile.tempdir
    units = None
    invocation = None
    try:
        sys.path[:0] = [str(root / "tests"), str(root / "tools")]
        units = SourceUnits(root, contract).prepare()
        with tempfile.TemporaryDirectory(prefix="hepta-provenance-v2-") as scratch:
            # This affects only this scoped verifier call. No original source,
            # report, object, tool or saved evidence path becomes writable.
            epoch = ReadEpoch(scratch)
            tempfile.tempdir = str(epoch.derived_directory)
            for path, raw in units.source_bytes.items():
                epoch.seed(path, raw)
            for path in (Path(__file__).resolve(), Path(author.__file__).resolve(),
                         Path(spool.__file__).resolve(), root / author.CONTRACT):
                epoch.seed(path, path.read_bytes())
            invocation = Invocation(units, epoch)
            with epoch:
                path = Path(report_path).resolve()
                raw = path.read_bytes()
                outer = units.modules[author.OUTER]
                report = outer.link.selection_owner._read_json(raw)
                result = units.functions[author.OUTER, "verify"](report, _v2=invocation)
                require(result is report, "Outer image verifier returned another document")
                nodes = invocation.finish()
                # Keep all original outer text, metadata, observer, physical,
                # two-image and stack/control checks in their original order.
                require(path.read_bytes() == raw, "Saved image report changed")
                reads = epoch.finish()
            return dict(
                schema=SCHEMA, status="CHECKED_NOT_PROMOTED",
                report=dict(path=str(path), bytes=len(raw), sha256=digest(raw)),
                source_contract_sha256=digest(author.canonical(contract)),
                node_execution=nodes, input_readback=reads,
                private_original_namespaces=True,
                historical_modules_monkeypatched=False,
                historical_reports_modified=False,
                unchanged_public_original101_verifier_invoked=False,
                strict_original_differential_qualified=False,
                default_runtime_integrated=False, guest_executions=0,
                native_calls=0, full_linux_acceptance="HOLD",
            )
    finally:
        if invocation is not None:
            invocation.close()
        if units is not None:
            units.close()
        tempfile.tempdir = old_temp
        sys.path[:] = old_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-check", action="store_true")
    parser.add_argument("--experimental-verify-image", type=Path)
    args = parser.parse_args()
    require(args.source_check != bool(args.experimental_verify_image), "Choose exactly one operation")
    if args.source_check:
        contract = author.check()
        result = dict(status="SOURCE_BOUND", source_units=len(contract["units"]),
                      provenance_nodes=len(author.CHAIN), full_image_differential_qualified=False)
    else:
        result = verify_image(args.experimental_verify_image)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
