#!/usr/bin/env python3
"""Independent saved-byte review of one bitmap-weight run; no subject process is created."""
import ast
import base64
import gzip
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OLD_ROOT = "/tmp/heptakernel-8180-bitmap-weight-native-01"
MAX_ALL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
FIXED = {
    "archive.b64": (1001825, "fb7a56279190edad316d53b979969efd78ab913c9a059876b95af998fd095143", "ab22b50c443189d6abc820d12596372aeccc6d0b"),
    "custody.json": (32092, "1fdb92b1c0f2e3cf3d6cdb100d344559c76ab8df550d36d143bf2d2571d3c5b3", "c2f069d4a8c14970b987f49df3537c0a38282ea0"),
    "report.json": (61237, "7c081d0bf4104692d8665e97d86917015d0e7595b85bfad428d28befb80a3839", "5fed83e91bdc9651e2bb2d967307665aea81075b"),
    "configuration.json": (14002, "bfc77c6679eb40a34963d9198efb1a1465c1c45345eda7a9ac4272278911ed5c", "74422efbb6b2d45276e864dd8534101eb16c3bd2"),
    "execution.json": (1096617, "da8b34ac9b97553d16a2560499357f4d5aa7b24c01557c1024903bad28847191", "36c50e950687f57e97649e731a96b03afdaf2762"),
    "manifest.json": (53778, "53e45100daf7c0cb77e1ba424b692f9b585536b72f5abf8d5d8a88259b72b425", "4d932189c03b9a178aef572ebcd895ea588ef75c"),
    "ready.json": (53113, "fdd8344ebe8c4eec03d03623361310b610ef024edaedb17af1c39b9dabf14e80", "2f50977d751e7b303489490141b51da25923fa13"),
}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def same(raw, expected, label):
    got = identity(raw)
    need(got == {key: expected[key] for key in got}, "identity: " + label)
    return got

def selected(raw, functions, assignments=()):
    """Select only fixed pure data definitions. No imports, main or process functions are admitted."""
    tree = ast.parse(raw)
    chosen = []
    found_functions, found_assignments = set(), set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in functions:
            need(node.name not in found_functions, "duplicate pure definition")
            chosen.append(node)
            found_functions.add(node.name)
        elif isinstance(node, ast.Assign):
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
            if any(name in assignments for name in names):
                need(len(names) == 1 and names[0] not in found_assignments, "exact pure assignment")
                chosen.append(node)
                found_assignments.add(names[0])
    need(found_functions == set(functions) and found_assignments == set(assignments), "whole selected set")
    namespace = {"struct": struct, "hashlib": hashlib, "re": re}
    exec(compile(ast.Module(body=chosen, type_ignores=[]), "<fixed-pure-byte-readers>", "exec"), namespace)
    return namespace

def safe_elf(raw, elf):
    need(len(raw) >= 64, "whole ELF header")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    need(h[0] == b"\x7fELF\x02\x01\x01" + bytes(9) and h[2:4] == (62, 1), "ELF64 identity")
    need(h[8] == 64 and h[11] == 64 and h[12] > 0 and h[13] < h[12], "section geometry")
    need(h[6] <= len(raw) and h[12] * 64 <= len(raw) - h[6], "whole section table")
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, h[6] + i * 64) for i in range(h[12])]
    strings = rows[h[13]]
    need(strings[1] == 3 and strings[4] + strings[5] <= len(raw), "section names")
    names_raw = raw[strings[4]:strings[4] + strings[5]]
    names = set()
    for row in rows:
        need(row[0] < len(names_raw) and b"\0" in names_raw[row[0]:], "section name boundary")
        name = names_raw[row[0]:].split(b"\0", 1)[0].decode("ascii")
        need(name not in names, "unique section name")
        names.add(name)
        if row[1] != 8:
            need(row[4] <= len(raw) and row[5] <= len(raw) - row[4], "file-backed section extent")
        if row[1] == 2:
            need(row[9] == 24 and row[5] % 24 == 0 and row[6] < len(rows), "symbol table extent")
            st = rows[row[6]]
            need(st[1] == 3 and st[4] + st[5] <= len(raw), "symbol strings")
            symstrings = raw[st[4]:st[4] + st[5]]
            for at in range(row[4], row[4] + row[5], 24):
                off = struct.unpack_from("<I", raw, at)[0]
                need(off < len(symstrings) and b"\0" in symstrings[off:], "symbol name boundary")
    return elf(raw)

def authored(abi):
    types = {"u64": 1, "u32": 3, "readbuf": 6, "mutbuf": 7}
    groups = {}
    for kind in ("exports", "imports"):
        groups[kind] = {row["name"]: {
            "parameters": [types[x] for x in row["parameters"]],
            "result": types[row["result"]], "effects": row["effect_bits"],
            "call_sites": 0 if kind == "exports" else row["calls"]}
            for row in abi[kind]}
    metadata = {**groups, "source_export_order": list(groups["exports"]),
        "source_import_order": list(groups["imports"]), "contract": 1, "magic": "HIALVW01",
        "section": ".hia.abi", "records": len(groups["exports"]) + len(groups["imports"]),
        "external_calls": sum(x["call_sites"] for x in groups["imports"].values())}
    metadata["expected_metadata_bytes"] = 32 + 320 * metadata["records"]
    config = {k: metadata[k] for k in ("contract", "magic", "section", "records", "external_calls")}
    config.update(exports=len(groups["exports"]), source_profile="hepta.hia.program.link-views.v1")
    return metadata, config

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and __debug__,
         "isolated ordinary data reader")
    supplied = {}
    for name, expected in FIXED.items():
        path = ROOT / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE, "regular supplied input")
        raw = path.read_bytes()
        need(tuple(identity(raw)[k] for k in ("bytes", "sha256", "git_blob")) == expected, "fixed input " + name)
        supplied[name] = raw
    receipt = json.loads(supplied["custody.json"])
    report = json.loads(supplied["report.json"])
    config = json.loads(supplied["configuration.json"])
    execution = json.loads(supplied["execution.json"])
    package = json.loads(supplied["manifest.json"])
    ready = json.loads(supplied["ready.json"])
    b64 = supplied["archive.b64"]
    need(b64.endswith(b"\n") and b"\n" not in b64[:-1], "canonical base64 line")
    packed = base64.b64decode(b64[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == b64, "canonical base64")
    same(packed, receipt["archive"], "whole original gzip")
    need(packed[:8] == b"\x1f\x8b\x08\x00" + bytes(4), "zero-time single gzip")
    z = zlib.decompressobj(31)
    tar_raw = z.decompress(packed, MAX_FILE + 1)
    tar_raw += z.flush()
    need(z.eof and not z.unused_data and not z.unconsumed_tail and len(tar_raw) <= MAX_FILE, "one whole gzip CRC")
    same(tar_raw, receipt["uncompressed_TAR"], "complete original USTAR")
    files, modes, archive_rows = {}, {}, []
    used = 0
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
        for member in tf.getmembers():
            path = member.name
            need(member.isfile() and not member.issym() and not member.islnk(), "regular archive member")
            need(path and not path.startswith("/") and ".." not in path.split("/") and "\\" not in path,
                 "safe inert member")
            need(path not in files and path in receipt["members"], "unique exact member")
            need(member.size <= MAX_FILE, "member cap")
            raw = tf.extractfile(member).read()
            want = receipt["members"][path]
            same(raw, want, path)
            need(member.mode == want["mode"], "original member mode")
            files[path], modes[path] = raw, member.mode
            archive_rows.append({"path": path, "mode": member.mode, **identity(raw)})
            used = max(used, member.offset_data + ((member.size + 511) // 512) * 512)
    need(len(files) == 113 == len(receipt["members"]), "all113 originals")
    need(tar_raw[used:] == bytes(len(tar_raw) - used) and len(tar_raw) - used >= 1024, "complete zero TAR terminator")
    need(sum(len(x) for x in files.values()) == 4970015, "whole payload")
    need(files["output/report.json"] == supplied["report.json"] and
         files["output/control/configuration.json"] == supplied["configuration.json"], "original report/config copies")
    need(report["schema"] == "heptakernel.linux-bitmap-weight-native-observation.v1" and
         report["status"] == "LINUX_BITMAP_WEIGHT_GUARDED_8488_PASS", "actual report status")
    need(identity(files["checkout/tools/observe_linux_bitmap_weight_native.py.in"])["git_blob"] ==
         "e0beab3592a264e01b61c4318232dabfc0841d93", "unchanged observer")
    need(files["output/control/coordinator.py"] == files["checkout/tools/observe_linux_bitmap_weight_native.py.in"],
         "complete observer copy")
    fixed_pairs = []
    for role, row in config["inputs"].items():
        original = "checkout/" + row["path"]
        saved = "output/" + row["saved_path"]
        need(files[original] == files[saved], "whole source copy " + role)
        same(files[original], row, role)
        fixed_pairs.append({"role": role, "original": original, "saved": saved, **identity(files[original])})
    need(len(fixed_pairs) == 30, "all30 fixed pairs")
    need(files["original-compiler"] == files["output/compile/original-compiler"], "original compiler duplicate")
    same(files["original-compiler"], config["compiler"], "full original58c")
    need(modes["output/compile/original-compiler"] == modes["output/native/guarded"] == 0o500 and
         all(mode == 0o600 for name, mode in modes.items()
             if name not in ("output/compile/original-compiler", "output/native/guarded")), "all original modes")
    inputs = report["inputs"]
    need(len(inputs) == 40 and report["all_inputs_and_measured_tools_reread"] is True, "full input ledger")
    external = {row["path"]: row for row in receipt["actual_external_tools"]}
    need(len(external) == 6, "six measured tool identities")
    for name, row in inputs.items():
        if name.startswith(OLD_ROOT + "/"):
            path = name[len(OLD_ROOT) + 1:]
            same(files[path], row, "input ledger " + path)
            need(modes[path] == row["mode"], "input ledger mode")
        else:
            need(name in external and {k: row[k] for k in ("bytes", "sha256", "git_blob", "mode")} ==
                 {k: external[name][k] for k in ("bytes", "sha256", "git_blob", "mode")}, "external receipt")
    for role, row in config["measured_tools"].items():
        seen = report["environment"]["tools"][role]
        need(seen["path"] == row["path"] and
             all(seen[k] == row[k] for k in ("bytes", "sha256", "git_blob")), "fixed measured tool " + role)
    need(report["environment"]["uid"] == report["environment"]["gid"] == 1000, "actual UID/GID")
    need(json.loads(files["output/environment.json"]) == report["environment"], "complete environment copy")
    command_labels = ["gcc-version", "weight-provider-compile-1", "weight-provider-compile-2",
                      "weight-public-compile-1", "weight-public-compile-2", "gcc-build", "native-guarded"]
    commands = report["commands"]
    need([x["label"] for x in commands] == command_labels, "exact seven once-only commands")
    for row in commands:
        label = row["label"]
        need(row["started"] is True and row["exit_code"] == 0 and
             0 <= row["seconds"] < row["timeout_seconds"], "command terminal " + label)
        need(json.loads(files["output/commands/" + label + "-result.json"]) == row, "complete command result")
        start = json.loads(files["output/commands/" + label + "-start.json"])
        directory = "compile" if label.startswith("weight-") else "streams"
        stdout = files["output/" + directory + "/" + label + ".stdout"]
        stderr = files["output/" + directory + "/" + label + ".stderr"]
        same(stdout, row["stdout"], "whole stdout " + label)
        same(stderr, row["stderr"], "whole stderr " + label)
        need(stderr == b"", "empty original stderr")
        need(start["label"] == label and start["timeout_seconds"] == row["timeout_seconds"], "paired command start")
        if label.startswith("weight-"):
            name = label.split("-")[1]
            need(row["argv"] == [OLD_ROOT + "/output/compile/original-compiler"] and
                 row["cwd"] == OLD_ROOT + "/output/compile" and
                 row["environment"] == {"LC_ALL": "C", "PATH": ""} and row["timeout_seconds"] == 120,
                 "unchanged original compiler invocation")
            same(files["output/source/" + name + ".hepta"], row["stdin"], "whole original compiler stdin")
            need(start["compiler"] == config["compiler"] and start["stdin"] == row["stdin"] and
                 start["original_helper"] == "9db079c9cea596c818119c425f3d9ce5ee15a585" and
                 start["output_file_soft_limit"] == 1048576 and start["output_file_hard_limit"] == MAX_FILE,
                 "original compiler limits/helper")
        else:
            need(start["argv"] == row["argv"] and start["cwd"] == row["cwd"] and
                 start["environment"] == row["environment"] and row["owned_group_absent"] is True,
                 "ordinary command custody")
            need(row["environment"] == {"LC_ALL": "C", "PATH": "/usr/bin:/bin",
                 "TMPDIR": OLD_ROOT + "/output/native/tmp"} and row["cwd"] == OLD_ROOT + "/output/native",
                 "native build environment")
    need(commands[0]["argv"] == [config["measured_tools"]["gcc"]["path"], "-dumpfullversion"] and
         files["output/streams/gcc-version.stdout"] == b"14.2.0\n" and report["GCC_version"] == "14.2.0",
         "actual GCC14 query")
    gcc_args = [config["measured_tools"]["gcc"]["path"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv", "-fno-pie", "-no-pie",
                "-Wl,-z,noexecstack", "-save-temps=obj", "-I", OLD_ROOT + "/output/source/reference/include",
                "-I", OLD_ROOT + "/output/source/reference/linux/include", OLD_ROOT + "/output/source/guarded.c",
                OLD_ROOT + "/output/compile/provider.o", OLD_ROOT + "/output/compile/public.o",
                "-o", OLD_ROOT + "/output/native/guarded"]
    need(commands[5]["argv"] == gcc_args and commands[5]["timeout_seconds"] == 120 and
         commands[6]["argv"] == [OLD_ROOT + "/output/native/guarded", OLD_ROOT + "/output/source/fixture.bin"]
         and commands[6]["timeout_seconds"] == 60, "exact GCC/native invocation")
    need((report["actual_HIA_compiler_calls"], report["actual_GCC_builds"], report["actual_native_runs"]) == (4, 1, 1),
         "recount original commands")
    for name in ("provider", "public"):
        obj = files["output/compile/" + name + ".o"]
        need(obj == files["output/compile/weight-" + name + "-compile-1.stdout"] ==
             files["output/compile/weight-" + name + "-compile-2.stdout"], "complete two compile equality")
        same(obj, report["objects"][name], name + " original object")
    frame = selected(files["output/helpers/original-frame.py"],
        {"need", "identity", "canonical_object", "source_signatures"},
        {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"})
    elf = selected(files["output/helpers/original-elf.py"], {"elf"})["elf"]
    graph = selected(files["output/helpers/weight-graph.py"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"})
    baseline = selected(files["output/helpers/original-graph-baseline.py"],
        {"need", "identity", "metadata", "object_record", "signature"}, {"PROFILE"})
    relation = json.loads(files["output/helpers/weight-graph-source-relation.json"])
    need(len(relation["patches"]) == 1, "one exact reader specialization")
    p = relation["patches"][0]
    candidate = files["output/helpers/weight-graph.py"].decode()
    need(candidate.count(p["after"]) == 1 and
         candidate.replace(p["after"], p["before"]).encode() == files["output/helpers/original-graph-baseline.py"],
         "complete original reader inverse")
    object_rows = []
    decoded = {}
    for name in ("provider", "public"):
        raw = files["output/compile/" + name + ".o"]
        obj = safe_elf(raw, elf)
        decoded[name] = obj
        abi = json.loads(files["output/source/" + name + "-abi.json"])
        metadata, shape = authored(abi)
        canonical = frame["canonical_object"](raw, metadata, shape)
        need(canonical == report["canonical_objects"][name], "original canonical layout recheck")
        source_abi = {"source_sha256": identity(files["output/source/" + name + ".hepta"])["sha256"],
                      "metadata": metadata, "source_counts": abi["static_counts"]}
        signatures = frame["source_signatures"](files["output/source/" + name + ".hepta"], source_abi, shape)
        need(json.loads(json.dumps(signatures)) == report["source_signatures"][name], "original source signature recheck")
        wanted_meta = bytes.fromhex(files["output/source/" + name + "-metadata.hex"].decode())
        need(obj["sections"][".hia.abi"]["data"] == wanted_meta, "complete independently authored metadata")
        row = graph["object_record"](raw, elf, name, "newly double-compiled by original58c", name + ".o")
        need(row == report["typed_link"]["objects"][len(object_rows)], "whole typed object record")
        object_rows.append(row)
    need(sum(len(x["metadata"]["exports"]) for x in object_rows) == 2 and
         sum(len(x["metadata"]["imports"]) for x in object_rows) == 1 and
         sum(len(x["metadata"]["relocations"]) for x in object_rows) == 1, "2/1/1 exact graph")
    binding = report["typed_link"]["bindings"]
    need(len(binding) == 1 and binding[0]["caller"] == "public" and binding[0]["provider"] == "provider" and
         binding[0]["name"] == "__bitmap_weight", "one typed edge")
    decl = object_rows[1]["metadata"]["imports"]["__bitmap_weight"]
    exported = object_rows[0]["metadata"]["exports"]["__bitmap_weight"]
    need(binding[0]["declaration"] == decl and binding[0]["exported"] == exported and
         binding[0]["sites"] == object_rows[1]["metadata"]["relocations"] and
         graph["signature"](decl) == graph["signature"](exported) == ([6, 3], 3, 10) and
         decl["contract"] == exported["contract"] == 1, "whole logical ABI edge")
    negative = report["metadata_negative_controls"]
    need(json.loads(files["output/metadata-negative-controls.json"]) == negative and
         negative["positive_objects"] == 2 and negative["rejected"] == 32 and
         negative["modified_objects_linked_or_executed"] == 0, "original metadata result")
    negative_rows = []
    changes = [
        ("arity-one", 16, 1, "bitmap-weight exact record type/effect/contract"),
        ("arity-three", 16, 3, "bitmap-weight exact record type/effect/contract"),
        ("mutable-buffer", 40, 7, "bitmap-weight exact record type/effect/contract"),
        ("u64-count", 48, 1, "bitmap-weight exact record type/effect/contract"),
        ("buffer-count", 48, 6, "bitmap-weight exact record type/effect/contract"),
        ("u64-result", 24, 1, "bitmap-weight exact record type/effect/contract"),
        ("write-effect", 32, 14, "bitmap-weight exact record type/effect/contract"),
        ("wrong-contract", 312, 0, "record header"),
        ("unused-parameter", 56, 1, "bitmap-weight exact record type/effect/contract")]
    for name in ("provider", "public"):
        raw = files["output/compile/" + name + ".o"]
        try:
            baseline["object_record"](raw, elf, name, "data", name + ".o")
        except ValueError as err:
            need(str(err) == "record type/effect", "original u32 rejection gate")
        else:
            raise ValueError("old reader accepted u32")
        negative_rows.append({"case": name + "-original-reader-u32", "status": "REJECTED",
                              "object": identity(raw), "error": "record type/effect", "mutated": False})
        section = decoded[name]["sections"][".hia.abi"]
        count = struct.unpack_from("<Q", section["data"], 16)[0]
        need(count == (1 if name == "provider" else 2), "complete actual metadata records")
        for index in range(count):
            record = section["offset"] + 32 + 320 * index
            kind = struct.unpack_from("<Q", raw, record)[0]
            cc = changes + [("wrong-CALL-count", 304, 0 if kind == 1 else 1,
                            "import CALL count" if kind == 1 else "export extent")]
            for label, offset, value, message in cc:
                at = record + offset
                old = struct.unpack_from("<Q", raw, at)[0]
                need(old != value, "changed metadata word")
                mutated = raw[:at] + struct.pack("<Q", value) + raw[at + 8:]
                try:
                    graph["object_record"](mutated, elf, name, "data-only mutation", name + ".o")
                except ValueError as err:
                    need(str(err) == message, "exact mutation rejection")
                else:
                    raise ValueError("mutated metadata accepted")
                negative_rows.append({"case": name + "-record-" + str(index) + "-" + label, "status": "REJECTED",
                    "object": identity(raw), "changed": identity(mutated), "absolute_offset": at,
                    "original_u64": old, "replacement_u64": value, "error": message, "mutated": True})
    need(negative_rows == negative["rejections"], "all32 saved byte controls independently reproduced")
    native = files["output/native/guarded"]
    image = safe_elf(native, elf)
    eh = struct.unpack_from("<16sHHIQQQIHHHHHH", native)
    need(eh[1] == 2 and eh[9] == 56 and eh[5] + eh[10] * 56 <= len(native), "native executable program table")
    programs = [struct.unpack_from("<IIQQQQQQ", native, eh[5] + i * 56) for i in range(eh[10])]
    stacks = [p for p in programs if p[0] == 0x6474e551]
    need(len(stacks) == 1 and not stacks[0][1] & 1, "nonexecuting GNU stack")
    native_text = image["sections"][".text"]
    loaded = [p for p in programs if p[0] == 1 and p[1] & 1 and
              p[3] <= native_text["address"] and
              native_text["address"] + native_text["size"] <= p[3] + p[5]]
    need(len(loaded) == 1, "unique executable text segment")
    segment = loaded[0]
    need(segment[5] <= segment[6] and segment[2] + segment[5] <= len(native), "whole native load segment")
    need(native_text["offset"] == segment[2] + native_text["address"] - segment[3] and
         native[native_text["offset"]:native_text["offset"] + native_text["size"]] == native_text["data"],
         "whole loaded text/file mapping")
    linked = []
    ranges = []
    joined_metadata = bytearray()
    for name in ("provider", "public"):
        obj = decoded[name]
        exports = object_rows[0 if name == "provider" else 1]["exports"]
        export_name, symbol = next(iter(exports.items()))
        base = image["symbols"][export_name]["value"] - symbol["value"]
        need(image["symbols"][export_name]["size"] == symbol["size"], "whole public wrapper span")
        patched = bytearray(obj["sections"][".text"]["data"])
        changes = []
        rel = obj["sections"][".rela.text"]["data"]
        for offset in range(0, len(rel), 24):
            site, info, addend = struct.unpack_from("<QQq", rel, offset)
            target_name = obj["records"][info >> 32]["name"]
            need(info & 0xffffffff == 4 and addend == -4 and
                 1 <= site <= len(patched) - 4 and patched[site - 1] == 0xe8 and
                 patched[site:site + 4] == bytes(4), "whole declared CALL operand")
            target = image["symbols"][target_name]["value"]
            displacement = target + addend - (base + site)
            need(-(1 << 31) <= displacement < (1 << 31), "rel32 bound")
            struct.pack_into("<i", patched, site, displacement)
            changes.append({"offset": site, "symbol": target_name, "target": target,
                            "displacement": displacement, "addend": addend})
        pos = base - native_text["address"]
        need(0 <= pos and pos + len(patched) <= len(native_text["data"]) and
             native_text["data"][pos:pos + len(patched)] == patched, "entire relocated original text")
        ranges.append((base, base + len(patched)))
        joined_metadata.extend(obj["sections"][".hia.abi"]["data"])
        linked.append({"label": name, "original": identity(files["output/compile/" + name + ".o"]),
                       "relocations": changes, "text_base": base, "whole_bytes_checked": True,
                       "whole_relocated_text": identity(bytes(patched))})
    need(ranges[0][1] <= ranges[1][0], "disjoint native object texts")
    need(image["sections"][".hia.abi"]["data"] == joined_metadata and len(joined_metadata) == 1024,
         "all1024 exact linked metadata")
    physical = report["physical_link"]
    need(physical["bindings"] == linked and physical["native_image"] == identity(native) and
         physical["whole_metadata"] == identity(joined_metadata) and physical["nonexecutable_stack"] is True,
         "complete saved physical binding")
    for path, key in (("output/typed-link.json", "typed_link"),
                      ("output/physical-link.json", "physical_link"),
                      ("output/canonical-objects.json", "canonical_objects"),
                      ("output/fixture-data-review.json", "fixture_data_review")):
        need(json.loads(files[path]) == report[key], "whole retained JSON " + key)
    fixture = files["output/source/fixture.bin"]
    plan = json.loads(files["output/source/fixture-plan.json"])
    need(fixture[:8] == b"BWGT01\0\0" and struct.unpack_from("<II", fixture, 8) == (1414, 8200), "finite fixture")
    same(fixture, plan["fixture"], "complete fixed fixture")
    sizes = list(range(193)) + [255, 256, 257, 4095, 4096, 4097, 65535, 65536, 65537]
    patterns = ["zero", "full", "first", "last", "alternating", "sparse", "padding"]
    expected = ["BITMAP_WEIGHT_GUARDED_V1"]
    values = []
    offset = 16
    for i, wanted in enumerate(plan["rows"]):
        row, nbits, extent, answer = struct.unpack_from("<IIII", fixture, offset)
        offset += 16
        need(row == i and (nbits, wanted["pattern"]) == (sizes[i // 7], patterns[i % 7]), "complete recipe coverage")
        need((nbits, extent, answer) == (wanted["nbits"], wanted["extent"], wanted["expected"]) and
             extent == 8 * ((nbits + 63) // 64), "literal row")
        data = fixture[offset:offset + extent]
        offset += extent
        need(len(data) == extent, "complete payload")
        same(data, wanted["payload"], "literal payload")
        n = int.from_bytes(data, "little")
        mask = (1 << nbits) - 1
        full = (1 << (extent * 8)) - 1
        pattern = wanted["pattern"]
        if pattern == "zero": intended = 0
        elif pattern == "full": intended = full
        elif pattern == "first": intended = int(nbits > 0)
        elif pattern == "last": intended = (1 << (nbits - 1)) if nbits else 0
        elif pattern == "alternating": intended = int.from_bytes(bytes(0x55 if j % 2 == 0 else 0xaa for j in range(extent)), "little")
        elif pattern == "sparse": intended = sum(1 << j for j in range(nbits) if j % 61 == 0 or j % 97 == 0)
        elif pattern == "padding": intended = full ^ mask
        else: raise ValueError("fixed pattern")
        need(n == intended, "whole independently reconstructed payload")
        actual = (n & mask).bit_count()
        bit_total = sum((data[j // 8] >> (j % 8)) & 1 for j in range(nbits))
        need(actual == answer == bit_total and actual <= nbits, "independent exact valid-bit count")
        fnv = 14695981039346656037
        for byte in data:
            fnv = ((fnv ^ byte) * 1099511628211) & ((1 << 64) - 1)
        fnv = format(fnv, "016x")
        need(fnv == wanted["fnv1a64"], "complete before/after payload fingerprint")
        values.append({"row": i, "nbits": nbits, "extent": extent, "pattern": pattern, "valid_bits": actual,
                       "payload": identity(data), "fnv1a64": fnv})
        for placement in range(3):
            for function in range(2):
                expected.append(f"ROW,{i},{placement},{function},{nbits},{extent},{actual},{actual},{fnv}")
    need(len(values) == 1414 and offset == len(fixture), "all fixture rows and EOF")
    for pointer in range(2):
        for function in range(2):
            expected.append(f"ZERO,{pointer},{function},0")
    expected.append("DONE,1414,3,2,4,8488")
    expected_raw = ("\n".join(expected) + "\n").encode()
    need(expected_raw == files["output/source/expected-native-stdout.txt"] ==
         files["output/streams/native-guarded.stdout"], "all8488 original native entries and all stdout bytes")
    need(report["actual_native_entries"] == report["completed_native_entries"] == 8488 and
         report["expected_native_stdout"] == identity(expected_raw), "original transcript identities")
    need(len(report["native"]) == 1 and report["native"][0]["native_entries"] == 8488 and
         report["native"][0]["direct_provider_entries"] == report["native"][0]["public_entries"] == 4244 and
         report["native"][0]["additional_internal_provider_entries"] == 4244, "separate top-level and internal calls")
    positive = { (row["nbits"], row["pattern"]): row for row in values }
    numerical = [("unmasked_last_word", 1, "full", 64), ("omit_full_prefix", 65, "full", 1),
                 ("ignore_high_half", 33, "last", 0), ("truncate_counter_to_u16", 65536, "full", 0)]
    for recorded, (name, bits, pattern, wrong) in zip(report["fixture_data_review"]["negative_numerical_controls"], numerical):
        row = positive[bits, pattern]
        need(recorded == {"name": name, "row": row["row"], "correct": row["valid_bits"],
                          "mutated": wrong, "rejected": True} and wrong != row["valid_bits"], "numerical negative witness")
    observer = json.loads(files["execution/observer-result.json"])
    observer_start = json.loads(files["execution/observer-start.json"])
    execution_plan = json.loads(files["execution/plan.json"])
    need(observer == receipt["observer"] == execution["original_child"] and observer["exit_code"] == 0 and
         observer["started"] is True and observer["owned_group_absent"] is True and observer["error"] is None,
         "original observer terminal")
    need(observer_start["argv"] == execution_plan["command"] and observer_start["timeout_seconds"] == 660 and
         observer_start["automatic_retry"] is False and observer_start["observed_in_memory_before_start"] is True and
         observer_start["persisted_after_terminal"] is True, "accurate deferred start receipt")
    for stream in ("stdout", "stderr"):
        same(files["execution/observer." + stream], observer[stream], "observer " + stream)
    need(files["execution/observer.stderr"] == b"", "whole observer stderr")
    terminal = json.loads(files["execution/observer.stdout"].decode().removeprefix("BITMAP_WEIGHT_RESULT "))
    need(terminal["status"] == report["status"] and terminal["actual_native_entries"] == 8488 and
         terminal["actual_HIA_compiler_calls"] == 4 and terminal["actual_native_runs"] == 1, "observer summary")
    need(execution["session_id"] == 78965 and execution["status"] == "COMPLETED_ONCE_EXIT_ZERO" and
         execution["terminal_tool_response"]["exit_code"] == 0 and execution["post_reset_subject_invocations"] == 0,
         "original session terminal and no replay")
    need(execution["pre_reset_complete_low_level_responses_available"] is False, "honest reset limitation")
    part_map = {0: execution["first_archive_chunk_recovery"]["output"].strip()}
    remaining = execution["remaining_original_session_responses"]
    for response in remaining:
        for line in response.get("output", "").splitlines():
            if line.startswith("BITMAP_WEIGHT_ARCHIVE_PART "):
                _, index, content = line.split(" ", 2)
                need(int(index) not in part_map, "unique saved transport part")
                part_map[int(index)] = content
    need(sorted(part_map) == list(range(execution["archive_chunks"])) and
         "".join(part_map[i] for i in sorted(part_map)).encode() + b"\n" == b64,
         "complete92 session archive chunks")
    external_bytes = sum(x["bytes"] for x in external.values())
    payload_bytes = sum(len(x) for x in files.values())
    execution_bytes = sum(len(raw) for path, raw in files.items() if path.startswith("execution/"))
    before_report = payload_bytes - execution_bytes - len(files["output/report.json"]) + external_bytes
    need(before_report == report["budget_before_report"]["physical_bytes"] == 50102633, "exact before-report budget")
    before_custody = payload_bytes + len(packed) + external_bytes
    need(before_custody == receipt["budget_before_receipt"]["physical_bytes"] == 50943902, "exact custody budget")
    final_bytes = before_custody + len(supplied["custody.json"])
    need(final_bytes == 50975994 and final_bytes < MAX_ALL and
         all(len(raw) <= MAX_FILE for raw in files.values()) and
         all(row["bytes"] <= MAX_FILE for row in external.values()), "whole121 file budget")
    need(receipt["budget_before_receipt"]["physical_files"] == 120 and
         receipt["budget_before_receipt"]["maximum"] == MAX_ALL and
         report["budget_before_report"]["physical_files"] == 112, "unchanged physical counts/cap")
    prefix = "validation/linux-bitmap-weight-native-8180/original/"
    pmap = {row["path"]: row for row in package["files"]}
    need(len(pmap) == 124 and len(ready["entries"]) == 125 and
         sum(x["bytes"] for x in package["files"]) == package["material_bytes"], "complete published package shape")
    for path, raw in files.items():
        row = pmap[prefix + path]
        same(raw, row, "published original " + path)
        need(row["original_mode"] == modes[path] and row["mode"] == "100644" and row["type"] == "blob",
             "Git transport versus original mode")
    need(all(row["sha"] == row["git_blob"] for row in package["files"]), "Git object ids")
    need(report["automatic_retry"] is False and report["original_bootstrap_replayed"] is False and
         report["kernel_or_guest_activation"] is False and report["system_library_complete_custody"] is False,
         "scope boundaries")
    result = {
        "schema": "heptakernel.linux-bitmap-weight-independent-saved-byte-observations.v1",
        "status": "SAVED_ORIGINAL_BYTES_PASS",
        "original_report": identity(supplied["report.json"]),
        "original_custody": identity(supplied["custody.json"]),
        "original_execution": identity(supplied["execution.json"]),
        "archive": identity(packed), "whole_TAR": identity(tar_raw), "canonical_base64": identity(b64),
        "original_member_count": 113, "original_payload_bytes": payload_bytes, "members": archive_rows,
        "complete_source_pairs": fixed_pairs, "original_inputs_checked": 34,
        "external_tool_identity_receipts_consistent": 6, "external_tool_binaries_newly_read": 0,
        "original_commands": commands, "original_command_count": 7, "original_compiler_calls": 4,
        "GCC_version_queries": 1, "GCC_builds": 1, "native_invocations": 1,
        "objects": report["objects"], "canonical_objects": report["canonical_objects"],
        "typed_graph": report["typed_link"], "metadata_controls_recomputed": negative_rows,
        "physical_bindings_recomputed": linked, "whole_metadata": identity(joined_metadata),
        "native_image": identity(native), "complete_native_stdout": identity(expected_raw),
        "fixture_rows_recomputed": values, "finite_valid_bits_recomputed": sum(x["nbits"] for x in values),
        "native_top_level_entries": 8488, "direct_provider_entries": 4244, "public_entries": 4244,
        "internal_provider_calls_reported_separately": 4244,
        "whole_original_budget": {"physical_files": 121, "physical_bytes": final_bytes, "maximum": MAX_ALL,
                                  "largest_external_tool": max(x["bytes"] for x in external.values())},
        "original_session_terminal_exit": 0, "all92_saved_archive_parts_match": True,
        "pre_reset_complete_low_level_API_responses_available": False,
        "all_original_subject_sources_outputs_and_command_streams_complete": True,
        "source_data_helpers_called": ["original elf", "original canonical_object", "original source_signatures",
                                     "specialized metadata/object_record", "original restricted metadata/object_record"],
        "native_object_or_ELF_instructions_entered": 0, "compiler_linker_native_guest_or_Analyzer_invocations": 0,
        "raw_Linux_C_ABI_proved": False, "whole_u32_domain_exhaustively_tested": False,
        "kernel_guest_or_SMP_qualified": False, "full_host_library_custody": False,
    }
    print(json.dumps(result, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
