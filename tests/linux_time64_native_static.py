#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static-only admission of one closed ordinary time64 component.

The three graph functions are explicit, reversible derivatives of the published
bd56ecc9972c443d7f9ef1bb3a0598a456580b24 implementation. The original cap24
gate still executes when build is explicitly requested. The subject library is
never loaded here. Importing this module imports only the standard library.
"""
from __future__ import annotations

import ast
from contextlib import AbstractContextManager
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
PARENT = "tests/linux_time64_values_v1_build_support.py"
PARENT_GIT = "bd56ecc9972c443d7f9ef1bb3a0598a456580b24"
LINK_SCHEMA = "heptakernel.linux-time64-native-static-link.v1"
COPIED_FUNCTIONS = ("inspect_object", "text_bindings", "admit_and_link_static")

JIFFIES_PINS = {
    "source": {
        "path": "src/linux_jiffies64_v1.hepta", "bytes": 1644,
        "sha256": "3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617",
        "git_blob": "45f81a6886c901ea9670fdbd97473873f5a56794",
    },
    "abi": {
        "path": "compatibility/native-linux-jiffies64-v1-abi.json", "bytes": 8537,
        "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c",
        "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68",
    },
}
JIFFIES_SIGNATURES = (
    ("native_linux_time_after64_v1", (1, 1)),
    ("native_linux_time_before64_v1", (1, 1)),
    ("native_linux_time_after_eq64_v1", (1, 1)),
    ("native_linux_time_before_eq64_v1", (1, 1)),
    ("native_linux_time_in_range64_v1", (1, 1, 1)),
)



def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def function_text(text, name):
    nodes = [node for node in ast.parse(text).body
             if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(nodes) == 1, name
    return ast.get_source_segment(text, nodes[0])


def provenance_paths():
    # This parent is read as pinned source data, never imported or executed.
    return [ROOT / PARENT]


def source_binding(*, candidate=None, parent=None):
    candidate = Path(__file__).read_bytes() if candidate is None else candidate
    parent = (ROOT / PARENT).read_bytes() if parent is None else parent
    assert git_blob(parent) == PARENT_GIT, "Static admission parent changed"
    current, original = candidate.decode(), parent.decode()
    restored = {}
    for name in COPIED_FUNCTIONS:
        whole = function_text(current, name)
        for old, new in reversed(DERIVATION_EDITS[name]):
            assert whole.count(new) == 1, (name, new)
            whole = whole.replace(new, old, 1)
        assert whole == function_text(original, name), name
        restored[name] = {"complete_inverse_equal": True,
                          "original_function_sha256": sha(whole.encode()),
                          "derived_function_sha256": sha(function_text(current, name).encode()),
                          "explicit_replacements": len(DERIVATION_EDITS[name])}
    return {"schema": "heptakernel.linux-time64-static-source-binding.v1",
            "parent_path": PARENT, "parent_git_blob": PARENT_GIT,
            "parent_bytes": len(parent), "parent_sha256": sha(parent),
            "functions": restored, "runtime_source_execution": False,
            "shared_helpers_modified": False}


def expected_records(contract):
    return [[row["name"], 2, row["parameter_codes"], row["result_code"],
             row["effect_mask"], row["scalar_register_words"], 0,
             row["metadata_contract"]] for row in contract["exports"]]


def pinned_jiffies_records(contract, source_raw, abi_raw):
    """Admit only the exact published five-export bool source and complete ABI."""
    for role, raw in (("source", source_raw), ("abi", abi_raw)):
        pin = JIFFIES_PINS[role]
        assert isinstance(raw, bytes)
        assert (len(raw), sha(raw), git_blob(raw)) == (
            pin["bytes"], pin["sha256"], pin["git_blob"]), role
    # Compare JSON encodings so True/False cannot stand in for pinned integers.
    pinned = json.loads(abi_raw)
    assert json.dumps(contract, sort_keys=True, separators=(",", ":"), allow_nan=False) == (
        json.dumps(pinned, sort_keys=True, separators=(",", ":"), allow_nan=False))
    assert contract["source"] == JIFFIES_PINS["source"]["path"]
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["imports"] == [] and contract["import_count"] == 0
    assert type(contract["export_count"]) is int and contract["export_count"] == 5
    expected = [[name, 2, list(parameters), 5, 0, len(parameters), 0, 1]
                for name, parameters in JIFFIES_SIGNATURES]
    records = expected_records(contract)
    assert records == expected
    for row in contract["exports"]:
        assert row["result"] == "bool" and row["canonical_result_values"] == [0, 1]
        assert row["effects"] == []
        assert all(type(value) is int for value in row["canonical_result_values"])
    return records


def checked_jiffies_records(contract):
    roots = {}
    for role, pin in JIFFIES_PINS.items():
        path = ROOT / pin["path"]
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        roots[role] = path.read_bytes()
    return pinned_jiffies_records(contract, roots["source"], roots["abi"])


def checked_order_records(contract):
    """Admit the one fixed mixed-result leaf using its complete source and ABI bytes."""
    from linux_ktime_order_static_contract import PINS, pinned_order_records
    roots = {}
    for role, pin in PINS.items():
        path = ROOT / pin["path"]
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        roots[role] = path.read_bytes()
    return pinned_order_records(contract, roots["source"], roots["abi"])


def composition(contract):
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["imports"] == [] and contract["import_count"] == 0
    records = expected_records(contract)
    names = [record[0] for record in records]
    assert 1 <= len(names) <= 128 and len(names) == len(set(names))
    assert contract["export_count"] == len(names)
    order = contract.get("source") == "src/linux_ktime_order_v1.hepta"
    order_records = None
    jiffies = any(record[3] == 5 for record in records)
    if order:
        order_records = checked_order_records(contract)
        assert records == order_records
    elif jiffies:
        assert records == checked_jiffies_records(contract)
    for record in records:
        name, kind, parameters, result, effects, words, calls, agreement = record
        assert re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name)
        assert all(type(code) is int and code in (1, 6, 7) for code in parameters)
        assert words == sum(1 if code == 1 else 2 for code in parameters) <= 6
        if order:
            assert record == order_records[names.index(name)]
        elif jiffies:
            assert kind == 2 and result == 5 and agreement == 1 and calls == 0 and effects == 0
            assert parameters in ([1, 1], [1, 1, 1])
        else:
            assert kind == 2 and result == agreement == 1 and calls == 0
        assert type(effects) is int and 0 <= effects < (1 << 64)
    return dict(roles=["time64"], exports=names, objects=1,
                records=len(records), relocations=0,
                export_count=len(names), metadata_bytes=32 + 320 * len(records))


def checked_source(contract, source):
    name = Path(contract["source"])
    assert not name.is_absolute() and ".." not in name.parts
    source = Path(source).resolve()
    assert source == (ROOT / name).resolve() and source.is_file()
    raw = source.read_bytes()
    assert (len(raw), sha(raw)) == (contract["source_identity"]["bytes"],
                                  contract["source_identity"]["sha256"])
    return raw


def original_dependencies():
    # No dependency globals are patched. These are the original published gate.
    import hia_view_prelink24 as prelink24
    from hia_object_snapshot import sealed_objects, verify_originals
    from hia_link_scalar_support import gate_call
    from hia_link_views_support import bundle
    return SimpleNamespace(sealed_objects=sealed_objects,
                           verify_originals=verify_originals,
                           load_unified_gate=prelink24.load_gate,
                           bundle=bundle, gate_call=gate_call)


DERIVATION_EDITS = {
  "inspect_object": [
    [
      "def inspect_object(row,role):",
      "def inspect_object(row,role,*,contract,source):\n    from hia_link_scalar_support import elf\n    from hia_link_views_support import abi_records"
    ],
    [
      "assert role in LINK_ORDER",
      "assert role == 'time64'"
    ],
    [
      "wanted_exports=ROLE_EXPORTS[role]",
      "wanted_exports=composition(contract)['exports']"
    ],
    [
      "sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)",
      "sites_wanted=[];wanted_imports=set(sites_wanted)"
    ],
    [
      "expected=ROLE_RECORDS[role]",
      "expected=expected_records(contract)"
    ],
    [
      "sha(role_source(role))",
      "sha(checked_source(contract,source))"
    ]
  ],
  "text_bindings": [
    [
      "def text_bindings(rows,library,*,roles=LINK_ORDER):",
      "def text_bindings(rows,library,*,contract,source):\n    from hia_link_scalar_support import elf"
    ],
    [
      "spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']",
      "spec=composition(contract);roles=spec['roles'];assert len(rows)==spec['objects']"
    ],
    [
      "inspect_object(row,role) for role,row",
      "inspect_object(row,role,contract=contract,source=source) for role,row"
    ],
    [
      "wanted=ROLE_IMPORT_SITES[role];count=len(wanted)",
      "wanted=[];count=len(wanted)"
    ],
    [
      "record_counts=[len(ROLE_RECORDS[role]) for role in roles]",
      "record_counts=[len(expected_records(contract)) for role in roles]"
    ]
  ],
  "admit_and_link_static": [
    [
      "def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):",
      "def admit_and_link_static(core_compiler,output,rows,*,contract,source):"
    ],
    [
      "Only\n    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed",
      "Only\n    the explicitly declared closed ordinary object uses this static-only link; no CDLL is constructed"
    ],
    [
      "    spec=composition(roles);roles=spec['roles']",
      "    from hia_link_scalar_support import elf\n    from hia_link_views_support import abi_records\n    unified = original_dependencies()\n    spec=composition(contract);roles=spec['roles']"
    ],
    [
      "binding=text_bindings(rows,shared,roles=roles)",
      "binding=text_bindings(rows,shared,contract=contract,source=source)"
    ],
    [
      "command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',",
      "command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','--hash-style=gnu',"
    ]
  ]
}

def inspect_object(row,role,*,contract,source):
    from hia_link_scalar_support import elf
    from hia_link_views_support import abi_records
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role == 'time64'
    wanted_exports=composition(contract)['exports']
    sites_wanted=[];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=expected_records(contract)
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(checked_source(contract,source))
    return raw,parsed,exports,records


def text_bindings(rows,library,*,contract,source):
    from hia_link_scalar_support import elf
    spec=composition(contract);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role,contract=contract,source=source) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=[];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(expected_records(contract)) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)


def admit_and_link_static(core_compiler,output,rows,*,contract,source):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly declared closed ordinary object uses this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    from hia_link_scalar_support import elf
    from hia_link_views_support import abi_records
    unified = original_dependencies()
    spec=composition(contract);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','--hash-style=gnu',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,contract=contract,source=source)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)


class StaticLoadBoundary(AbstractContextManager):
    """Observe actual ctypes load attempts while static admission is active.

    Only the original cap24 gate path and the original process handle are
    allowed. A rejected event remains fatal even if a caller catches it.
    This observes ctypes.dlopen; it is not a claim to intercept arbitrary I/O.
    """
    def __init__(self, output):
        self.output = Path(output).resolve()
        self.gate = str(self.output / "gate.so")
        self.active = False
        self.state = {
            "schema": "heptakernel.time64-static-load-observation.v1",
            "status": "RUNNING", "allowed_gate_path": self.gate,
            "library_load_events": [], "forbidden_load_events": [], "observer_errors": [],
            "subject_load_attempts": 0,
            "scope": "ctypes.dlopen events during static admission",
        }

    def flush(self):
        write_json(self.output / "static-load-boundary.json", self.state)

    def observe(self, event, arguments):
        if not self.active or event != "ctypes.dlopen":
            return
        try:
            assert len(arguments) == 1
            name = arguments[0]
            if name is not None:
                assert isinstance(name, (str, bytes)), ("unsupported library argument", type(name))
                name = str(Path(name.decode() if isinstance(name, bytes) else name).resolve())
            self.state["library_load_events"].append(name)
            if name not in (None, self.gate):
                self.state["subject_load_attempts"] += 1
                self.state["forbidden_load_events"].append(name)
                raise AssertionError(("Static admission forbids subject library loading", name))
            self.flush()
        except BaseException as error:
            self.state["observer_errors"].append(repr(error))
            self.flush()
            raise

    def __enter__(self):
        assert not self.active
        self.active = True
        sys.addaudithook(self.observe)
        self.flush()
        return self

    def __exit__(self, kind, error, traceback):
        self.active = False
        refused = bool(self.state["forbidden_load_events"] or self.state["observer_errors"])
        self.state["status"] = "PASS" if kind is None and not refused else "FAIL"
        if error is not None:
            self.state["error"] = repr(error)
        self.flush()
        if kind is None and refused:
            raise AssertionError("A caught subject-load refusal remains fatal")
        return False


def require_complete_text(original, linked):
    """One closed object has no permitted unbound executable prefix or suffix."""
    assert type(original["size"]) is int and type(linked["size"]) is int
    assert isinstance(original["data"], bytes) and isinstance(linked["data"], bytes)
    assert original["size"] == len(original["data"]) == linked["size"] == len(linked["data"])
    assert original["data"] == linked["data"]
    return {"complete_text_equal": True, "text_bytes": original["size"],
            "text_sha256": sha(original["data"])}


def verify_static_link(output, rows, contract, source, graph, load_observation, *, core_identity):
    """Recheck original bytes and static receipts without loading or running code."""
    from hia_link_scalar_support import elf
    from hia_link_views_support import bundle
    import hia_view_prelink24 as prelink24

    output = Path(output).resolve()
    spec = composition(contract)
    assert len(rows) == 1
    binding = text_bindings(rows, graph["linked"]["path"], contract=contract, source=source)
    linked = graph["linked"]
    require_complete_text(elf(Path(rows[0]["path"]).read_bytes())["sections"][".text"],
                          elf(Path(linked["path"]).read_bytes())["sections"][".text"])
    assert linked["subject_library_loaded"] is False and linked["subject_entry_calls"] == 0
    assert linked["admitted_objects_match_linked_objects"] is True
    assert linked["complete_linked_text_unchanged"] is True and linked["undefined_symbols"] == []
    assert sha(Path(linked["path"]).read_bytes()) == linked["shared_sha256"]
    assert linked["bindings"] == [binding["objects"]["time64"]]
    assert Path(linked["path"]).resolve() == output / "linked" / (spec["exports"][0] + ".so")

    saved = json.loads((output / "static-link-report.json").read_bytes())
    assert saved["schema"] == LINK_SCHEMA and saved["status"] == "STATIC_LINKED"
    assert saved["subject_library_loaded"] is False and saved["subject_entry_calls"] == 0
    assert saved["prelink"] == graph["prelink"] and saved["linked"] == linked
    assert set(saved["tools"]) == {"ld", "nm"}
    for tool in saved["tools"].values():
        assert identity(tool["path"]) == tool
    commands = saved["commands"]
    assert [row["label"] for row in commands] == ["subject-link", "subject-undefined-symbols"]
    shared = str(Path(linked["path"]))
    assert commands[0]["arguments"][:9] == [saved["tools"]["ld"]["path"],
        "-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu", "-z", "noexecstack", "-o", shared]
    assert len(commands[0]["arguments"]) == 10
    assert re.fullmatch(r"/proc/self/fd/[0-9]+", commands[0]["arguments"][9])
    assert commands[1]["arguments"] == [saved["tools"]["nm"]["path"], "-u", shared]
    for command in commands:
        assert command["returncode"] == 0
        for stream in ("stdout", "stderr"):
            assert identity(command[stream]["path"]) == command[stream]
            assert Path(command[stream]["path"]).resolve() == output / (command["label"] + "." + stream)
    assert Path(commands[1]["stdout"]["path"]).read_bytes().strip() == b""

    gate = graph["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["code"]) == (
        1, spec["records"], 0, 0)
    assert gate["order"] == [0] and gate["object_capacity"] == 24 and gate["output_bytes"] == 256
    assert gate["admitted_object_sha256"] == [rows[0]["object_sha256"]]
    assert gate["complete_readonly_input_unchanged"] is True and gate["immutable_link_inputs"] is True
    payload = (output / "bundle.bin").read_bytes()
    assert payload == bundle([Path(rows[0]["path"]).read_bytes()])
    answer = (output / "gate-output.bin").read_bytes()
    workspace = (output / "gate-workspace.bin").read_bytes()
    assert len(answer) == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<4Q", answer, 8) == (1, spec["records"], 0, 0)
    assert answer[40:] == bytes(216) and len(workspace) == 65536
    assert (gate["input_sha256"], gate["output_sha256"], gate["workspace_sha256"]) == (
        sha(payload), sha(answer), sha(workspace))
    lock = prelink24.load_lock()
    receipt = gate["native_gate"]
    assert receipt["lock_sha256"] == sha(prelink24.LOCK_PATH.read_bytes())
    assert (receipt["object_capacity"], receipt["output_bytes"], receipt["workspace_bytes"]) == (24, 256, 65536)
    assert receipt["compiler_sha256"] == core_identity["sha256"] == lock["compiler_sha256"]
    assert (output / "gate.hepta").read_bytes() == prelink24.SOURCE.read_bytes()
    gate_object = (output / "gate.o").read_bytes()
    assert gate_object == (output / "gate.stdout").read_bytes()
    assert (output / "gate.stderr").read_bytes() == b""
    assert sha(gate_object) == receipt["object_sha256"] == lock["object_sha256"]
    gate_text = elf(gate_object)["sections"][".text"]["data"]
    assert gate_text == elf((output / "gate.so").read_bytes())["sections"][".text"]["data"]
    assert sha(gate_text) == receipt["loaded_complete_text_sha256"] == lock["text_sha256"]
    assert receipt["loaded_complete_text_unchanged"] is True

    actual_loads = json.loads((output / "static-load-boundary.json").read_bytes())
    assert actual_loads == load_observation and actual_loads["status"] == "PASS"
    assert actual_loads["subject_load_attempts"] == 0 and actual_loads["forbidden_load_events"] == []
    assert actual_loads["observer_errors"] == []
    assert actual_loads["allowed_gate_path"] == str(output / "gate.so")
    assert actual_loads["library_load_events"] == [str(output / "gate.so"), None]
    return {"status": "STATIC_LINK_RECHECKED", "objects": 1,
            "records": spec["records"], "relocations": 0, "exports": spec["export_count"],
            "subject_load_attempts_during_build": 0, "new_execution_during_recheck": 0}
