#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose a complete 103-object owned-usercopy uname runtime from runtime101."""
from __future__ import annotations
import argparse
import ast
import fnmatch
import hashlib
import inspect
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned uname composition requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import author_disk_init_uname_owned_v1_runtime as author
import disk_init_uname_frame_v1_build as caller_build
import check_disk_init_boot_stack as boot_stack
import check_disk_init_fault_stack as fault_stack
import check_disk_init_uname_owned_v1_stack as syscall_stack
import check_disk_init_uname_owned_v1_callback_stack as callback_stack
from hia_object_snapshot import sealed_objects,verify_originals,ALL_SEALS
from hia_link_views_support import abi_records
native=runtime.native
user_contract=caller_build.contract
IMPORTS,EXPORTS=caller_build.IMPORTS,caller_build.EXPORTS
EXPORT,OWNER=author.EXPORT,author.OWNER
PREDECESSOR='native_disk_init_usercopy_frame'
SCHEMA='heptakernel.disk-init-uname-owned-runtime.v1'
FALSE_CLAIMS=('runtime_qualified','guest_qualified','default_runtime_integrated','default_runtime_adopted',
              'unified_mixed_profile_gate_claimed','mixed_profile_prelink_claimed')
RETAINED_HELPERS=('require', 'sha', 'receipt', 'identity', 'same', 'integer', 'read_receipt', 'write_json', 'run', 'tools_for', 'normal_return_binding', 'observer_bytes_binding', '_observer_calls', 'observer_linked_calls', 'observer_provider_bindings', 'image_symbols', 'object_exports')

def require(value,message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def receipt(path,raw):
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw))

def identity(path):
    return receipt(path,Path(path).read_bytes())

def same(left,right,message):
    require(left==right,message)

def integer(value,expected,label):
    require(type(value) is int and value==expected,label+' differs')

def read_receipt(row):
    path=Path(row['path']);require(path.is_absolute() and str(path.resolve())==row['path'],
                                  'Noncanonical receipt path')
    raw=path.read_bytes();same(receipt(path,raw),row,'Receipt bytes changed: '+str(path));return raw

def write_json(path,value):
    path=Path(path);temporary=path.with_name(path.name+'.new')
    temporary.write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n')
    temporary.replace(path)

def run(output,label,arguments,journal,*,pass_fds=(),timeout=120):
    started=time.monotonic();command=list(map(str,arguments));timed_out=False
    try:
        process=subprocess.run(command,cwd=output,capture_output=True,env={'PATH':''},
                               timeout=timeout,pass_fds=pass_fds)
        stdout,stderr,code=process.stdout,process.stderr,process.returncode
    except subprocess.TimeoutExpired as error:
        stdout,stderr,code,timed_out=error.stdout or b'',error.stderr or b'',None,True
    streams={}
    for name,data in [('stdout',stdout),('stderr',stderr)]:
        path=output/(label+'.'+name);path.write_bytes(data);streams[name]=identity(path)
    journal.append(dict(label=label,command=command,cwd=str(output),environment={'PATH':''},
                        timeout_seconds=timeout,elapsed_seconds=time.monotonic()-started,
                        exit_code=code,timed_out=timed_out,inherited_descriptors=list(pass_fds),**streams))
    write_json(output/'commands.json',journal)
    require(not timed_out and code==0,'Tool failed or timed out: '+label)
    return stdout

def tools_for(original):
    result={name:original['tools'][name] for name in ('ld','nm','objcopy','objdump','python')}
    name=shutil.which('as');require(name is not None,'Assembler is missing')
    result['as']=identity(Path(name).resolve())
    for row in result.values():read_receipt(row)
    return result

def normal_return_binding(images, symbols):
    base = symbols['callback_finish_restore_frame_site']
    require(base == symbols['callback_dispatch_guard_return'], 'Normal return does not follow dispatch guard')
    wanted = b'\x48\x8b\x05' + struct.pack('<i', symbols['captured_frame'] - base - 7)
    wanted += bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    require(symbols['callback_finish_restore_return'] == base + 7 and
            symbols['callback_finish_return_end'] == symbols['process_exit'] == base + len(wanted),
            'Original normal-return boundary differs')
    for image in images:
        require(native.disk.block.section_bytes_at(image, base, len(wanted)) == wanted,
                'Captured-frame restoration or saved-register return differs')
    return dict(address=base, bytes=len(wanted), sha256=sha(wanted), raw_frame_restored_to_rax=True,
                all_six_saved_registers_restored=True, alignment_debt_released=True,
                native_user_return_executions=0, ordinary_user_return_qualified=False)

def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=native.object_elf(read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=read_receipt(report[key]);final=native.image_elf(raw);bases={};destinations={}
        for index,section in allocated.items():
            anchors={name:row for name,row in original['symbols'].items() if row['section']==index}
            assert all(name in final['symbols'] for name in anchors)
            if anchors:
                placements={final['symbols'][name]['value']-row['value'] for name,row in anchors.items()}
                assert len(placements)==1,('observer section anchors disagree',section['name'])
                base=placements.pop()
            else:
                assert section['name']=='.multiboot' and section['size']==12
                header=final['sections']['.multiboot']
                assert header['address']==0x100000 and header['size']==section['size']
                base=header['address']
            bases[index]=base
            owners=[s for s in final['sections'].values() if s['flags']&2 and s['address']<=base and base+section['size']<=s['address']+s['size']]
            assert len(owners)==1 and owners[0]['flags']==section['flags'] and owners[0]['type']==section['type']
            assert all(final['symbols'][name]['section']==owners[0]['index'] for name in anchors)
            assert base%max(1,section['alignment'])==0
            destinations[index]=owners[0]
        spans=sorted((bases[i],bases[i]+s['size']) for i,s in allocated.items())
        assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
        expected={i:bytearray(s['data'] if s['type']!=8 else bytes(s['size'])) for i,s in allocated.items()}
        changed={i:set() for i in allocated};relocations=[]
        for section in original['sections'].values():
            if section['type']!=4:continue
            index=section['info'];assert index in allocated
            assert section['stride']==24 and section['size']%24==0
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                symbol=original['records'][info>>32];kind=info&0xffffffff
                if symbol['section']==0:
                    assert symbol['name'] in final['symbols']
                    value=final['symbols'][symbol['name']]['value']
                elif symbol['section']==0xfff1:value=symbol['value']
                else:
                    assert symbol['section'] in bases
                    value=bases[symbol['section']]+symbol['value']
                if kind==1:width,fmt,wanted=8,'<Q',value+addend
                elif kind in (2,4):width,fmt,wanted=4,'<i',value+addend-bases[index]-offset
                elif kind==10:width,fmt,wanted=4,'<I',value+addend
                elif kind==11:width,fmt,wanted=4,'<i',value+addend
                else:raise AssertionError(('unmodeled observer relocation',kind))
                assert 0<=offset and offset+width<=len(expected[index])
                touched=set(range(offset,offset+width));assert not changed[index]&touched;changed[index]|=touched
                expected[index][offset:offset+width]=struct.pack(fmt,wanted)
                relocations.append(dict(section=allocated[index]['name'],offset=offset,kind=kind,target=symbol['name'],value=wanted))
        sections=[]
        for index,wanted in expected.items():
            base=bases[index];section=allocated[index]
            loads=[s for s in final['segments'] if s['type']==1 and s['physical']<=base and base+len(wanted)<=s['physical']+s['memory_bytes']]
            assert len(loads)==1;load=loads[0]
            assert load['address']==load['physical'] and load['flags']==(6 if section['flags']&1 else 5)
            payload=raw[load['offset']:load['offset']+load['file_bytes']]+bytes(load['memory_bytes']-load['file_bytes'])
            offset=base-load['physical'];assert payload[offset:offset+len(wanted)]==wanted,('complete observer section',section['name'])
            sections.append(dict(name=section['name'],address=base,bytes=len(wanted),sha256=sha(wanted),flags=section['flags'],type=section['type']))
        observations.append(dict(bits=final['bits'],sections=sections,relocations=relocations))
    assert observations[0]['sections']==observations[1]['sections']
    assert observations[0]['relocations']==observations[1]['relocations']
    return dict(images=observations,complete_allocated_observer_bytes_bound=True,
        complete_observer_relocations_bound=True,observer_source=author.check(),guest_executions=0)

def _observer_calls(raw):
    """Require a real direct relocation to the new caller in the supplied observer."""
    parsed = native.object_elf(raw)
    require(struct.unpack_from('<HHI', raw, 16) == (1, 62, 1), 'Observer must be an x86-64 relocatable object')
    symbol = parsed['symbols'][EXPORT]
    require(symbol['section'] == symbol['value'] == symbol['size'] == 0,
            'Observer must import the wait4 no-child caller')
    indexed = {row['index']: row for row in parsed['sections'].values()}
    calls = []
    for name, relocation in parsed['sections'].items():
        if relocation['type'] != 4:
            continue
        require(relocation['stride'] == 24 and relocation['size'] % 24 == 0,
                'Observer relocation table differs')
        section = indexed[relocation['info']]
        for at in range(0, relocation['size'], 24):
            offset, info, addend = struct.unpack_from('<QQq', relocation['data'], at)
            target = parsed['records'][info >> 32]['name']
            if target != EXPORT:
                continue
            require(info & 0xffffffff == 4 and addend == -4 and section['flags'] & 4,
                    'Observer caller reference is not an executable rel32 call')
            require(1 <= offset and offset + 4 <= len(section['data']) and
                    section['data'][offset - 1] == 0xe8 and section['data'][offset:offset + 4] == bytes(4),
                    'Observer caller operand differs')
            calls.append(dict(section=section['name'], relocation_section=name,
                              offset=offset, target=target, addend=addend))
    require(calls and len({(row['section'], row['offset']) for row in calls}) == len(calls),
            'Observer has no unique direct wait4 no-child call')
    return calls

def observer_linked_calls(raw, linked, image):
    """Bind the final direct call sites, without claiming observer semantics."""
    original = native.object_elf(raw)
    calls = _observer_calls(raw)
    observations = []
    for path in (linked, image):
        final = native.image_elf(Path(path).read_bytes())
        text = final['sections']['.text']
        require(text['type'] == 1 and text['flags'] & 7 == 6,
                'Observer call must be in executable nonwritable text')
        target = final['symbols'][EXPORT]
        require(target['section'] == text['index'] and target['info'] == 18,
                'Final observer target is not the owned text function')
        rows = []
        for call in calls:
            source_section = original['sections'][call['section']]
            anchors = {name: row for name, row in original['symbols'].items()
                       if row['section'] == source_section['index'] and name in final['symbols']}
            require(anchors, 'Observer call section has no retained placement anchor')
            require(all(final['symbols'][name]['section'] == text['index'] for name in anchors),
                    'Observer placement anchor is not in final text')
            bases = {final['symbols'][name]['value'] - row['value'] for name, row in anchors.items()}
            require(len(bases) == 1, 'Observer placement anchors disagree')
            base = bases.pop()
            address = base + call['offset']
            require(text['address'] <= address - 1 < address + 4 <= text['address'] + text['size'],
                    'Observer direct call is outside final executable text')
            displacement = target['value'] - address - 4
            require(-(1 << 31) <= displacement < 1 << 31, 'Observer direct call is out of rel32 range')
            expected = b'\xe8' + struct.pack('<i', displacement)
            require(native.disk.block.section_bytes_at(final, address - 1, 5) == expected,
                    'Final observer call does not target the wait4 no-child caller')
            rows.append(dict(**call, section_base=base, call_address=address - 1,
                target_address=target['value'], displacement=displacement, bytes_hex=expected.hex()))
        observations.append(dict(bits=final['bits'], calls=rows))
    require([row['bits'] for row in observations] == [64, 32], 'Observer image classes differ')
    same(observations[0]['calls'], observations[1]['calls'], 'ELF32 observer calls differ')
    return dict(images=observations, direct_call_sites_bound=True,
                complete_observer_semantics_qualified=False, guest_executions=0)

def observer_provider_bindings(selected, raw):
    parsed = native.object_elf(raw)
    providers = {}
    for path, expected in zip(selected['object_paths'], selected['object_sha256'], strict=True):
        content = Path(path).read_bytes()
        require(sha(content) == expected, 'Observer provider object changed')
        for name in object_exports(content):
            require(name not in providers, 'Observer provider export collision')
            providers[name] = dict(path=path, object_sha256=expected)
    imported = {name for name, row in parsed['symbols'].items() if row['section'] == 0}
    defined = {name for name, row in parsed['symbols'].items() if row['section'] != 0}
    require(not defined & set(providers), 'Observer defines a retained native export')
    require(imported - set(providers) <= {'__kernel_start', '__kernel_end'},
            'Observer import is absent from the 102-object graph')
    require(EXPORT in imported, 'Observer does not import the owned caller')
    return dict(native=[dict(name=name, **providers[name]) for name in sorted(imported & set(providers))],
                linker_symbols=sorted(imported - set(providers)),
                every_native_import_selected=True)

def image_symbols(images):
    """Bind all symbols, with the one pinned ELF32 absolute-alias truncation."""
    assert [image['bits'] for image in images]==[64,32]
    left,right=images[0]['symbols'],images[1]['symbols']
    assert set(left)==set(right)
    for name,row in left.items():
        if name=='HIGH_ALIAS':
            wanted=dict(name='HIGH_ALIAS',info=0,other=0,section=0xfff1,
                value=0xffff800000000000,size=0)
            same(row,wanted,'ELF64 absolute alias differs')
            same(right[name],dict(wanted,value=0),'ELF32 absolute alias differs')
        else:
            same(row,right[name],'ELF32 resident symbol differs: '+name)
    return {name:row['value'] for name,row in left.items()}

def object_exports(raw):
    parsed=native.object_elf(raw);text=parsed['sections']['.text']
    return {name:row for name,row in parsed['symbols'].items()
            if row['info']==18 and row['section']==text['index']}

def check_helpers():
    original = ROOT / "tools/build_disk_init_wait4_nochild_runtime.py"
    raw = original.read_bytes()
    require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() ==
            "61e40f41cee6ce0053f257558205ba5874903a17", "Retained complete binder changed")
    old_text, new_text = raw.decode(), Path(__file__).read_text()
    def functions(text):
        return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body
                if isinstance(node, ast.FunctionDef)}
    before, after = functions(old_text), functions(new_text)
    for name in RETAINED_HELPERS:
        same(before[name], after[name], "Retained full helper changed: " + name)
    return dict(original=identity(original), complete_functions={
        name: sha(before[name].encode()) for name in RETAINED_HELPERS},
        original_function_bodies_unchanged=True)

def candidate_readback(output, candidate_path, journal):
    args = [str(Path(sys.executable).resolve()), "-I", "-S", "-B",
            str(ROOT / "tests/disk_init_uname_frame_v1_build.py"),
            "--replay-report", str(Path(candidate_path).resolve())]
    result = run(output, "candidate-readback", args, journal, timeout=300)
    observed = json.loads(result.decode().splitlines()[-1])
    same(observed, dict(status="PASS", mode="saved-replay", new_subject_executions=0),
         "Owned uname compile reader rejected")
    return observed

def read_inputs(original_path, candidate_path, owner_path):
    original_path, candidate_path, owner_path = map(lambda p: Path(p).resolve(),
                                                   (original_path, candidate_path, owner_path))
    receipts = {name: identity(path) for name, path in
                (("original", original_path), ("candidate", candidate_path), ("owner", owner_path))}
    original = runtime.verify_runtime(original_path)
    require(original["status"] == "BUILT" and original["native_linked_object_count"] == 101,
            "Need complete verified runtime101")
    old = original["native"]
    require(old["linked_object_count"] == len(old["object_paths"]) == len(old["object_sha256"]) == 101,
            "Retained native inventory differs")
    require(old["exports"]["bridge"] == PREDECESSOR, "Retained bridge differs")
    candidate = json.loads(candidate_path.read_bytes())
    caller_build.verify(candidate)
    require(candidate["schema"] == "heptakernel.disk-init-uname-frame-native-build.v1" and
            candidate["status"] == "COMPILED", "Missing qualified uname caller")
    require(candidate["binding"] == caller_build.source_binding(), "Caller source binding changed")
    same(candidate["compiler"], old["compiler_identities"]["user_views"], "Caller compiler differs")
    same(candidate["compiler_qualification"], old["toolchains"]["user_views"], "Caller qualification differs")
    caller = candidate["native"]
    require(caller["empty_PATH_identical_compiles"] == candidate["identical_native_compiles"] == 2,
            "Caller compilation was not repeated identically")
    require(sha(Path(caller["path"]).read_bytes()) == caller["object_sha256"], "Caller object changed")
    same(user_contract.inspect_object(Path(caller["path"]).read_bytes(), imports=IMPORTS, exports=EXPORTS),
         caller["contract"], "Caller User-view contract changed")
    require(len(caller["contract"]["records"]) == 21 and len(caller["contract"]["relocations"]) == 38,
            "Caller native inventory differs")
    owner_report = json.loads(owner_path.read_bytes())
    require(owner_report["status"] == "PASS", "Missing initial UTS component evidence")
    owner = owner_report["ordinary"]["objects"]["initial-uts"]
    require(owner["exported"] == OWNER and owner["original_source"] == "src/uname64_initial_uts_v1.hepta",
            "Wrong identity owner")
    source = ROOT / owner["original_source"]
    require(owner["source_sha256"] == owner["original_source_sha256"] == sha(source.read_bytes()),
            "Identity owner source changed")
    require(owner["empty_PATH_identical_compiles"] == 2 and
            owner["compiler_sha256"] == old["compiler_identities"]["disjoint"]["sha256"],
            "Identity owner compiler or repeated compilation differs")
    require(sha(Path(owner["path"]).read_bytes()) == owner["object_sha256"], "Identity owner object changed")
    ordinary = abi_records(Path(owner["path"]))
    same(ordinary, owner["abi"], "Identity owner ordinary metadata changed")
    require(len(ordinary) == 1, "Owner must have exactly one ABI record")
    fields = ("name", "kind", "parameters", "result", "effects", "calls", "contract")
    same([ordinary[0][key] for key in fields], [OWNER, 2, [7], 3, 12, 0, 1], "Owner contract differs")
    gate = owner_report["ordinary"]["graph"]["prelink"]
    require(gate["code"] == 0 and owner["object_sha256"] in gate["admitted_object_sha256"] and
            gate["immutable_link_inputs"] and gate["complete_readonly_input_unchanged"],
            "Owner lacks the retained admitted ordinary graph")
    inventory = dict(object_paths=old["object_paths"] + [caller["path"], owner["path"]],
        object_sha256=old["object_sha256"] + [caller["object_sha256"], owner["object_sha256"]])
    require(len(inventory["object_paths"]) == len(set(inventory["object_paths"])) == 103,
            "Complete native input collision")
    for path, digest in zip(inventory["object_paths"], inventory["object_sha256"], strict=True):
        require(sha(Path(path).read_bytes()) == digest, "Native object changed")
    for receipt_row in receipts.values():
        read_receipt(receipt_row)
    return original, candidate, owner, inventory, receipts

def provider_binding(original, candidate, owner, inventory):
    old = original["native"]
    require(old["usercopy_frame"]["native"]["path"] == inventory["object_paths"][75],
            "Retained usercopy caller lost its slot")
    old_raw = Path(inventory["object_paths"][75]).read_bytes()
    old_contract = user_contract.inspect_object(old_raw,
        imports=caller_build.retained.IMPORTS, exports=caller_build.retained.EXPORTS)
    current = candidate["native"]["contract"]
    def imported(contract):
        return {row["name"]: {key: value for key, value in row.items() if key != "symbol"}
                for row in contract["records"] if row["kind"] == 1}
    previous, observed = imported(old_contract), imported(current)
    require(set(observed) == set(previous) | {OWNER}, "Changed import set")
    for name, row in previous.items():
        expected = dict(row)
        if name in ("native_disk_init_usercopy_plan", "native_disk_init_usercopy"):
            expected["calls"] += 1
        same(observed[name], expected, "Retained import contract changed: " + name)
    providers, ordinary = {}, []
    for index, (path, digest) in enumerate(zip(inventory["object_paths"], inventory["object_sha256"], strict=True)):
        raw = Path(path).read_bytes()
        parsed = native.object_elf(raw)
        for name in object_exports(raw):
            require(name not in providers, "Native export collision: " + name)
            providers[name] = dict(path=path, object_sha256=digest, index=index)
        if ".hia.abi" in parsed["sections"]:
            ordinary.extend(abi_records(Path(path)))
    for name in previous:
        require(providers[name]["index"] < 101, "Changed retained provider owner")
    require(providers[PREDECESSOR]["index"] == 75 and providers[EXPORT]["index"] == 101 and
            providers[OWNER]["index"] == 102, "Caller/identity ownership differs")
    ordinary_bindings = user_contract.bind_ordinary_providers(current, ordinary)
    return dict(original_caller=identity(inventory["object_paths"][75]),
        candidate=identity(inventory["object_paths"][101]), identity_owner=identity(inventory["object_paths"][102]),
        imports=observed, providers={name: providers[name] for name in IMPORTS},
        ordinary_provider_bindings=ordinary_bindings, all_exports=providers,
        original_objects_retained=101, appended_objects=2, original_providers_retained=True,
        privileged_import_abi_retained=True, added_privileged_imports=0,
        mixed_profile_prelink_claimed=False)

def source_inputs(original, candidate):
    result = {str(Path(row["path"])): row for row in original["source_inputs"].values()}
    for name, row in candidate["source_inputs"].items():
        require(name not in result or result[name] == row, "Source identity conflict")
        result[name] = row
    paths = {Path(__file__).resolve(), Path(author.__file__).resolve(),
        author.BOOT, author.LINKER, author.STACK, author.CALLBACK,
        ROOT / "tools/build_disk_init_wait4_nochild_runtime.py",
        ROOT / "tools/author_disk_init_wait4_nochild_runtime.py",
        ROOT / "tests/disk_init_uname_frame_v1_build.py",
        ROOT / "tools/author_disk_init_uname_frame_v1.py",
        ROOT / "src/uname64_initial_uts_v1.hepta",
        ROOT / "compatibility/uname64-initial-v1-abi.json"}
    for path in paths:
        row = identity(path)
        require(str(path) not in result or result[str(path)] == row, "Changed retained source")
        result[str(path)] = row
    return dict(sorted(result.items()))

def added_text_binding(inventory, final):
    rows = []
    for index, export, expected_calls in ((101, EXPORT, 38), (102, OWNER, 0)):
        path, digest = inventory["object_paths"][index], inventory["object_sha256"][index]
        raw = Path(path).read_bytes()
        require(sha(raw) == digest, "Added native object changed")
        parsed = native.object_elf(raw)
        text, loaded = parsed["sections"][".text"], final["sections"][".text"]
        exports = object_exports(raw)
        require(set(exports) == {export}, "Added native exports differ")
        destination = final["symbols"][export]
        require(destination["section"] == loaded["index"] and loaded["type"] == 1 and loaded["flags"] & 7 == 6,
                "Added export outside executable nonwritable text")
        require(all(destination[key] == exports[export][key] for key in ("info", "other", "size")),
                "Added export properties changed")
        base = destination["value"] - exports[export]["value"]
        wanted, calls, touched = bytearray(text["data"]), [], set()
        relocation = parsed["sections"].get(".rela.text", dict(size=0, data=b""))
        require(relocation["size"] == expected_calls * 24, "Added relocation count differs")
        require(all(not row["size"] or name == ".rela.text" for name, row in parsed["sections"].items()
                    if row["type"] in (4, 9)), "Unexpected added relocation section")
        counts = {}
        for at, info, addend in struct.iter_unpack("<QQq", relocation["data"]):
            require(info & 0xffffffff == 4 and addend == -4 and 1 <= at and at + 4 <= len(wanted) and
                    wanted[at - 1] == 0xe8 and wanted[at:at + 4] == bytes(4), "Invalid added rel32 call")
            operand = set(range(at, at + 4))
            require(not touched & operand, "Added relocations overlap")
            touched |= operand
            symbol = parsed["records"][info >> 32]
            require(symbol["section"] == 0 and symbol["name"] in IMPORTS, "Unexpected added import")
            target = final["symbols"][symbol["name"]]
            require(target["info"] == 18 and target["other"] == 0 and target["section"] == loaded["index"],
                    "Added import lacks a bound executable provider")
            displacement = target["value"] + addend - base - at
            require(-(1 << 31) <= displacement < 1 << 31, "Added rel32 overflow")
            struct.pack_into("<i", wanted, at, displacement)
            counts[symbol["name"]] = counts.get(symbol["name"], 0) + 1
            calls.append(dict(offset=at, target=symbol["name"], address=target["value"], displacement=displacement))
        if index == 101:
            same(counts, {name: row[3] for name, row in IMPORTS.items()}, "Per-import call counts differ")
        else:
            require(not counts, "Identity owner unexpectedly imports a function")
        require(native.disk.block.section_bytes_at(final, base, len(wanted)) == wanted,
                "Complete added executable text differs")
        rows.append(dict(path=path, object_sha256=digest, text_base=base, text_bytes=len(wanted),
            original_text_sha256=sha(text["data"]), loaded_text_sha256=sha(wanted),
            exports={export: destination["value"]}, relocations=calls))
    return rows

def metadata_binding(inventory, final):
    expected = {}
    for index, (path, digest) in enumerate(zip(inventory["object_paths"], inventory["object_sha256"], strict=True)):
        raw = Path(path).read_bytes()
        require(sha(raw) == digest, "Metadata source changed")
        parsed = native.object_elf(raw)
        if index in (101, 102):
            wanted = {".hia.uabi"} if index == 101 else {".hia.abi"}
            require({name for name in parsed["sections"] if name.startswith(".hia.")} == wanted,
                    "Added object has unexpected profile metadata")
        for name, section in parsed["sections"].items():
            if not name.startswith(".hia."):
                continue
            output_name = author.OWNED_SECTION if index == 101 else author.OWNER_SECTION if index == 102 else name
            alignment = section["alignment"]
            require(section["type"] == 1 and section["flags"] == 0 and type(alignment) is int and
                    alignment > 0 and alignment & (alignment - 1) == 0, "Metadata geometry differs")
            row = expected.setdefault(output_name, dict(data=bytearray(), alignment=1, inputs=[]))
            row["data"].extend(bytes((-len(row["data"])) % alignment))
            row["inputs"].append(dict(path=path, index=index, source_section=name, offset=len(row["data"]),
                bytes=section["size"], sha256=sha(section["data"]), alignment=alignment))
            row["data"].extend(section["data"])
            row["alignment"] = max(row["alignment"], alignment)
    require(set(expected) == {name for name in final["sections"] if name.startswith(".hia.")},
            "Final metadata section inventory differs")
    result = {}
    for name, row in expected.items():
        section = final["sections"][name]
        require(section["type"] == 1 and section["flags"] == 0 and section["address"] == 0 and
                section["alignment"] == row["alignment"] and section["data"] == row["data"] and
                section["size"] == len(row["data"]), "Complete metadata differs: " + name)
        result[name] = dict(bytes=len(row["data"]), sha256=sha(row["data"]),
                            alignment=row["alignment"], inputs=row["inputs"])
    for name, index in ((author.OWNED_SECTION, 101), (author.OWNER_SECTION, 102), (".hia.uabi", 75)):
        require(len(result[name]["inputs"]) == 1 and result[name]["inputs"][0]["index"] == index,
                "Metadata lost its exclusive owner")
    return result

def native_ranges(rows, final, inventory):
    require(len(rows) == 103 and [row["path"] for row in rows] == inventory["object_paths"],
            "Complete native row inventory differs")
    section = final["sections"][".text"]
    require(section["type"] == 1 and section["flags"] & 7 == 6, "Invalid executable text")
    spans = []
    for row in rows:
        start, size = row["text_base"], row["text_bytes"]
        require(type(start) is int and type(size) is int and size > 0 and
                section["address"] <= start < start + size <= section["address"] + section["size"],
                "Native object outside executable text")
        spans.append(dict(path=row["path"], start=start, end=start + size))
    require(all(left["end"] <= right["start"] for left, right in zip(spans, spans[1:])),
            "Native object order changed or text intervals overlap")
    return spans

def linked_binding(original_native, inventory, linked, image):
    previous = native.linked_binding(original_native, linked, image)
    images, additions, metadata, intervals = [], [], [], []
    for path, retained in zip((linked, image), previous["images"], strict=True):
        final = native.image_elf(Path(path).read_bytes())
        require(len(retained["native"]) == 101 and final["bits"] == retained["bits"],
                "Retained proof scope differs")
        added = added_text_binding(inventory, final)
        rows = retained["native"] + added
        additions.append(added)
        metadata.append(metadata_binding(inventory, final))
        intervals.append(native_ranges(rows, final, inventory))
        images.append(dict(retained, native=rows))
    same(additions[0], additions[1], "ELF32 added text differs")
    same(metadata[0], metadata[1], "ELF32 metadata differs")
    same(intervals[0], intervals[1], "ELF32 native intervals differ")
    require(previous["bootcall_aggregate"]["object_inventory_count"] == 101 and
            previous["timercall_aggregate"]["object_inventory_count"] == 99, "Retained profile scopes differ")
    return dict(images=images, preserved_101_binding=previous, total_native_object_count=103,
        candidate_text=additions[0], complete_metadata=metadata[0], complete_text_intervals=intervals[0],
        retained_object_count=101, appended_object_count=2, original_101_linked_binding_reexecuted=True,
        original_native_text_order_unchanged=True, original_user_view_metadata_exclusive=True,
        separate_owned_metadata_sections=[author.OWNED_SECTION, author.OWNER_SECTION],
        bootcall_inventory_scope="unchanged-101-object-prefix", timercall_inventory_scope="unchanged-99-object-prefix",
        candidate_imports=20, candidate_rel32_calls=38, owner_external_imports=0,
        unified_mixed_profile_gate_claimed=False, runtime_qualified=False,
        guest_executions=0, full_linux_acceptance="HOLD")

def descriptor_binding(sealing, inventory, script):
    descriptors, host = sealing["native_descriptors"], sealing["host_descriptors"]
    require(len(descriptors) == 103 and len(host) == 2 and len(set(descriptors + host)) == 105 and
            all(type(fd) is int and fd >= 0 for fd in descriptors + host), "Sealed FD inventory differs")
    for key in ("native_seals", "observer_seals", "linker_seals"):
        integer(sealing[key], ALL_SEALS, key)
    same(sealing["object_sha256"], inventory["object_sha256"], "Sealed native bytes differ")
    require(sealing["candidate_descriptor"] == descriptors[-2] and sealing["owner_descriptor"] == descriptors[-1],
            "Added metadata descriptor differs from appended inputs")
    require(script == author.linker_bytes(descriptors[-2], descriptors[-1]), "Changed exact linker script")
    paths = ["/proc/self/fd/" + str(fd) for fd in host + descriptors]
    selected = {}
    for role, index in (("candidate", -2), ("owner", -1)):
        pattern = author.descriptor_pattern(descriptors[index])
        require(sealing[role + "_selector"] == pattern, "Metadata selector differs")
        matches = [name for name in paths if fnmatch.fnmatchcase(name, pattern)]
        require(matches == ["/proc/self/fd/" + str(descriptors[index])], "Nonunique metadata selector")
        selected[role] = dict(descriptor=descriptors[index], selector=pattern, unique_match=matches[0],
                              source_native_object=inventory["object_paths"][index])
    return dict(selected=selected, sealed_native_objects=103, original_input_order_preserved=True,
                actual_linker_script_bound=True)

def static_proofs(report):
    images = [native.image_elf(read_receipt(report[key])) for key in ("linked", "image")]
    symbols = image_symbols(images)
    physical = runtime.physical_binding(report["linked"]["path"])
    same(physical["symbols"], symbols, "Current physical-symbol binding differs")
    executable = {key: report[key] for key in ("linked", "image", "executable_binding")}
    return dict(physical_binding=physical, observer_binding=observer_bytes_binding(report),
        normal_return_binding=normal_return_binding(images, symbols),
        boot_stack=boot_stack.prove(executable, symbols),
        syscall_stack=syscall_stack.prove(executable, physical, callback_kind="native-dispatch"),
        fault_stack=fault_stack.prove(executable, physical, expected_capture_kind="hia-fault-publish-v1"),
        callback_dispatch_stack=callback_stack.prove(executable, physical),
        static_only=True, native_guest_executions=0, irq_execution_qualified=False)

def command_binding(report):
    commands = report["commands"]
    require(json.loads((Path(report["output"]) / "commands.json").read_bytes()) == commands,
            "Recorded command journal differs")
    require([row["label"] for row in commands] ==
            ["candidate-readback", "assemble", "link", "undefined", "convert"],
            "Unexpected composition command inventory")
    tools, sealed = report["tools"], report["sealed_inputs"]
    expected_reader = dict(status="PASS", mode="saved-replay", new_subject_executions=0)
    same(report["candidate_saved_readback"], expected_reader, "Saved caller reader claim differs")
    for command in commands:
        require(command["cwd"] == report["output"] and command["environment"] == {"PATH": ""} and
                command["exit_code"] == 0 and command["timed_out"] is False,
                "Invalid recorded command outcome")
        require(type(command["elapsed_seconds"]) in (int, float) and command["elapsed_seconds"] >= 0,
                "Invalid command duration")
        require(command["timeout_seconds"] == (300 if command["label"] == "candidate-readback" else 120),
                "Changed command timeout")
        for stream in ("stdout", "stderr"):
            require(Path(command[stream]["path"]) ==
                    Path(report["output"]) / (command["label"] + "." + stream),
                    "Command stream escaped output")
            read_receipt(command[stream])
    reader, assembly, link, undefined, convert = commands
    same(reader["command"], [tools["python"]["path"], "-I", "-S", "-B",
         str(ROOT / "tests/disk_init_uname_frame_v1_build.py"), "--replay-report",
         report["inputs"]["candidate"]["path"]], "Saved caller reader command differs")
    require(reader["inherited_descriptors"] == [] and not read_receipt(reader["stderr"]),
            "Saved caller reader inherited descriptors or diagnostic output")
    same(json.loads(read_receipt(reader["stdout"])), expected_reader, "Caller readback stdout differs")
    assembly_fds = assembly["inherited_descriptors"]
    require(len(assembly_fds) == 1 and type(assembly_fds[0]) is int and assembly_fds[0] >= 0,
            "Assembly input descriptor differs")
    same(assembly["command"], [tools["as"]["path"], "--64", "-o", report["observer"]["path"],
         "/proc/self/fd/" + str(assembly_fds[0])], "Assembler command differs")
    integer(report["assembly_sealing"]["seals"], ALL_SEALS, "Assembly source sealing")
    same(report["assembly_sealing"]["source_sha256"], report["input_snapshots"]["observer.S"]["sha256"],
         "Sealed assembly source differs")
    native_fds, host_fds = sealed["native_descriptors"], sealed["host_descriptors"]
    same(link["inherited_descriptors"], native_fds + host_fds, "Linker inherited descriptor order differs")
    same(link["command"], [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z",
         "max-page-size=0x1000", "-T", "/proc/self/fd/" + str(host_fds[1]), "-o", report["linked"]["path"],
         "/proc/self/fd/" + str(host_fds[0]), *["/proc/self/fd/" + str(fd) for fd in native_fds]],
         "Sealed linker command differs")
    same(undefined["command"], [tools["nm"]["path"], "-u", report["linked"]["path"]],
         "Undefined-symbol inspection differs")
    same(convert["command"], [tools["objcopy"]["path"], "-O", "elf32-i386",
         report["linked"]["path"], report["image"]["path"]], "ELF32 conversion command differs")
    require(undefined["inherited_descriptors"] == convert["inherited_descriptors"] == [],
            "Inspection or conversion inherited descriptors")
    require(all(not read_receipt(row[stream]) for row in (assembly, link, undefined, convert)
                for stream in ("stdout", "stderr")), "Unexpected host-tool diagnostic or unresolved symbol")
    return dict(journal=identity(Path(report["output"]) / "commands.json"), journalled_steps=5,
        candidate_reader_executions=1, hia_compiler_invocations=0,
        host_assembler_invocations=1, host_linker_invocations=1, host_objcopy_invocations=1,
        native_guest_executions=0, original_empty_PATH_preserved=True,
        actual_descriptor_arguments_bound=True, complete_saved_streams_reread=True)

def build(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), commands=[],
        compiler_invocations=0, native_calls=0, actual_privileged_calls=0,
        guest_executions=0, full_linux_acceptance="HOLD", **dict.fromkeys(FALSE_CLAIMS, False))
    try:
        report["retained_helpers"] = check_helpers()
        report["candidate_saved_readback"] = candidate_readback(output, args.candidate_report, report["commands"])
        original, candidate, owner, inventory, receipts = read_inputs(
            args.baseline_runtime_report, args.candidate_report, args.owner_report)
        sources, tools = source_inputs(original, candidate), tools_for(original)
        require(tools["python"] == identity(sys.executable), "Python differs from qualified baseline")
        report.update(inputs=receipts, inventory=inventory, source_inputs=sources, tools=tools,
            source_binding=author.check(), validator=identity(__file__),
            original_runtime_verifier=identity(runtime.__file__), original_default101_readback_completed=True,
            provider_binding=provider_binding(original, candidate, owner, inventory),
            prior_guest_evidence_not_credited=True)
        inputs = output / "inputs"
        inputs.mkdir()
        for name, row in receipts.items():
            (inputs / (name + ".json")).write_bytes(read_receipt(row))
        (inputs / "observer.S").write_bytes(author.BOOT.read_bytes())
        (inputs / "linker-template.ld.in").write_bytes(author.LINKER.read_bytes())
        report["input_snapshots"] = {p.name: identity(p) for p in inputs.iterdir() if p.is_file()}
        for path, row in sources.items():
            source = Path(path)
            require(source.is_relative_to(ROOT), "Source outside current pinned repository")
            target = inputs / "source" / source.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_receipt(row))
        observer = output / "observer.o"
        observer_source = inputs / "observer.S"
        with sealed_objects([observer_source], [identity(observer_source)["sha256"]]) as assembly:
            run(output, "assemble", [tools["as"]["path"], "--64", "-o", observer, assembly["paths"][0]],
                report["commands"], pass_fds=assembly["descriptors"])
            verify_originals([observer_source], assembly["payloads"])
            report["assembly_sealing"] = dict(seals=assembly["seals"],
                source_sha256=identity(observer_source)["sha256"])
        report["observer"] = identity(observer)
        report["observer_providers"] = observer_provider_bindings(inventory, observer.read_bytes())
        require(len(_observer_calls(observer.read_bytes())) == 1, "Callback must select new caller exactly once")
        linked, image, script = output / "kernel.elf", output / "kernel-multiboot.elf", output / "resolved-linker.ld"
        with sealed_objects(inventory["object_paths"], inventory["object_sha256"]) as objects:
            candidate_fd, owner_fd = objects["descriptors"][-2:]
            script.write_bytes(author.linker_bytes(candidate_fd, owner_fd))
            report["linker"] = identity(script)
            with sealed_objects([observer, script], [report["observer"]["sha256"], report["linker"]["sha256"]]) as host:
                sealing = dict(native_descriptors=list(objects["descriptors"]),
                    host_descriptors=list(host["descriptors"]),
                    candidate_descriptor=candidate_fd, candidate_selector=author.descriptor_pattern(candidate_fd),
                    owner_descriptor=owner_fd, owner_selector=author.descriptor_pattern(owner_fd),
                    native_seals=objects["seals"], observer_seals=host["seals"], linker_seals=host["seals"],
                    object_sha256=objects["sha256"])
                report["sealed_inputs"] = sealing
                report["descriptor_binding"] = descriptor_binding(sealing, inventory, script.read_bytes())
                run(output, "link", [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z",
                    "max-page-size=0x1000", "-T", host["paths"][1], "-o", linked, host["paths"][0],
                    *objects["paths"]], report["commands"], pass_fds=objects["descriptors"] + host["descriptors"])
                verify_originals([observer, script], host["payloads"])
            verify_originals(inventory["object_paths"], objects["payloads"])
        require(not run(output, "undefined", [tools["nm"]["path"], "-u", linked], report["commands"]).strip(),
                "Linked kernel has unresolved symbols")
        run(output, "convert", [tools["objcopy"]["path"], "-O", "elf32-i386", linked, image], report["commands"])
        report.update(linked=identity(linked), image=identity(image),
            executable_binding=linked_binding(original["native"], inventory, linked, image),
            observer_linked_calls=observer_linked_calls(observer.read_bytes(), linked, image))
        report["static_proofs"] = static_proofs(report)
        report["command_binding"] = command_binding(report)
        for path, row in sources.items():
            same(identity(path), row, "Source changed while linking")
        for row in tools.values():
            read_receipt(row)
        report.update(status="LINKED", preserved_object_count=101, appended_object_count=2,
            linked_object_count=103, candidate_import_count=20, candidate_external_call_sites=38,
            original_101_linked_binding_reexecuted=True, complete_sources_reread=True,
            complete_observer_bytes_bound=True, current_callback_stack_statically_bound=True,
            standalone_guest_executions=0, full_default_runtime_guest_executions=0)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    return report

def verify(report_or_path):
    if isinstance(report_or_path, (str, Path)):
        path = Path(report_or_path).resolve()
        report = json.loads(path.read_bytes())
        require(Path(report["output"]).resolve() == path.parent, "Noncanonical report output")
    else:
        report = report_or_path
    require(report["schema"] == SCHEMA and report["status"] == "LINKED", "Incomplete static composition")
    require(all(report[name] is False for name in FALSE_CLAIMS), "Static composition scope changed")
    require(all(report[name] == 0 for name in ("compiler_invocations", "native_calls", "actual_privileged_calls",
        "guest_executions", "standalone_guest_executions", "full_default_runtime_guest_executions")),
        "Unperformed execution was claimed")
    require(report["full_linux_acceptance"] == "HOLD" and report["prior_guest_evidence_not_credited"] is True,
            "Changed qualification scope")
    same(report["retained_helpers"], check_helpers(), "Retained helper derivation changed")
    same(report["source_binding"], author.check(), "Runtime source derivation changed")
    for row in report["inputs"].values():
        read_receipt(row)
    original, candidate, owner, inventory, receipts = read_inputs(
        report["inputs"]["original"]["path"], report["inputs"]["candidate"]["path"],
        report["inputs"]["owner"]["path"])
    same(receipts, report["inputs"], "Input report identities changed")
    same(inventory, report["inventory"], "Full native inventory changed")
    same(provider_binding(original, candidate, owner, inventory), report["provider_binding"],
         "Resolved provider ownership changed")
    same(source_inputs(original, candidate), report["source_inputs"], "Source closure changed")
    for name, row in report["source_inputs"].items():
        data = read_receipt(row)
        snapshot = Path(report["output"]) / "inputs/source" / Path(name).relative_to(ROOT)
        require(snapshot.read_bytes() == data, "Source snapshot differs")
    for name, row in report["input_snapshots"].items():
        require(Path(row["path"]) == Path(report["output"]) / "inputs" / name, "Snapshot escaped output")
        read_receipt(row)
    for name in ("original", "candidate", "owner"):
        require((Path(report["output"]) / "inputs" / (name + ".json")).read_bytes() ==
                read_receipt(report["inputs"][name]), "Input report snapshot differs")
    same(report["tools"], tools_for(original), "Tool selection changed")
    for row in report["tools"].values():
        read_receipt(row)
    for key in ("observer", "linker", "linked", "image", "validator", "original_runtime_verifier"):
        read_receipt(report[key])
    require(report["validator"] == identity(__file__) and
            report["original_runtime_verifier"] == identity(runtime.__file__), "Verifier identity changed")
    same(report["descriptor_binding"], descriptor_binding(report["sealed_inputs"], inventory,
         read_receipt(report["linker"])), "Sealed descriptor derivation changed")
    same(report["observer_providers"], observer_provider_bindings(inventory, read_receipt(report["observer"])),
         "Observer provider graph changed")
    require(len(_observer_calls(read_receipt(report["observer"]))) == 1, "Observer target count differs")
    same(report["observer_linked_calls"], observer_linked_calls(read_receipt(report["observer"]),
         report["linked"]["path"], report["image"]["path"]), "Linked observer calls changed")
    same(report["executable_binding"], linked_binding(original["native"], inventory,
         report["linked"]["path"], report["image"]["path"]), "Complete native byte binding changed")
    same(report["static_proofs"], static_proofs(report), "Static transport and stack proofs changed")
    same(report["command_binding"], command_binding(report), "Saved command binding changed")
    require((report["preserved_object_count"], report["appended_object_count"], report["linked_object_count"],
        report["candidate_import_count"], report["candidate_external_call_sites"]) == (101, 2, 103, 20, 38),
        "Static scope cardinality differs")
    require(all(report[key] is True for key in ("original_default101_readback_completed",
        "original_101_linked_binding_reexecuted", "complete_sources_reread",
        "complete_observer_bytes_bound", "current_callback_stack_statically_bound")),
        "Incomplete retained proof")
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-runtime-report", type=Path)
    parser.add_argument("--candidate-report", type=Path)
    parser.add_argument("--owner-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        require(not any((args.baseline_runtime_report, args.candidate_report, args.owner_report, args.output)),
                "Choose build or saved static readback")
        result = verify(args.verify_only)
    else:
        require(all((args.baseline_runtime_report, args.candidate_report, args.owner_report, args.output)),
                "Static composition requires all three saved inputs and a fresh output")
        result = build(args)
    print(json.dumps(dict(schema=SCHEMA, status=result["status"], output=result["output"],
        linked_object_count=result["linked_object_count"], guest_executions=0,
        runtime_qualified=False, default_runtime_adopted=False), sort_keys=True))

if __name__ == "__main__":
    main()
