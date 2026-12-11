#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the native resident bridge against fresh ext2 files and VFS models."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

HERE = Path(__file__).resolve().parent
MASK, CONTEXT_BYTES, STATE_AT, ARENA_AT = (1 << 64) - 1, 13536, 4512, 320
SYMBOL = 'native_vfs_resident_bridge'


def sequence():
    base = 0x600000
    rows = [
        ('open-alpha-cloexec', 2, base+32, 524288, 0, 0),
        ('open-alpha-independent', 2, base+32, 0, 0, 0),
        ('read-alpha-end-buffer', 0, 0, base+4079, 17, 0),
        ('dup-alpha', 32, 0, 0, 0, 0),
        ('read-alias', 0, 2, base+193, 31, 0),
        ('pread-alias', 17, 2, base+7, 11, 7),
        ('seek-shared-current', 8, 0, 0, 1, 0),
        ('seek-shared-near-eof', 8, 2, -9, 2, 0),
        ('read-shared-short', 0, 0, base+128, 32, 0),
        ('read-shared-eof', 0, 2, base+512, 1, 0),
        ('seek-independent-full64', 8, 1, 4294967309, 0, 0),
        ('seek-independent-start', 8, 1, 0, 0, 0),
        ('open-beta-high32', 0x13579bdf00000002, base+64, 0, 0, 0),
        ('read-beta-whole', 0, 3, base, 4096, 0),
        ('pread-empty-at-signed-limit', 17, 3, base+4096, 0, (1 << 63)-1),
        ('close-alias', 3, 2, 0, 0, 0),
        ('closed-read', 0, 2, base+80, 1, 0),
        ('close-original', 3, 0, 0, 0, 0),
        ('read-independent', 0, 1, base+333, 19, 0),
        ('close-independent', 3, 1, 0, 0, 0),
        ('close-beta', 3, 3, 0, 0, 0),
        ('reopen-alpha', 2, base+32, 0, 0, 0),
        ('read-reopened', 0, 0, base+77, 16, 0),
        ('close-reopened', 3, 0, 0, 0, 0),
        ('unsupported', 39, 0, 0, 0, 0),
    ]
    assert len(rows) == 25
    return rows


class Buffer:
    def __init__(self, content):
        self.length = len(content)
        self.pre, self.post = b'\x6d' * 32, b'\xb7' * 32
        raw = self.pre + content + self.post
        self.owner = C.create_string_buffer(raw, len(raw))
        self.pointer = C.addressof(self.owner) + 32

    def payload(self):
        assert self.owner.raw[:32] == self.pre and self.owner.raw[-32:] == self.post
        return self.owner.raw[32:-32]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','kernel-compiler-dir','views-compiler-dir',
                 'subviews-compiler-dir','disjoint-compiler-dir','capture-compiler-dir',
                 'user-frame-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args = parser.parse_args()
    root, output = HERE.parent, args.output.resolve()
    sys.path[:0] = [str(root/'tests'), str(root/'tools')]
    import ext2_vfs_bridge_build_support as build
    import ext2_vfs_host_support as host
    import ext2_vfs_fixture_support as fixtures
    import vfs_unified_dispatch_support as model_api
    import bootstrap_hia_link_disjoint as profile
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-vfs-bridge-host.v1', status='FAIL',
                  native_host_calls=0, native_import_calls=0, returned_file_bytes=0,
                  full_linux_acceptance='HOLD', cpl3_qualified=False, device_io_qualified=False,
                  compiler_profile='hepta.hia.program.disjoint.v1', cases=[])
    save = lambda: build.write_json(output/'report.json', report)
    try:
        native_build=build.build(output/'native',args)
        native=native_build['ordinary']['bridge']
        qualification=native_build['toolchains']['disjoint']
        source=build.BRIDGE_SOURCE.read_bytes()
        gate=native_build['ordinary_graph']
        paths=list(map(Path,gate['object_paths']));hashes=list(gate['object_sha256'])
        assert (gate['prelink']['objects'],gate['prelink']['records'],gate['prelink']['relocations'])==(27,62,40)
        source_paths=set(build.source_paths()) | {Path(__file__).resolve()}
        sources={str(path):build.identity(path) for path in sorted(source_paths)}
        for i,(path,row) in enumerate(sources.items()):
            target=output/'inputs'/str(i).zfill(3)/Path(path).name
            target.parent.mkdir(parents=True);target.write_bytes(Path(path).read_bytes())
        report.update(build=native,native_build=native_build,qualification=qualification,prelink=gate,
            source_inputs=sources,namespace_bytes=96,packet_offset=96,packet_bytes=224,
            arena_offset=ARENA_AT,arena_bytes=4192,state_offset=STATE_AT,state_bytes=9024,
            context_bytes=CONTEXT_BYTES,ordinary_objects=27,mixed_profile_prelink_claimed=False)
        library = C.CDLL(gate['linked']['path'])
        function = getattr(library, SYMBOL); function.argtypes = [C.c_void_p,C.c_size_t]*3; function.restype=C.c_uint64
        importer = library.ext2_vfs_import; importer.argtypes=[C.c_void_p,C.c_size_t]*3; importer.restype=C.c_uint64
        shared = Path(gate['linked']['path']).read_bytes(); elf=build.object_elf(shared)
        load_base=C.cast(function,C.c_void_p).value-elf['symbols'][SYMBOL]['value']
        text=elf['sections']['.text']
        loaded=lambda:C.string_at(load_base+text['address'],text['size'])
        assert loaded()==text['data']
        frozen=time.monotonic_ns(); report['native_frozen_monotonic_ns']=frozen
        trace=gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8')
        def record(row):
            trace.write(json.dumps({key:(value.hex() if isinstance(value,bytes) else value)
                                    for key,value in row.items()},sort_keys=True)+'\n')
        # Fresh ext2 fixtures are independently authored and debugfs-dumped only
        # after the exact native shared image and every provider have frozen.
        for bs in (1024,4096):
            fixture=fixtures.generate_image(output/('disk-'+str(bs)),bs,128 if bs==1024 else 256,1,
                frozen_monotonic_ns=frozen,block_count=4194304//bs)
            image=Buffer(Path(fixture['image']).read_bytes()); image_before=image.owner.raw
            for case, first, second in (
                ('populated','/vfs/alpha.bin','/vfs/beta.bin'),
                ('empty-sparse','/vfs/empty','/vfs/sparse.bin')):
                contents=[Path(fixture['files'][path]['payload_path']).read_bytes() for path in (first,second)]
                for path,data in zip((first,second),contents):
                    assert build.sha(data)==fixture['files'][path]['sha256']
                model=host.imported_model(*contents)
                context=Buffer(host.namespace()+b'\xa3'*224+b'\xc6'*4192+bytes(9024))
                query=Buffer(host.import_request(first,second)); query_before=query.owner.raw
                before=context.payload()
                actual=int(importer(image.pointer,image.length,query.pointer,query.length,
                                    context.pointer+STATE_AT,9024))
                expected=before[:STATE_AT]+host.canonical(model)
                assert actual==0 and context.payload()==expected
                assert query.owner.raw==query_before and image.owner.raw==image_before
                report['native_import_calls']+=1
                record(dict(kind='import',block_size=bs,case=case,first=first,second=second,
                            query=query.payload(),before_context=before,after_context=context.payload(),
                            expected_context=expected,result=actual))
                count=0; returned=0
                for ordinal,(label,nr,a,b,c,d) in enumerate(sequence()):
                    user_bytes=bytearray(bytes([0x80+ordinal])*4096)
                    user_bytes[32:40]=b'alpha\0\0\0'; user_bytes[64:72]=b'beta\0\0\0\0'
                    user=Buffer(bytes(user_bytes)); before_user=user.owner.raw
                    saved=Buffer(host.saved_registers(nr,a,b,c,d)); before_saved=saved.owner.raw
                    before_context=context.payload()
                    staged=bytes(user_bytes)+before_context[ARENA_AT+4096:STATE_AT]
                    wanted, packet, arena, state=model_api.model_result(model,
                        saved.payload()+host.namespace(),staged,before_context[STATE_AT:])
                    wanted_context=host.namespace()+packet+arena+state
                    assert len(wanted_context)==CONTEXT_BYTES
                    actual=int(function(saved.pointer,128,user.pointer,4096,context.pointer,CONTEXT_BYTES))
                    assert actual==wanted,(bs,case,label,'result',hex(actual),hex(wanted))
                    assert saved.owner.raw==before_saved,(bs,case,label,'saved input')
                    assert user.payload()==arena[:4096],(bs,case,label,'complete user buffer')
                    assert context.payload()==wanted_context,(bs,case,label,'complete context')
                    assert context.payload()[:96]==host.namespace()
                    if nr in (0,17) and wanted<1<<63: returned+=wanted
                    record(dict(kind='bridge',block_size=bs,case=case,ordinal=ordinal,label=label,
                        saved=saved.payload(),before_user=before_user[32:-32],after_user=user.payload(),
                        expected_user=arena[:4096],before_context=before_context,
                        after_context=context.payload(),expected_context=wanted_context,
                        result=actual,expected_result=wanted,all_external_canaries_unchanged=True))
                    count+=1
                assert image.owner.raw==image_before
                report['native_host_calls']+=count;report['returned_file_bytes']+=returned
                report['cases'].append(dict(block_size=bs,case=case,fixture=fixture,bridge_calls=count,
                    imported_bytes=sum(map(len,contents)),returned_file_bytes=returned,
                    every_saved_input_unchanged=True,every_namespace_unchanged=True,
                    every_context_and_user_byte_compared=True,immutable_image_bytes_compared=image.length,
                    final_context_sha256=build.sha(context.payload())))
                save()
        # Exact-size validation is part of this new bridge's ordinary ABI.
        # All buffers remain allocated; no fault or inaccessible-root case is used.
        saved=Buffer(host.saved_registers(0,0,0x600000,0));user=Buffer(b'\x88'*4096)
        context=Buffer(host.namespace()+b'\x44'*224+b'\x55'*4192+host.canonical(host.imported_model(b'',b'')))
        shapes=[]
        for axis,lengths in enumerate(((127,129),(4095,4097),(13535,13537))):
            for length in lengths:
                sizes=[128,4096,CONTEXT_BYTES];sizes[axis]=length
                before=(saved.owner.raw,user.owner.raw,context.owner.raw)
                result=int(function(saved.pointer,sizes[0],user.pointer,sizes[1],context.pointer,sizes[2]))
                assert result==(MASK-21) and before==(saved.owner.raw,user.owner.raw,context.owner.raw)
                shapes.append(dict(lengths=sizes,result=result,all_input_output_bytes_unchanged=True))
                record(dict(kind='shape',lengths=sizes,result=result,saved=saved.payload(),
                    user=user.payload(),context=context.payload(),all_input_output_bytes_unchanged=True))
        trace.close()
        assert loaded()==text['data'] and Path(gate['linked']['path']).read_bytes()==shared
        assert {path:build.identity(path) for path in sources}==sources
        build.verify_build(native_build)
        assert profile.validate_compiler(args.disjoint_compiler_dir)==qualification
        assert all(build.sha(path.read_bytes())==digest for path,digest in zip(paths,hashes,strict=True))
        assert build.BRIDGE_SOURCE.read_bytes()==source
        report.update(status='PASS',shape_calls=shapes,shape_refusals=len(shapes),
            total_native_calls=report['native_host_calls']+report['native_import_calls']+len(shapes),
            loaded_native_text_bytes=text['size'],loaded_native_text_sha256=build.sha(text['data']),
            complete_loaded_text_compared_before_and_after=True,all_source_and_provider_inputs_reread=True,
            trace=build.identity(output/'calls.jsonl.gz'))
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        if 'trace' in locals() and not trace.closed:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','native_host_calls','native_import_calls',
                                                'shape_refusals','total_native_calls','returned_file_bytes')}))


if __name__=='__main__':
    main()
