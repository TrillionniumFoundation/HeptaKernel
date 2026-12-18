#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged core verifier through bounded XZ decoding.

The archived verifier is pinned byte-for-byte. Only its tar input factory is
wrapped: lzma.LZMAFile caps decompressed reads, and tar receives raw bytes.
Archive members, manifest, original snapshots and qualification reports are
never rewritten. No native or guest code is executed.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager, redirect_stdout
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import resource
import sys
import tarfile

EXPECTED_HELPER_SHA = 'e77074494227cf777f10fae7f42ac65f5d7d088c2876b75fd20fe513ed473fd9'
RAW_BUFFER_BYTES = 65536


class Tee:
    def __init__(self, *handles): self.handles=handles
    def write(self, value):
        for handle in self.handles: handle.write(value)
        self.flush()
        return len(value)
    def flush(self):
        for handle in self.handles: handle.flush()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    args=parser.parse_args()
    archive=args.archive.resolve();manifest=args.manifest.resolve();work=args.work.resolve()
    work.mkdir(parents=True,exist_ok=False)
    helper_path=Path(__file__).resolve().with_name('archive_core.py')
    raw=helper_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==EXPECTED_HELPER_SHA
    spec=importlib.util.spec_from_file_location('immutable_archive_core',helper_path)
    helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
    helper_before=helper.identity(helper_path)
    original_open=tarfile.open
    trailer=dict(compressed_stream_drained=False,unbuffered_tar_trailer_zero=False)

    @contextmanager
    def bounded_open(name, mode, **options):
        assert mode=='r|xz' and 'fileobj' not in options
        options.pop('bufsize',None)
        with lzma.LZMAFile(name,'rb') as decoded:
            with original_open(fileobj=decoded,mode='r|',bufsize=RAW_BUFFER_BYTES,**options) as reader:
                yield reader
                assert not any(reader.fileobj.buf),'nonzero buffered tar trailer'
            while True:
                tail=decoded.read(RAW_BUFFER_BYTES)
                if not tail:break
                assert not any(tail),'nonzero trailing tar payload'
            trailer.update(compressed_stream_drained=True,unbuffered_tar_trailer_zero=True)

    log_path=work/'readback.log'
    with log_path.open('x') as log,redirect_stdout(Tee(sys.stdout,log)):
        helper.tarfile.open=bounded_open
        try:checked=helper.verify_part(archive,manifest,work)
        finally:helper.tarfile.open=original_open
        assert helper.identity(helper_path)==helper_before
        assert all(trailer.values())
        result=dict(checked,schema='heptakernel.runtime91-evidence-core-bounded-readback.v1',
            archived_verifier=helper_before,readback_wrapper=helper.identity(Path(__file__)),
            bounded_raw_tar_buffer_bytes=RAW_BUFFER_BYTES,
            xz_decoder_output_limited_by_requested_read_size=True,
            complete_xz_integrity_check_and_zero_tar_trailer_verified=True,
            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            archive_recreated=False,archive_or_manifest_modified=False,
            original_source_reread_pending=True,guest_executions=0,full_linux_acceptance='HOLD')
        output=archive.with_name(archive.name.removesuffix('.tar.xz')+'.readback.json')
        helper.write_json(output,result)
        print(json.dumps(dict(status='PASS',readback=helper.identity(output),
            archive=checked['archive'],members=checked['members'],peak_rss_kib=result['peak_rss_kib']),sort_keys=True),flush=True)


if __name__=='__main__':main()
