#!/usr/bin/python3.13
"""Preserve already observed selected bitmap/time outputs; never run a subject."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tarfile
import traceback

ROOT = Path("/tmp/heptakernel-hia-bitmap-time-library-8180-01")
CAPTURE = Path("/tmp/heptakernel-hia-bitmap-time-library-actual-custody-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "baseline/build_hia_libraries.py",
    "bytes": 33005,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
    "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
  },
  {
    "relative_path": "baseline/scalar-three-components.json",
    "bytes": 6841,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
    "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
  },
  {
    "relative_path": "builder-source-relation.json",
    "bytes": 1421,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "6e7d8d29e8925b8fced354421458e0f50004f03cbb35b604040ce696b17728a8",
    "git_blob": "fe110f63f1114b1df4030422a0bd478e7e6a0942"
  },
  {
    "relative_path": "current-execution-request.json",
    "bytes": 11737,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "32eb840762c6b7d04f040dbdc3ed6a93035569e1c17b969f80bd6b60937ed2fe",
    "git_blob": "fa3eaeff0c7e6b1a0e20c2343a7426bdfd97a705"
  },
  {
    "relative_path": "fixed-object-reconstruction.json",
    "bytes": 10724,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "4880493ae62e1510ec243c0b6c8ebd3d85fde22260f9e03204ef8ec49543560f",
    "git_blob": "b6721dcdf037f1ff38fd26c703829d383fd2ba4d"
  },
  {
    "relative_path": "fixture-output-01/report.json",
    "bytes": 32444,
    "mode": 420,
    "allocated_bytes": 32768,
    "sha256": "fd0607a35ab82f2438fad9cdd5f8f84a4a8264b227c7b95386aabe864d520568",
    "git_blob": "6d220af47222a689c0c68018f71c64fd2cec268a"
  },
  {
    "relative_path": "fixture-plan.json",
    "bytes": 5471,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "ae33d78c6bfb5feaecd2004999b4ff4b167dbb4b3918cbc5c261d15b3d3deced",
    "git_blob": "5556f6fb96203d81711ccfff75d9353a7968d94c"
  },
  {
    "relative_path": "fixture_once.py",
    "bytes": 29521,
    "mode": 384,
    "allocated_bytes": 32768,
    "sha256": "e5d1451e189d9e1263fbd72014e19533bd175e9accea8ec20e953ee594f0f375",
    "git_blob": "9cabf4da7a480e137d6734f66dd1b3563dbfc35b"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-copy-complement-packed/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-copy-complement-packed/compile-1.stdout",
    "bytes": 8248,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "724eb72dcace68f1eea65af9d63a650d54295bf7d37cf88e64f40ffc717fed77",
    "git_blob": "02fa8ddd04417dc69657a425773340173fd649ad"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-copy-complement-packed/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-copy-complement-packed/compile-2.stdout",
    "bytes": 8248,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "724eb72dcace68f1eea65af9d63a650d54295bf7d37cf88e64f40ffc717fed77",
    "git_blob": "02fa8ddd04417dc69657a425773340173fd649ad"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-copy-complement-packed/source.hepta.in",
    "bytes": 6896,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "fe0b516b5c93820a9b26b465f2a403185944f4dda596be59b6b47d90effdd322",
    "git_blob": "1b2de6a5d6060ff20f0f03786ec03b70f9779062"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-empty-full/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-empty-full/compile-1.stdout",
    "bytes": 2712,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "abf9b339277a44f63d54ac92ef36d3ff8da635254e76ee5ad77bb5752cf1f9a3",
    "git_blob": "e1c5a67270ddbb6ed6f9c5551cc59ad27c8df27e"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-empty-full/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-empty-full/compile-2.stdout",
    "bytes": 2712,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "abf9b339277a44f63d54ac92ef36d3ff8da635254e76ee5ad77bb5752cf1f9a3",
    "git_blob": "e1c5a67270ddbb6ed6f9c5551cc59ad27c8df27e"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-empty-full/source.hepta.in",
    "bytes": 878,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "5c811282da53a49a9a9b53fe44a84a7b058e6fbaca842118166a8e9d0e3565a4",
    "git_blob": "c1025f294f7a5a8fe338b0d8a59ebd3982d9288a"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-initialize/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-initialize/compile-1.stdout",
    "bytes": 3200,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d8d23cc49a436da0e85aba6ea6cc311fd62019dcf94d3d7e33a65494e4efe8cf",
    "git_blob": "feaf079097eeaa70fd04db921c5c807ce3f8ec47"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-initialize/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-initialize/compile-2.stdout",
    "bytes": 3200,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d8d23cc49a436da0e85aba6ea6cc311fd62019dcf94d3d7e33a65494e4efe8cf",
    "git_blob": "feaf079097eeaa70fd04db921c5c807ce3f8ec47"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-initialize/source.hepta.in",
    "bytes": 2548,
    "mode": 256,
    "allocated_bytes": 4096,
    "sha256": "d333965ea659cc1bc182117060d0a2683b524fd1aaa5628e925f89dc08c18bc6",
    "git_blob": "b77f33f0e37961585136dcc7b9e28d9f817f00e0"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-logic-inplace-words/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-logic-inplace-words/compile-1.stdout",
    "bytes": 5096,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "52cfcbf87aed775d8185c74fb2d9e06f2c9acfdc24fcc6d80513ec3f947a75d9",
    "git_blob": "024f140030d1f9beffe8592934bfd432a399d7fb"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-logic-inplace-words/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-logic-inplace-words/compile-2.stdout",
    "bytes": 5096,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "52cfcbf87aed775d8185c74fb2d9e06f2c9acfdc24fcc6d80513ec3f947a75d9",
    "git_blob": "024f140030d1f9beffe8592934bfd432a399d7fb"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-logic-inplace-words/source.hepta.in",
    "bytes": 4178,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "a44b252acc168a1383ac4811a8430af06bdff758c5207219ff4eaae8294127c1",
    "git_blob": "862977179e4737fd3d1b7e1212e65492196daab2"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-range-packed/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-range-packed/compile-1.stdout",
    "bytes": 5160,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "1774e437351271618671d6f6e5901a56f474de032dd5763ae170345a5c2e58b5",
    "git_blob": "e7650132ab28b28f1f639603eb8adad465839503"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-range-packed/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-range-packed/compile-2.stdout",
    "bytes": 5160,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "1774e437351271618671d6f6e5901a56f474de032dd5763ae170345a5c2e58b5",
    "git_blob": "e7650132ab28b28f1f639603eb8adad465839503"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-range-packed/source.hepta.in",
    "bytes": 5133,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "93f1b4e206fb4a882308c9958a774181714264a51449596428c6102bf2346566",
    "git_blob": "216f53fb8cb944420a3a355e2905f3febd26cd20"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-shift-inplace-packed/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-shift-inplace-packed/compile-1.stdout",
    "bytes": 11056,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "dd3dc93d08e06a40b7d33fb46a386fe4b45389642e61319b942b1f3582a9abb6",
    "git_blob": "56c4211475a2ea9c4705ebdaff706d3ca285fa14"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-shift-inplace-packed/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-shift-inplace-packed/compile-2.stdout",
    "bytes": 11056,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "dd3dc93d08e06a40b7d33fb46a386fe4b45389642e61319b942b1f3582a9abb6",
    "git_blob": "56c4211475a2ea9c4705ebdaff706d3ca285fa14"
  },
  {
    "relative_path": "ordinary-output-01/bitmap-shift-inplace-packed/source.hepta.in",
    "bytes": 11644,
    "mode": 256,
    "allocated_bytes": 12288,
    "sha256": "c6b9b946cc0ff3c7d01ac705b7d6cc120db3970240f3c2aa209968b10a482be2",
    "git_blob": "3d0e2796f02bae2b131c1ace0fc85e630893b9f4"
  },
  {
    "relative_path": "ordinary-output-01/compiler",
    "bytes": 810457,
    "mode": 320,
    "allocated_bytes": 811008,
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f"
  },
  {
    "relative_path": "ordinary-output-01/find-bit/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/find-bit/compile-1.stdout",
    "bytes": 6608,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "6f34813e65f7002f91fd87c899dd52721cd36c22776e31e8b8188c98b08315de",
    "git_blob": "ff34ebe1b23e01ae9e699aa2371f497449efd5f3"
  },
  {
    "relative_path": "ordinary-output-01/find-bit/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/find-bit/compile-2.stdout",
    "bytes": 6608,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "6f34813e65f7002f91fd87c899dd52721cd36c22776e31e8b8188c98b08315de",
    "git_blob": "ff34ebe1b23e01ae9e699aa2371f497449efd5f3"
  },
  {
    "relative_path": "ordinary-output-01/find-bit/source.hepta.in",
    "bytes": 6205,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
    "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88"
  },
  {
    "relative_path": "ordinary-output-01/manifest.json",
    "bytes": 21960,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "91f28738a878dbf79a038d302a8a746699088a35fcfc39cb30dd50ef8203d132",
    "git_blob": "a3dd1c045105eeb33873f412500c51a62fbf8ee2"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-copy-complement-packed.o",
    "bytes": 8248,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "724eb72dcace68f1eea65af9d63a650d54295bf7d37cf88e64f40ffc717fed77",
    "git_blob": "02fa8ddd04417dc69657a425773340173fd649ad"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-empty-full.o",
    "bytes": 2712,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "abf9b339277a44f63d54ac92ef36d3ff8da635254e76ee5ad77bb5752cf1f9a3",
    "git_blob": "e1c5a67270ddbb6ed6f9c5551cc59ad27c8df27e"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-initialize.o",
    "bytes": 3200,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d8d23cc49a436da0e85aba6ea6cc311fd62019dcf94d3d7e33a65494e4efe8cf",
    "git_blob": "feaf079097eeaa70fd04db921c5c807ce3f8ec47"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-logic-inplace-words.o",
    "bytes": 5096,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "52cfcbf87aed775d8185c74fb2d9e06f2c9acfdc24fcc6d80513ec3f947a75d9",
    "git_blob": "024f140030d1f9beffe8592934bfd432a399d7fb"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-range-packed.o",
    "bytes": 5160,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "1774e437351271618671d6f6e5901a56f474de032dd5763ae170345a5c2e58b5",
    "git_blob": "e7650132ab28b28f1f639603eb8adad465839503"
  },
  {
    "relative_path": "ordinary-output-01/objects/bitmap-shift-inplace-packed.o",
    "bytes": 11056,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "dd3dc93d08e06a40b7d33fb46a386fe4b45389642e61319b942b1f3582a9abb6",
    "git_blob": "56c4211475a2ea9c4705ebdaff706d3ca285fa14"
  },
  {
    "relative_path": "ordinary-output-01/objects/find-bit.o",
    "bytes": 6608,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "6f34813e65f7002f91fd87c899dd52721cd36c22776e31e8b8188c98b08315de",
    "git_blob": "ff34ebe1b23e01ae9e699aa2371f497449efd5f3"
  },
  {
    "relative_path": "ordinary-output-01/objects/time-predicates.o",
    "bytes": 7936,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "7b4a6c80d082ac53164cabf2f49b0d86e6116e14675b0838c74b1938229ae5b5",
    "git_blob": "b38e3750cb4dcdb10f8755ed76340e36ab9efe65"
  },
  {
    "relative_path": "ordinary-output-01/report.json",
    "bytes": 50557,
    "mode": 384,
    "allocated_bytes": 53248,
    "sha256": "50a8b787308246cdc1900ec40a35809cd8e742ffa6c1483d868a5e76dbabe012",
    "git_blob": "517e8f597e9911f858b061ca0101f12bfc68867a"
  },
  {
    "relative_path": "ordinary-output-01/time-predicates/compile-1.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/time-predicates/compile-1.stdout",
    "bytes": 7936,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "7b4a6c80d082ac53164cabf2f49b0d86e6116e14675b0838c74b1938229ae5b5",
    "git_blob": "b38e3750cb4dcdb10f8755ed76340e36ab9efe65"
  },
  {
    "relative_path": "ordinary-output-01/time-predicates/compile-2.stderr",
    "bytes": 0,
    "mode": 384,
    "allocated_bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "relative_path": "ordinary-output-01/time-predicates/compile-2.stdout",
    "bytes": 7936,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "7b4a6c80d082ac53164cabf2f49b0d86e6116e14675b0838c74b1938229ae5b5",
    "git_blob": "b38e3750cb4dcdb10f8755ed76340e36ab9efe65"
  },
  {
    "relative_path": "ordinary-output-01/time-predicates/source.hepta.in",
    "bytes": 4788,
    "mode": 256,
    "allocated_bytes": 8192,
    "sha256": "f3e974cb000bd0840f3dd8162e77f3a7c46274654888855250422b8e6ea301d4",
    "git_blob": "19fa2ecba1161d327b310280e9103b04ff422fdf"
  },
  {
    "relative_path": "preflight-report.json",
    "bytes": 32071,
    "mode": 384,
    "allocated_bytes": 32768,
    "sha256": "81a5ab387f67e96e8fcb1cc11cadf2e48ead9f02e0c0f5440adb83646cae3340",
    "git_blob": "dd4f04bb83fe49869d3b53f65617ed70395f3f39"
  },
  {
    "relative_path": "preflight_inputs.py",
    "bytes": 31705,
    "mode": 384,
    "allocated_bytes": 32768,
    "sha256": "bb7b1640e340377cc65ec9944c8bf5d8e5c63e7897258899deb9878294f7e930",
    "git_blob": "f0c174e6d9cd68a2a33a0d791f10992eb0cb5e55"
  },
  {
    "relative_path": "qualification-binding.json",
    "bytes": 34100,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "5e4ea1fcfcaef44c39d2a7c9fafbd5da599b903e43f900180202b7a196fb00f0",
    "git_blob": "969445eef179d80a352ff67bf6acfcb28b5d040d"
  },
  {
    "relative_path": "qualification-recovery-report.json",
    "bytes": 34231,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
    "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
  },
  {
    "relative_path": "repo/compatibility/hia-bitmap-time-library-components.json",
    "bytes": 21960,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "91f28738a878dbf79a038d302a8a746699088a35fcfc39cb30dd50ef8203d132",
    "git_blob": "a3dd1c045105eeb33873f412500c51a62fbf8ee2"
  },
  {
    "relative_path": "repo/compatibility/hia-library-components.json",
    "bytes": 16096,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "repo/docs/build.md",
    "bytes": 70883,
    "mode": 384,
    "allocated_bytes": 73728,
    "sha256": "04bd7bc6bc01efb698751f795e401c6b0534a5c72a7e384f065ba6b042e93d8d",
    "git_blob": "92b7cc4bd3085fdc4978e5dc094ba57177077ce3"
  },
  {
    "relative_path": "repo/src/linux_bitmap_copy_complement_packed.hepta.in",
    "bytes": 6896,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "fe0b516b5c93820a9b26b465f2a403185944f4dda596be59b6b47d90effdd322",
    "git_blob": "1b2de6a5d6060ff20f0f03786ec03b70f9779062"
  },
  {
    "relative_path": "repo/src/linux_bitmap_empty_full.hepta.in",
    "bytes": 878,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "5c811282da53a49a9a9b53fe44a84a7b058e6fbaca842118166a8e9d0e3565a4",
    "git_blob": "c1025f294f7a5a8fe338b0d8a59ebd3982d9288a"
  },
  {
    "relative_path": "repo/src/linux_bitmap_initialize.hepta.in",
    "bytes": 2548,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d333965ea659cc1bc182117060d0a2683b524fd1aaa5628e925f89dc08c18bc6",
    "git_blob": "b77f33f0e37961585136dcc7b9e28d9f817f00e0"
  },
  {
    "relative_path": "repo/src/linux_bitmap_logic_inplace_words.hepta.in",
    "bytes": 4178,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "a44b252acc168a1383ac4811a8430af06bdff758c5207219ff4eaae8294127c1",
    "git_blob": "862977179e4737fd3d1b7e1212e65492196daab2"
  },
  {
    "relative_path": "repo/src/linux_bitmap_range_packed.hepta.in",
    "bytes": 5133,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "93f1b4e206fb4a882308c9958a774181714264a51449596428c6102bf2346566",
    "git_blob": "216f53fb8cb944420a3a355e2905f3febd26cd20"
  },
  {
    "relative_path": "repo/src/linux_bitmap_shift_inplace_packed.hepta.in",
    "bytes": 11644,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "c6b9b946cc0ff3c7d01ac705b7d6cc120db3970240f3c2aa209968b10a482be2",
    "git_blob": "3d0e2796f02bae2b131c1ace0fc85e630893b9f4"
  },
  {
    "relative_path": "repo/src/linux_find_bit.hepta.in",
    "bytes": 6205,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
    "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88"
  },
  {
    "relative_path": "repo/src/linux_time_predicates.hepta.in",
    "bytes": 4788,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "f3e974cb000bd0840f3dd8162e77f3a7c46274654888855250422b8e6ea301d4",
    "git_blob": "19fa2ecba1161d327b310280e9103b04ff422fdf"
  },
  {
    "relative_path": "repo/tools/build_hia_libraries.py",
    "bytes": 33011,
    "mode": 384,
    "allocated_bytes": 36864,
    "sha256": "415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f",
    "git_blob": "9409ff448da41343935c761ab458cefb1dce706a"
  },
  {
    "relative_path": "repo/tools/hia_libraries.mk",
    "bytes": 1101,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
    "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
  },
  {
    "relative_path": "request-source-relation.json",
    "bytes": 23674,
    "mode": 384,
    "allocated_bytes": 24576,
    "sha256": "90a5d366bc5ef06b3eb7e82b8d976a557ea8961f81c4f798f190b05e34cb647d",
    "git_blob": "cfb100f5539a2604b10695cc1f2e0317bd3a6e4c"
  },
  {
    "relative_path": "saved-objects/bitmap-copy-complement-packed.o.b64",
    "bytes": 11001,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "22312c0d1338966944fd7ce6f1bf3900bebebe83b6318714dc6875faf776980d",
    "git_blob": "5d6ab4e03fa194208ffaf35c2ae1f971e0f53d8e"
  },
  {
    "relative_path": "saved-objects/bitmap-empty-full.o.b64",
    "bytes": 3617,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "c3e7957ac0681e2e6f1e89ce1f59a7fd065fe7e526183f989a6a9e2d42a465c4",
    "git_blob": "86df726afd87204b0261538bc09c9053289012ec"
  },
  {
    "relative_path": "saved-objects/bitmap-initialize.o.b64",
    "bytes": 4269,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "246d23cf01e8fee49671812b56faa42401c267cfa46ba79c8af6856341e5dc39",
    "git_blob": "167102ac3662545060122daf246076fb27889f1c"
  },
  {
    "relative_path": "saved-objects/bitmap-logic-inplace-words.o.b64",
    "bytes": 6797,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "81793a6392d1a29ddaada0ffe443541220e40167d33029eca466f048df8e7eef",
    "git_blob": "f64b933a963b1302702ca414e7a155c903128279"
  },
  {
    "relative_path": "saved-objects/bitmap-range-packed.o.b64",
    "bytes": 6881,
    "mode": 384,
    "allocated_bytes": 8192,
    "sha256": "32637be1420ecb635e6219b311b97f3d99e8ab9d7576fb70b2607b59d6b8ae4d",
    "git_blob": "e55a4359900dcf0f55627ea59a301dd58207c67c"
  },
  {
    "relative_path": "saved-objects/bitmap-shift-inplace-packed.o.b64",
    "bytes": 14745,
    "mode": 384,
    "allocated_bytes": 16384,
    "sha256": "3ad6a3244f0f45a0ea099bc85f054a0542e6bab795eb3b5f9b644a6bbf235d75",
    "git_blob": "786e510f6da42f5d199f235777f9d43cc82b4087"
  },
  {
    "relative_path": "saved-objects/find-bit.o.b64",
    "bytes": 8813,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "3f6850b0402ef1de8ca6c4326bef4b8b5fb9528450a768a9363f8011ed185a29",
    "git_blob": "427c5f2858c11a2b79ccc8ac4d818e85afb86099"
  },
  {
    "relative_path": "saved-objects/time-predicates.o.b64",
    "bytes": 10585,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "c9c42ec71745c090c094b5d9ed231dc8fca9c5de386617fd45c7067e0419cdb9",
    "git_blob": "99a90e2fa699d7f2a6d31eb33dcc3efc1bf15fe1"
  },
  {
    "relative_path": "source-inputs.json",
    "bytes": 18563,
    "mode": 384,
    "allocated_bytes": 20480,
    "sha256": "905b1efd43b6d787c28695d422179759fa301e841ae917c9a1cf4b86170df66b",
    "git_blob": "0042e326dcd24d24da7bbfff08f37e112ee988a4"
  },
  {
    "relative_path": "source-ready.json",
    "bytes": 10062,
    "mode": 384,
    "allocated_bytes": 12288,
    "sha256": "c9aeddfc587d2ab170f7f593e0f4ad922bda66190640586f2e3a935fbfb456ab",
    "git_blob": "4244a869c85d6b8c5ee4d69ac34d3f1b4bc795ee"
  },
  {
    "relative_path": "source-stage-start.json",
    "bytes": 974,
    "mode": 384,
    "allocated_bytes": 4096,
    "sha256": "d87ece31a31c4f5d683820ff7023d0f8322c2c829f0af52ca4d6573287343117",
    "git_blob": "6e827a9821d84d9cc3233bb1f36e0d5b01b72bbb"
  }
]''')
OLD_INPUT_PATHS = json.loads(r'''[
  "baseline/build_hia_libraries.py",
  "baseline/scalar-three-components.json",
  "builder-source-relation.json",
  "current-execution-request.json",
  "fixed-object-reconstruction.json",
  "fixture-plan.json",
  "fixture_once.py",
  "preflight-report.json",
  "preflight_inputs.py",
  "qualification-binding.json",
  "qualification-recovery-report.json",
  "repo/compatibility/hia-bitmap-time-library-components.json",
  "repo/compatibility/hia-library-components.json",
  "repo/docs/build.md",
  "repo/src/linux_bitmap_copy_complement_packed.hepta.in",
  "repo/src/linux_bitmap_empty_full.hepta.in",
  "repo/src/linux_bitmap_initialize.hepta.in",
  "repo/src/linux_bitmap_logic_inplace_words.hepta.in",
  "repo/src/linux_bitmap_range_packed.hepta.in",
  "repo/src/linux_bitmap_shift_inplace_packed.hepta.in",
  "repo/src/linux_find_bit.hepta.in",
  "repo/src/linux_time_predicates.hepta.in",
  "repo/tools/build_hia_libraries.py",
  "repo/tools/hia_libraries.mk",
  "request-source-relation.json",
  "saved-objects/bitmap-copy-complement-packed.o.b64",
  "saved-objects/bitmap-empty-full.o.b64",
  "saved-objects/bitmap-initialize.o.b64",
  "saved-objects/bitmap-logic-inplace-words.o.b64",
  "saved-objects/bitmap-range-packed.o.b64",
  "saved-objects/bitmap-shift-inplace-packed.o.b64",
  "saved-objects/find-bit.o.b64",
  "saved-objects/time-predicates.o.b64",
  "source-inputs.json",
  "source-ready.json",
  "source-stage-start.json"
]''')
EXPECTED_TOOLS = json.loads(r'''[
  {
    "path": "/usr/bin/python3.13",
    "requested_path": "/usr/bin/python3.13",
    "role": "python",
    "bytes": 6832784,
    "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9",
    "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea",
    "mode": 493,
    "allocated_bytes": 6836224
  },
  {
    "path": "/usr/bin/make",
    "requested_path": "/usr/bin/make",
    "role": "make",
    "bytes": 278448,
    "sha256": "8a229baf64671988cfb5af43ba3070c6ce7214cf32bcf96155115559d1466fa7",
    "git_blob": "01f9a02f178d5c322576bbeb14f27d1ac7e978aa",
    "mode": 493,
    "allocated_bytes": 278528
  },
  {
    "path": "/usr/bin/bash",
    "requested_path": "/usr/bin/bash",
    "role": "bash",
    "bytes": 1298416,
    "sha256": "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f",
    "git_blob": "f486ce392509734fbb14849290d2e397c380ff54",
    "mode": 493,
    "allocated_bytes": 1298432
  },
  {
    "path": "/usr/bin/dash",
    "requested_path": "/bin/sh",
    "role": "make_shell",
    "bytes": 129736,
    "sha256": "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7",
    "git_blob": "965067be6aaf758adf88a3ff5539f41b25770579",
    "mode": 493,
    "allocated_bytes": 131072
  },
  {
    "path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "requested_path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "role": "original_compiler",
    "bytes": 810457,
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f",
    "mode": 384,
    "allocated_bytes": 811008
  }
]''')
ROOT_EXECUTION_TEXT = r'''{
  "schema": "heptakernel.bitmap-time-eight-original-execution.v1",
  "status": "PASS",
  "frozen_request": {
    "git_blob": "fa3eaeff0c7e6b1a0e20c2343a7426bdfd97a705"
  },
  "preflight_commit": "e5e8b32a8d36fe1a56ec7b688ceb33aeb86c972c",
  "root_current_read": {
    "chunk_id": "4321ee",
    "wall_time_seconds": 0.234239039,
    "exit_code": 0,
    "original_token_count": 134,
    "output": "{\"available_bytes\": 825483264, \"both_outputs_absent\": true, \"exact_file_and_directory_sets\": true, \"input_files\": 35, \"preflight\": {\"bytes\": 32071, \"git_blob\": \"dd4f04bb83fe49869d3b53f65617ed70395f3f39\", \"sha256\": \"81a5ab387f67e96e8fcb1cc11cadf2e48ead9f02e0c0f5440adb83646cae3340\"}, \"qualification_files\": 49, \"report_retained\": true, \"required_available_bytes\": 402653184, \"schema\": \"heptakernel.root-bitmap-time-live-read.v1\", \"status\": \"PASS\", \"subject_calls\": 0, \"tools\": 5, \"whole_bytes_modes_paths_inodes_and_input_times\": true}\n"
  },
  "fixture": {
    "tool_request": {
      "cmd": "/usr/bin/python3.13 -I -S -B /tmp/heptakernel-hia-bitmap-time-library-8180-01/fixture_once.py --repo /tmp/heptakernel-hia-bitmap-time-library-8180-01/repo --baseline /tmp/heptakernel-hia-bitmap-time-library-8180-01/baseline --objects /tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects --output /tmp/heptakernel-hia-bitmap-time-library-8180-01/fixture-output-01",
      "workdir": "/tmp/heptakernel-hia-bitmap-time-library-8180-01",
      "shell": "/usr/bin/bash",
      "login": false,
      "yield_time_ms": 1000,
      "max_output_tokens": 10000
    },
    "original_tool_response": {
      "chunk_id": "ee5766",
      "wall_time_seconds": 0.149852095,
      "exit_code": 0,
      "original_token_count": 54,
      "output": "{\"Popen_attempts\": 0, \"actual_HIA_compiler_calls\": 0, \"actual_cases\": 51, \"actual_subprocess_calls\": 0, \"report\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/fixture-output-01/report.json\", \"status\": \"PASS\"}\n"
    },
    "report": {
      "bytes": 32444,
      "sha256": "fd0607a35ab82f2438fad9cdd5f8f84a4a8264b227c7b95386aabe864d520568",
      "git_blob": "6d220af47222a689c0c68018f71c64fd2cec268a"
    },
    "full_original_report_reader": {
      "chunk_id": "852362",
      "exit_code": 0
    },
    "cases": 51,
    "accepted": 17,
    "rejected": 34,
    "Popen_attempts": 0
  },
  "make": {
    "tool_request": {
      "cmd": "/usr/bin/make -f tools/hia_libraries.mk hia-libraries PYTHON=/usr/bin/python3.13 HIA_LIBRARY_MANIFEST=/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/compatibility/hia-bitmap-time-library-components.json HIA_LIBRARY_COMPILER=/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2 HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 HIA_LIBRARY_OUTPUT=/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01 HIA_LIBRARY_COMPONENTS=bitmap-initialize,bitmap-empty-full,bitmap-range-packed,bitmap-copy-complement-packed,bitmap-shift-inplace-packed,bitmap-logic-inplace-words,time-predicates",
      "workdir": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo",
      "shell": "/usr/bin/bash",
      "login": false,
      "yield_time_ms": 1000,
      "max_output_tokens": 10000
    },
    "original_tool_response": {
      "chunk_id": "d74a93",
      "wall_time_seconds": 0.574868492,
      "exit_code": 0,
      "original_token_count": 641,
      "output": "/usr/bin/python3.13 -I -S -B tools/build_hia_libraries.py \\\n\t--manifest \"$HIA_LIBRARY_MANIFEST\" \\\n\t--compiler \"$HIA_LIBRARY_COMPILER\" \\\n\t--compiler-sha256 \"$HIA_LIBRARY_COMPILER_SHA256\" \\\n\t--output \"$HIA_LIBRARY_OUTPUT\" \\\n\t--components \"$HIA_LIBRARY_COMPONENTS\"\n{\"compiler_attempts\": 16, \"compiler_calls\": 16, \"guest_entries\": 0, \"native_entries\": 0, \"objects\": [{\"bytes\": 3200, \"git_blob\": \"feaf079097eeaa70fd04db921c5c807ce3f8ec47\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-initialize.o\", \"sha256\": \"d8d23cc49a436da0e85aba6ea6cc311fd62019dcf94d3d7e33a65494e4efe8cf\"}, {\"bytes\": 6608, \"git_blob\": \"ff34ebe1b23e01ae9e699aa2371f497449efd5f3\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/find-bit.o\", \"sha256\": \"6f34813e65f7002f91fd87c899dd52721cd36c22776e31e8b8188c98b08315de\"}, {\"bytes\": 2712, \"git_blob\": \"e1c5a67270ddbb6ed6f9c5551cc59ad27c8df27e\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-empty-full.o\", \"sha256\": \"abf9b339277a44f63d54ac92ef36d3ff8da635254e76ee5ad77bb5752cf1f9a3\"}, {\"bytes\": 5160, \"git_blob\": \"e7650132ab28b28f1f639603eb8adad465839503\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-range-packed.o\", \"sha256\": \"1774e437351271618671d6f6e5901a56f474de032dd5763ae170345a5c2e58b5\"}, {\"bytes\": 8248, \"git_blob\": \"02fa8ddd04417dc69657a425773340173fd649ad\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-copy-complement-packed.o\", \"sha256\": \"724eb72dcace68f1eea65af9d63a650d54295bf7d37cf88e64f40ffc717fed77\"}, {\"bytes\": 11056, \"git_blob\": \"56c4211475a2ea9c4705ebdaff706d3ca285fa14\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-shift-inplace-packed.o\", \"sha256\": \"dd3dc93d08e06a40b7d33fb46a386fe4b45389642e61319b942b1f3582a9abb6\"}, {\"bytes\": 5096, \"git_blob\": \"024f140030d1f9beffe8592934bfd432a399d7fb\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/bitmap-logic-inplace-words.o\", \"sha256\": \"52cfcbf87aed775d8185c74fb2d9e06f2c9acfdc24fcc6d80513ec3f947a75d9\"}, {\"bytes\": 7936, \"git_blob\": \"b38e3750cb4dcdb10f8755ed76340e36ab9efe65\", \"path\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/objects/time-predicates.o\", \"sha256\": \"7b4a6c80d082ac53164cabf2f49b0d86e6116e14675b0838c74b1938229ae5b5\"}], \"report\": \"/tmp/heptakernel-hia-bitmap-time-library-8180-01/ordinary-output-01/report.json\", \"status\": \"PASS\"}\n"
    },
    "report": {
      "bytes": 50557,
      "sha256": "50a8b787308246cdc1900ec40a35809cd8e742ffa6c1483d868a5e76dbabe012",
      "git_blob": "517e8f597e9911f858b061ca0101f12bfc68867a"
    },
    "full_original_report_reader": {
      "chunk_id": "9c71d7",
      "exit_code": 0
    },
    "compiler_calls": 16,
    "all_exit_zero": true,
    "all_stderr_empty": true,
    "requested": [
      "bitmap-initialize",
      "bitmap-empty-full",
      "bitmap-range-packed",
      "bitmap-copy-complement-packed",
      "bitmap-shift-inplace-packed",
      "bitmap-logic-inplace-words",
      "time-predicates"
    ],
    "resolved": [
      "bitmap-initialize",
      "find-bit",
      "bitmap-empty-full",
      "bitmap-range-packed",
      "bitmap-copy-complement-packed",
      "bitmap-shift-inplace-packed",
      "bitmap-logic-inplace-words",
      "time-predicates"
    ]
  },
  "additional_GCC_native_guest_bootstrap_calls": 0,
  "subject_replays": 0,
  "remaining_data_work": "Preserve complete original scene and full input/output postcheck; no subject replay needed.",
  "full_linux_acceptance": "HOLD"
}
'''
MAX_FILE = 8 * 1024 * 1024
MAX_TAR = 4 * 1024 * 1024
PART_CHARS = 49152
RESERVE = 10 * 1024 * 1024
ORIGINAL_CONSERVATIVE_CAPACITY = 402653184
REPORT_RESERVE = 262144
PHASE = "not-started"
CAPTURE_CREATED = False

def need(ok, reason):
    if not ok:
        raise AssertionError(reason)

def identity(data):
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest(),
    }

def stable_stat(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns, s.st_blocks)

def read_regular(path, maximum=MAX_FILE):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode), "not a regular file: " + str(path))
    need(before.st_size <= maximum, "file exceeds cap: " + str(path))
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    after = path.lstat()
    need(len(data) == before.st_size and stable_stat(before) == stable_stat(after),
         "file changed while read: " + str(path))
    return data, {
        "path": str(path), **identity(data), "mode": stat.S_IMODE(before.st_mode),
        "allocated_bytes": before.st_blocks * 512, "device": before.st_dev,
        "inode": before.st_ino, "mtime_ns": before.st_mtime_ns,
        "ctime_ns": before.st_ctime_ns, "links": before.st_nlink,
    }

def snapshot(root):
    need(root.is_absolute(), "absolute root required")
    files, directories, payloads = [], [], {}
    def visit(directory):
        s = directory.lstat()
        need(stat.S_ISDIR(s.st_mode), "not a real directory: " + str(directory))
        directories.append({
            "relative_path": directory.relative_to(root).as_posix(),
            "path": str(directory), "mode": stat.S_IMODE(s.st_mode),
            "allocated_bytes": s.st_blocks * 512, "device": s.st_dev,
            "inode": s.st_ino, "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns,
        })
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            p = Path(entry.path)
            t = p.lstat()
            if stat.S_ISDIR(t.st_mode):
                visit(p)
            else:
                data, row = read_regular(p)
                rel = p.relative_to(root).as_posix()
                need(rel not in payloads, "duplicate path")
                row["relative_path"] = rel
                files.append(row)
                payloads[rel] = data
    visit(root)
    files.sort(key=lambda r: r["relative_path"])
    directories.sort(key=lambda r: r["relative_path"])
    return {"files": files, "directories": directories}, payloads

def match_expected(actual):
    got = {r["relative_path"]: r for r in actual["files"]}
    need(set(got) == {r["relative_path"] for r in EXPECTED}, "changed task file set")
    for wanted in EXPECTED:
        row = got[wanted["relative_path"]]
        for key in ("bytes", "sha256", "git_blob", "mode", "allocated_bytes"):
            need(row[key] == wanted[key], "input/output identity changed: " + wanted["relative_path"] + ":" + key)
    need(len(got) == 88 and len(OLD_INPUT_PATHS) == 36, "fixed inventory counts")
    need(set(OLD_INPUT_PATHS).issubset(got), "old input absent")

def read_tools():
    got = []
    for wanted in EXPECTED_TOOLS:
        requested = Path(wanted["requested_path"])
        need(str(requested.resolve(strict=True)) == wanted["path"], "tool resolution changed")
        _, row = read_regular(Path(wanted["path"]))
        for key in ("bytes", "sha256", "git_blob", "mode", "allocated_bytes"):
            need(row[key] == wanted[key], "tool identity changed: " + wanted["role"] + ":" + key)
        row["role"] = wanted["role"]
        row["requested_path"] = wanted["requested_path"]
        got.append(row)
    need(len(got) == 5, "five tools required")
    return got

def write_new(path, data):
    need(not path.exists() and not path.is_symlink(), "existing capture output: " + str(path))
    with path.open("xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    saved, row = read_regular(path)
    need(saved == data, "capture output complete readback mismatch")
    row["relative_path"] = path.relative_to(CAPTURE).as_posix()
    return row

def encode_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def physical(root):
    snap, _ = snapshot(root)
    return {
        "regular_files": len(snap["files"]), "directories": len(snap["directories"]),
        "logical_file_bytes": sum(r["bytes"] for r in snap["files"]),
        "allocated_file_bytes": sum(r["allocated_bytes"] for r in snap["files"]),
        "allocated_directory_bytes": sum(r["allocated_bytes"] for r in snap["directories"]),
    }

def alarm_expired(signum, frame):
    raise TimeoutError("data-only capture exceeded 90 seconds")

def main():
    global PHASE, CAPTURE_CREATED
    signal.signal(signal.SIGALRM, alarm_expired)
    signal.alarm(90)
    need(sys.executable == "/usr/bin/python3.13", "unexpected interpreter")
    os.mkdir(CAPTURE, 0o700)
    CAPTURE_CREATED = True
    PHASE = "read-frozen-inputs-and-tools"
    before, payloads = snapshot(ROOT)
    match_expected(before)
    tools_before = read_tools()
    need(ROOT_EXECUTION_TEXT.encode("utf-8").endswith(b"\n"), "root receipt newline")
    need(identity(ROOT_EXECUTION_TEXT.encode("utf-8"))["git_blob"] ==
         "c04d240c179a7d45e339d9e3d2a893041db7600a", "root original execution identity")
    root_receipt = write_new(CAPTURE / "root-original-execution.json",
                             ROOT_EXECUTION_TEXT.encode("utf-8"))
    allocated = sum(r["allocated_bytes"] for r in before["files"] + before["directories"])
    space = os.statvfs(CAPTURE)
    available = space.f_bavail * space.f_frsize
    conservative = max(ORIGINAL_CONSERVATIVE_CAPACITY,
                       allocated + 6 * MAX_TAR + 1024 * 1024 + REPORT_RESERVE + RESERVE)
    need(available >= conservative and space.f_favail >= 128, "physical capacity or inode admission failed")
    budget = {
        "observed_task_logical_bytes": sum(r["bytes"] for r in before["files"]),
        "observed_task_allocated_bytes": allocated,
        "original_conservative_capacity_bytes": ORIGINAL_CONSERVATIVE_CAPACITY,
        "maximum_tar_bytes": MAX_TAR, "six_archive_copy_bound_bytes": 6 * MAX_TAR,
        "report_reserved_bytes": REPORT_RESERVE, "extra_reserve_bytes": RESERVE,
        "required_available_bytes": conservative, "available_before_bytes": available,
        "free_inodes_before": space.f_favail,
        "scope": "Capacity admission for this fresh data-only capture; no quota or hermetic toolchain claim.",
    }
    write_new(CAPTURE / "before-inventory.json", encode_json(before))
    PHASE = "build-archive-from-complete-saved-bytes"
    tar_buffer = io.BytesIO()
    archived_directories = [r for r in before["directories"] if r["relative_path"] != "."]
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for row in archived_directories:
            info = tarfile.TarInfo(row["relative_path"])
            info.type = tarfile.DIRTYPE
            info.mode = row["mode"]
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = row["mtime_ns"] // 1000000000
            archive.addfile(info)
        for row in before["files"]:
            data = payloads[row["relative_path"]]
            info = tarfile.TarInfo(row["relative_path"])
            info.mode = row["mode"]
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.size = len(data)
            info.mtime = row["mtime_ns"] // 1000000000
            archive.addfile(info, io.BytesIO(data))
    tar_bytes = tar_buffer.getvalue()
    need(len(tar_bytes) <= MAX_TAR, "tar cap exceeded")
    gzip_bytes = gzip.compress(tar_bytes, compresslevel=9, mtime=0)
    need(gzip.decompress(gzip_bytes) == tar_bytes, "complete gzip round trip")
    base64_bytes = base64.b64encode(gzip_bytes) + b"\n"
    need(base64.b64decode(base64_bytes[:-1], validate=True) == gzip_bytes, "canonical base64 round trip")
    PHASE = "verify-all-archive-members-without-extraction"
    expected_members = {r["relative_path"]: ("directory", r) for r in archived_directories}
    expected_members.update({r["relative_path"]: ("file", r) for r in before["files"]})
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        for member in archive:
            need(member.name in expected_members and member.name not in seen, "unexpected/duplicate tar member")
            seen.add(member.name)
            kind, wanted = expected_members[member.name]
            need(member.mode == wanted["mode"] and member.uid == member.gid == 0,
                 "tar mode/ownership encoding mismatch")
            need(member.uname == member.gname == "", "tar owner-name encoding mismatch")
            need(member.mtime == wanted["mtime_ns"] // 1000000000, "tar timestamp encoding mismatch")
            if kind == "directory":
                need(member.isdir() and member.size == 0, "tar directory encoding mismatch")
            else:
                need(member.isfile() and member.size == wanted["bytes"], "tar regular encoding mismatch")
                with archive.extractfile(member) as stream:
                    data = stream.read()
                need(data == payloads[member.name], "tar member whole-byte mismatch")
    need(seen == set(expected_members), "missing tar member")
    tar_row = write_new(CAPTURE / "originals.tar", tar_bytes)
    gzip_row = write_new(CAPTURE / "originals.tar.gz", gzip_bytes)
    b64_row = write_new(CAPTURE / "originals.tar.gz.b64", base64_bytes)
    os.mkdir(CAPTURE / "parts", 0o700)
    parts = []
    for index, start in enumerate(range(0, len(base64_bytes), PART_CHARS), 1):
        parts.append(write_new(CAPTURE / "parts" / ("part-%03d.b64" % index),
                               base64_bytes[start:start + PART_CHARS]))
    need(b"".join((CAPTURE / r["relative_path"]).read_bytes() for r in parts) == base64_bytes,
         "part concatenation mismatch")
    PHASE = "full-post-custody"
    after, after_payloads = snapshot(ROOT)
    match_expected(after)
    need(after == before, "task physical metadata changed during capture")
    need(after_payloads == payloads, "task bytes changed during capture")
    tools_after = read_tools()
    need(tools_after == tools_before, "primary tool bytes/modes/physical identities changed during capture")
    physical_before_report = physical(CAPTURE)
    after_space = os.statvfs(CAPTURE)
    need(after_space.f_bavail * after_space.f_frsize >= RESERVE + REPORT_RESERVE,
         "post-capture reserve absent")
    report = {
        "schema": "hia-bitmap-time-eight-actual-custody-v1",
        "status": "COMPLETE_SAVED_BYTE_ARCHIVE_AND_POST_IDENTITY_PASS",
        "task_root": str(ROOT), "capture_root": str(CAPTURE),
        "runtime": {"executable": sys.executable, "python_version": sys.version},
        "source_ready": "4244a869c85d6b8c5ee4d69ac34d3f1b4bc795ee",
        "restored_preflight_ready": "b30467f7d764adec35d8ced4096b6c564b1f27b0",
        "root_actual_checkpoint_commit": "ced2293b119910bac95f12d24e876ed4b7a4e8aa",
        "root_original_execution": root_receipt,
        "original_input_count": 36, "original_input_paths": OLD_INPUT_PATHS,
        "all_original_36_inputs_and_all_52_new_files_match_frozen_light_read": True,
        "before": before, "after": after, "all_task_bytes_and_modes_unchanged": True,
        "tools_before": tools_before, "tools_after": tools_after,
        "all_five_primary_tools_match_original_preflight": True,
        "all_five_primary_tools_unchanged_during_capture": True,
        "archive": {
            "format": "USTAR, then gzip level 9 mtime 0, canonical Base64 with one LF",
            "source_root_directory_mode": next(r["mode"] for r in before["directories"] if r["relative_path"] == "."),
            "source_regular_files": 88, "archived_directories": len(archived_directories),
            "member_count": len(seen), "all_member_bytes_and_modes_verified_without_extraction": True,
            "ownership_encoding": "uid/gid 0 and empty names are deterministic transport fields, not a claim about original ownership",
            "timestamps": "original mtime integer seconds in USTAR; full observed ns retained in before/after inventories",
            "excluded": "Only the source root directory itself (mode separately recorded); the sibling capture directory is outside source root.",
            "tar": tar_row, "gzip": gzip_row, "base64": b64_row,
            "base64_part_count": len(parts), "base64_parts": parts,
        },
        "physical_budget": budget, "capture_physical_before_report": physical_before_report,
        "available_after_archive_bytes": after_space.f_bavail * after_space.f_frsize,
        "candidate_Python_executions_in_capture": 0, "HIA_compiler_calls_in_capture": 0,
        "GCC_calls_in_capture": 0, "linker_calls_in_capture": 0,
        "native_entries_in_capture": 0, "guest_entries_in_capture": 0,
        "subject_replays": 0,
    }
    report_bytes = encode_json(report)
    need(len(report_bytes) <= REPORT_RESERVE, "capture report reserve exceeded")
    report_row = write_new(CAPTURE / "report.json", report_bytes)
    final_inventory, _ = snapshot(CAPTURE)
    final_physical = physical(CAPTURE)
    final_space = os.statvfs(CAPTURE)
    need(final_space.f_bavail * final_space.f_frsize >= RESERVE, "final reserve absent")
    PHASE = "complete"
    signal.alarm(0)
    print(json.dumps({
        "status": report["status"], "report": report_row,
        "source_regular_files": 88, "archived_directories": len(archived_directories),
        "archive_members": len(seen), "five_tools_post_pass": True,
        "capture_files": final_inventory["files"], "capture_physical": final_physical,
        "final_available_bytes": final_space.f_bavail * final_space.f_frsize,
        "reserved_bytes": RESERVE, "candidate_calls": 0, "subject_replays": 0,
    }, sort_keys=True))

try:
    main()
except BaseException as error:
    record = {
        "status": "CAPTURE_FAIL_RETAINED", "phase": PHASE,
        "exception_type": type(error).__name__, "exception": str(error),
        "traceback": traceback.format_exc(), "candidate_calls": 0, "subject_replays": 0,
    }
    if CAPTURE_CREATED:
        try:
            write_new(CAPTURE / "first-failure.json", encode_json(record))
        except BaseException:
            pass
    print(json.dumps(record, sort_keys=True))
    raise
