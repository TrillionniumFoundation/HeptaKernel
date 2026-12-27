#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the pinned bootcall and userviews binaries from a kernel-tlb compiler."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/disk-init-compiler-inputs.json"
MANIFEST_SHA = "a739b9fbb22bf140ccf6d97194ad44a618f6d95c9e38d929da3d25be77c25236"
# Prior smoke objects come from the archived runtime102. Load-call has its own pinned coordinator.
PROFILES = {
    "bootcall": ("compatibility/hia-bootcall/toolchain-lock.json", "tools/hia_bootcall_overlay.py",
                 "src/disk_init_paging_activate.hepta",
                 "35a2856bf291f039a70e992015694a6f6064207e51d57d4dbfa6cd16e6d37ca9"),
    "userviews": ("compatibility/hia-user-views-toolchain-lock.json", "tools/hia_user_views_overlay.py",
                  "src/disk_init_usercopy_frame.hepta",
                  "3588df71bded023f2f7b497aaa6df87962b9009fc55473b51998b5f91fb3f569"),
    "timercall": ("compatibility/hia-timercall/toolchain-lock.json", "tools/hia_timercall_overlay.py",
                  "src/disk_init_timer_activate.hepta",
                  "210db95c1b08bd8906638c4cd20760285d68d0f5f392c0fbef8b612e21956cac"),
    "anoncall": ("compatibility/hia-anoncall/toolchain-lock.json", "tools/hia_anoncall_overlay.py",
                 "src/disk_init_anon_start.hepta",
                 "adb76bbaf54e8971ee735cff6a1858a94dfe190c734035a258ea4fd4d433bd9e"),
    "loadcall": ("compatibility/hia-loadcall/toolchain-lock.json", "tools/hia_loadcall_overlay.py",
                 "src/disk_init_pages_loader.hepta",
                 "3cbafcfa2e05ac14faa31302d070accbc62601c8ae732f3c87d93f2accb87f8f"),
    "snapcall": ("compatibility/hia-snapcall/toolchain-lock.json", "tools/hia_snapcall_overlay.py",
                 "tests/fixtures/disk_init_snapcall_probe.hepta",
                 "3ea2204a87d0f04005cb0c417aa8aac67bd670dcc0646022376b6404e5361127"),
    "launchcall": ("compatibility/hia-launchcall/toolchain-lock.json", "tools/hia_launchcall_overlay.py",
                   "tests/fixtures/disk_init_launchcall_probe.hepta",
                   "aaa3792cc6ec6caaf0715dea8696667ceeb03777b60c0a3f8cac5455ed46ea9e"),
    "framecall": ("compatibility/hia-framecall/toolchain-lock.json", "tools/hia_framecall_overlay.py",
                  "src/disk_init_callback_frame.hepta",
                  "aa59d741c152bbcf4a20bf6fc24b16105749e58772e4806a255af671811d73a7"),
    "readycall": ("compatibility/hia-readycall/toolchain-lock.json", "tools/hia_readycall_overlay.py",
                  "src/disk_init_prepare_user.hepta",
                  "9dcb406a2d1e0cd71f1cebe883c4d17d0002cf1ee0e0b4c85fc23c4901a5351d"),
    "admitcall": ("compatibility/hia-admitcall/toolchain-lock.json", "tools/hia_admitcall_overlay.py",
                  "src/disk_init_descriptor_admit.hepta",
                  "8c19e9b622cf6bef81fe3436de7e7953f003c93f044242e8b3f456166597dcd5"),
    "entrycall": ("compatibility/hia-entrycall/toolchain-lock.json", "tools/hia_entrycall_overlay.py",
                  "src/disk_init_user_entry.hepta",
                  "24ed7b6bcff9e04455eb9a44cf12b0d407bddd24f2af68e67db3bbb7db20b03d"),
    "imagecall": ("compatibility/hia-imagecall/toolchain-lock.json", "tools/hia_imagecall_overlay.py",
                  "src/disk_init_image_prepare.hepta",
                  "1d3e60f4009f0c25c99be51a1f5404398c9452932b89cb8ecbc79f4e42a0ef99"),
    "earlycall": ("compatibility/hia-earlycall/toolchain-lock.json", "tools/hia_earlycall_overlay.py",
                  "src/disk_init_early_start.hepta",
                  "d02a6f21a4c9981bcb18e824be56d5e091897dbe50e9494088c38e8affc92670"),
    "pipeline": ("compatibility/hia-pipeline/toolchain-lock.json", "tools/hia_pipeline_overlay.py",
                 "src/disk_init_pipeline.hepta",
                 "6182e95ef808f68c0a7ca7a4e95f28b055d09a296c693ee5ca48ec1321c1a9d3"),
    "ingresscall": ("compatibility/hia-ingresscall/toolchain-lock.json", "tools/hia_ingresscall_overlay.py",
                    "src/disk_init_callback_ingress.hepta",
                    "d45e74df3232c0a78c80d8697a0f2ea4d93323cc01d015ea5c0846ce455dd028"),
    "faultcall": ("compatibility/hia-faultcall/toolchain-lock.json", "tools/hia_faultcall_overlay.py",
                  "src/disk_init_faultcall.hepta",
                  "6807d6951f5919f67c802aa766edc4b0f89bcb1870a2408b1507a6572719fa4f"),
    "stopvector": ("compatibility/hia-stopvector/toolchain-lock.json", "tools/hia_stopvector_overlay.py",
                   "src/disk_init_faultcall.hepta",
                   "8ea6e0038d4279566722ce9b0f8bd5d2d5f383181cce432f754c298a615f31eb"),
    "faultgate": ("compatibility/hia-faultgate/toolchain-lock.json", "tools/hia_faultgate_overlay.py",
                  "src/disk_init_fault_gate.hepta",
                  "baafcea16a912021ef7ecc7d191ef7a856626cf4b261e75bf60a6d2c8368797d"),
    "haltstop": ("compatibility/hia-haltstop/toolchain-lock.json", "tools/hia_haltstop_overlay.py",
                 "src/disk_init_halt_stop.hepta",
                 "a797f01a13c70b53e58ca0452de21be87b107f8b2f76d13168a9e5e5a6e00e46"),
    "captureview": ("compatibility/hia-captureview/toolchain-lock.json", "tools/hia_captureview_overlay.py",
                    "src/disk_init_capture_view.hepta",
                    "86ef49ef0b1a612ed104d9777f59e49ba2db2b0e3c5431b8c9909d84b7cfd0de"),
    "frametail": ("compatibility/hia-frametail/toolchain-lock.json", "tools/hia_frametail_overlay.py",
                  "src/disk_init_frame_tail.hepta",
                  "248f2b08c1a618e6ad3011a273a23bc0437a0ec2d56dbec9e0a4012ce6b4c644"),
    "haltframe": ("compatibility/hia-haltframe/toolchain-lock.json", "tools/hia_haltframe_overlay.py",
                  "src/disk_init_halt_frame.hepta",
                  "179b7b045470331c4df678e94548ba19f1b423a3af3059f8f78ea9a6fef556a2"),
    "framepair": ("compatibility/hia-framepair/toolchain-lock.json", "tools/hia_framepair_overlay.py",
                  "src/disk_init_frame_pair.hepta",
                  "baab7059a886b3544a50d6d36f27874cb2dd853b87a5ef84fe4bfe36c3bcfade"),
    "framevector": ("compatibility/hia-framevector/toolchain-lock.json", "tools/hia_framevector_overlay.py",
                    "src/disk_init_callback_ingress.hepta",
                    "b4b29b29f7da134afbcbe556ba55c0d860ba088635068928e30843bbded69f83"),
    "bootview": ("compatibility/hia-bootview/toolchain-lock.json", "tools/hia_bootview_overlay.py",
                    "src/disk_init_boot_view.hepta",
                    "085ac36f004335194fd03e4a7a6479330dcc8e9e7e574b254cf337e85d6561f3"),
    "bootdata": ("compatibility/hia-bootdata/toolchain-lock.json", "tools/hia_bootdata_overlay.py",
                    "src/disk_init_bootdata.hepta",
                    "a92dc2a2d84ef0fbc41b53af7ad1504395f2eac9355d1f40f2a8c8dad69c7222"),
    "trapbank": ("compatibility/hia-trapbank/toolchain-lock.json", "tools/hia_trapbank_overlay.py",
                    "src/disk_init_trapbank.hepta",
                    "d1d3a7203400f551ddd0e9f8691cdfc722244d6cc47dd4384a96e9ed1e9e7b00"),
    "start32": ("compatibility/hia-start32/toolchain-lock.json", "tools/hia_start32_overlay.py",
                    "src/disk_init_start32.hepta",
                    "28854757302c4e9580788a1b2d3d1ef2cadf02abcbfb1383313e49ae22ce667b"),
    "bootroot": ("compatibility/hia-bootroot/toolchain-lock.json", "tools/hia_bootroot_overlay.py",
                    "src/disk_init_boot_root.hepta",
                    "93c52b600c81bd26f3380c628315454d79315d670a99eb67338e5f983491e3d5"),
    "boottail": ("compatibility/hia-boottail/toolchain-lock.json", "tools/hia_boottail_overlay.py",
                 "src/disk_init_boot_tail.hepta",
                 "ddea621b5e755c9bc027c1949fe6624463ea4ed7a3e09ccfdbc35524373117ec"),
    "bootpair": ("compatibility/hia-bootpair/toolchain-lock.json", "tools/hia_bootpair_overlay.py",
                 "src/disk_init_boot_pair.hepta",
                 "38f92abadaa4e9e341f2da80839ad4a860571c81135bc7ed0d4f50cb86eaf1ef"),
    "bootvector": ("compatibility/hia-bootvector/toolchain-lock.json", "tools/hia_bootvector_overlay.py",
                   "src/disk_init_bootflow.hepta",
                   "f138e73eaa78464f58534636345f4e62d70b454e39832ca05247ef048ff51662"),
    "bootflow": ("compatibility/hia-bootflow/toolchain-lock.json", "tools/hia_bootflow_overlay.py",
                 "src/disk_init_bootflow.hepta",
                 "f7f42f01b6552a576a992af70c5ca47cb733554363ea98094df0dc28aa155ff9"),
}
INGRESSCALL_INPUTS = {
    "compatibility/hia-ingresscall/toolchain-lock.json": "bb7c149667159f85108944cbcf3a79c47b98e68227896b8c412bb22a3fd09f17",
    "tools/hia_ingresscall_overlay.py": "2ff6d77a596fe009aac93149d37299c2c241b6182431ed4534edf82074db829e",
    "src/disk_init_callback_ingress.hepta": "73ed5c5a34ba601fbcf40ecdeb05b33a90d10f04820b920c539c8a4bf051d631",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
}
FRAMEVECTOR_INPUTS = {
    **INGRESSCALL_INPUTS,
    "compatibility/hia-framevector/toolchain-lock.json": "baf5b87043200dfd671af8d017e55487016dbe298f29df57fc824b5d752dda7b",
    "tools/hia_framevector_overlay.py": "288e224d0674564511edbea09e9ebeb910af94c4f9de08fa962eabd7c14e14a0",
}
FRAMEPAIR_INPUTS = {
    **FRAMEVECTOR_INPUTS,
    "compatibility/hia-framepair/toolchain-lock.json": "4100706ae8e58e9bb5a0325e0577baf8bd1638a1f63cabf78ba5cdd14f347ca9",
    "tools/hia_framepair_overlay.py": "ecc73f1ff1299ae7af9f70a4ad7c9960c62deda7f7e919bb4f8f6d048789cd90",
    "tools/hia_paired_export.py": "190c3f6ccafd73eb1ac39ff0679f0d099b1550dd11c8597207984e360ad6d21c",
    "src/disk_init_frame_pair.hepta": "40a12460720d97956883493d5374018087abdec8fbff775972dd9fd66178463c",
}
HALTFRAME_INPUTS = {
    **FRAMEPAIR_INPUTS,
    "compatibility/hia-haltframe/toolchain-lock.json": "123f5980e570bbf718fb12d8c233590b10612b189e48dbdd64567a1194103892",
    "tools/hia_haltframe_overlay.py": "d39273dbabd30c44ab44175ab231fe5eb8f9e9d138e159798fa09f60e3b6252f",
    "tools/hia_halt_export.py": "2e2203bb1b5ef5c019e08655560197af09972b1aa6d3b2292215eb5bf6a7bbc7",
    "src/disk_init_halt_frame.hepta": "6fbf3a94943f77ea09c6f13107113c3328a1f98a85a2324df463e4b05ede767f",
}
FRAMETAIL_INPUTS = {
    **HALTFRAME_INPUTS,
    "compatibility/hia-frametail/toolchain-lock.json": "3937df21808b76c2c714d31a740940ca8d136f63ef5e4594bcf980a59af5f901",
    "tools/hia_frametail_overlay.py": "6525311a2620cee0f5dacbb94c1c4de44e4c17b7fa827f31d16accfcac55c068",
    "src/disk_init_frame_tail.hepta": "7cb31e51a8b671b2c7633da30a292dd50b58699791d88af1d41419766ac95f37",
}
CAPTUREVIEW_INPUTS = {
    **FRAMETAIL_INPUTS,
    "compatibility/hia-captureview/toolchain-lock.json": "606be4f9b07c8bfaf1768cff715cc3de674a3a5c4c6fd918ee51ebd808002572",
    "tools/hia_captureview_overlay.py": "2a7a6ea8c35399061fb634fb259b60b300db94f93bf7eba6153397b6819b565b",
    "src/disk_init_capture_view.hepta": "19f7e677d62faeaf597bae7055486f26d39ebc12f6f37749dda0589cc839c5ff",
}
FAULTCALL_INPUTS = {
    "compatibility/hia-faultcall/toolchain-lock.json": "47bd5e24cd20e2d46577c9f01e02b60365549ee82929240edb6f3677569127ef",
    "tools/hia_faultcall_overlay.py": "37112a6ce4f0d90ac1ee87efcf36449ef32c5714058b17d767a811d572bd07ec",
    "src/disk_init_faultcall.hepta": "a1e5e46c96987c90f5b77724c6e565666b96f838ae996916e6058392ac65874f",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
}
STOPVECTOR_INPUTS = {
    **FAULTCALL_INPUTS,
    "compatibility/hia-stopvector/toolchain-lock.json": "d6a94ca5e359d90ac4b75ed82d5eae8e3b95d0b2d1e59c923204614ecb5a59ec",
    "tools/hia_stopvector_overlay.py": "09275db38e38c9d166ae70ff9b79919204498c5797388ae1bbb4c67984357e7a",
}
HALTSTOP_INPUTS = {
    **STOPVECTOR_INPUTS,
    "compatibility/hia-haltstop/toolchain-lock.json": "0918b73812771138558e9edae87f6efa4cb9cdaf370ef60301278c0f1f392a7e",
    "tools/hia_haltstop_overlay.py": "b7003174834ca88b57b4a85ce8a0972b0dd8bde6cb40eaf1191292c5f94929c7",
    "tools/hia_halt_export.py": "2e2203bb1b5ef5c019e08655560197af09972b1aa6d3b2292215eb5bf6a7bbc7",
    "src/disk_init_halt_stop.hepta": "8efe292d97784cf970bfd8224671ae09c900c28725386ec393f6b6166840a8c4",
}
BOOTFLOW_INPUTS = {
    "compatibility/hia-bootflow/toolchain-lock.json": "4a7142bfdf2d55163fbc2fa10df8890e69ab4616419e24e5779aeb0f52c4a61d",
    "tools/hia_bootflow_overlay.py": "4a96420295cddd1670d6f15aadf542d3539cbc58457735d5bb4998c235b99850",
    "src/disk_init_bootflow.hepta": "a694fc502c8f7b15c80931b899ab204898c944abd88a33df23474a8929537cf8",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
    "tools/hia_pipeline_overlay.py": "752be07f3a79d2f77263623cfb39ba69513e0c884b3d0fb5a3a0565db0f2e0c3",
}
BOOTVECTOR_INPUTS = {
    **BOOTFLOW_INPUTS,
    "compatibility/hia-bootvector/toolchain-lock.json": "07b23d5ce1a54a6dab4273ce7e08a8058bf50330cff67fe5e84a751fdfae1daf",
    "tools/hia_bootvector_overlay.py": "337643a66dea0b421fd13fe1fa9e118ebbf7714ad4e8e0c5707bd2f10b4398b5",
}
FAULTGATE_INPUTS = {
    **HALTSTOP_INPUTS,
    "compatibility/hia-faultgate/toolchain-lock.json": "5a22e320b19ec10ff4449e37ee917c8cfccd529fe10043c9e2d89772d550f488",
    "tools/hia_faultgate_overlay.py": "8469c2b6c557f9e45e156e47e0dddef06d3dd3c8a750db3d4bbcce9d4b9d2e1e",
    "src/disk_init_fault_gate.hepta": "1de97b6f37d21b136efb3d7c7f5f98efd9fc843bf1dde6083683bb03dbeb2634",
}
BOOTPAIR_INPUTS = {
    **BOOTVECTOR_INPUTS,
    "compatibility/hia-bootpair/toolchain-lock.json": "544c0de06d4315ebb24429904af3a330473730c746ea7ff232986ba6382fc00f",
    "tools/hia_bootpair_overlay.py": "2227e10e20725179a4847630bc3ba78c450e2066e385aa0b782d9a347c3278d9",
    "tools/hia_paired_export.py": "190c3f6ccafd73eb1ac39ff0679f0d099b1550dd11c8597207984e360ad6d21c",
    "src/disk_init_boot_pair.hepta": "1604808b09a3ad9bd3491ec8fb4afa982f02a330782231bd01bf2c6a5ce6a66f",
}
BOOTTAIL_INPUTS = {
    **BOOTPAIR_INPUTS,
    "compatibility/hia-boottail/toolchain-lock.json": "acf29081a272de24f24e7eb9a0fd3129b6d45944e5ee05c51da6f396e3a07c11",
    "tools/hia_boottail_overlay.py": "72af45b120ca8d9c8b230f7c43d17936590d97570d6ba367ebd55f04f23099ab",
    "src/disk_init_boot_tail.hepta": "bfef84013c45feb7a500b02af6e6799d22070c4f640f72676d4360a5d06924a6",
}
BOOTROOT_INPUTS = {
    **BOOTTAIL_INPUTS,
    "compatibility/hia-bootroot/toolchain-lock.json": "003bdd3568df57416e42dfa68b864ce752321c7b4e2520a58e612c7c92b91bd9",
    "tools/hia_bootroot_overlay.py": "34943dcbdd3c85c1f5a06b8f6147a88a3eea84c0312c6003862e936b0a318d6a",
    "src/disk_init_boot_root.hepta": "5ef586ba07dee1da6554732ac0d015feca90cc46fd1afaedadd4ad9b474aba45",
}
START32_INPUTS = {
    "compatibility/hia-start32/toolchain-lock.json": "b30e0c1a133bfe7ad7972e1c140e323a69fc4d06eddae122388be56cebe481fa",
    "tools/hia_start32_overlay.py": "53391b4ee3db7e3d45c39e42501377f4d5a310133b8296aff888fa41a0dd5908",
    "src/disk_init_start32.hepta": "c7a4a9a24b39950b2e93571f880b6ff957114af9624775fd59c5fa36a61d861c",
}
TRAPBANK_INPUTS = {
    **START32_INPUTS,
    "compatibility/hia-trapbank/toolchain-lock.json": "ecdd635e595f9b3046eae17f79c7f415bcd7396b25b292e4c761253a3da028e0",
    "tools/hia_trapbank_overlay.py": "7b28bd77676fd93df5a473afb2a7e2edcc4ccd6d63c6de9e7dfc92d2b7c36edd",
    "src/disk_init_trapbank.hepta": "37b0ed09680c8eeed8400d486adead11e126b267f30d33c8e9f1bfccf4850fc7",
}
BOOTDATA_INPUTS = {
    **START32_INPUTS,
    "compatibility/hia-bootdata/toolchain-lock.json": "cba1b442d073e501873fadf0f45f1ab609035a1de87f584e79f19a2bffd6d4c7",
    "tools/hia_bootdata_overlay.py": "1cc88465fec08db0f80e0aa3ec8aefcc850130fcd876a90cb9e7a6c82447f262",
    "src/disk_init_bootdata.hepta": "906c064586068d056b042c2f192b839fcb4527abc67434659d63c0f5943ed1e3",
}
BOOTVIEW_INPUTS = {
    **BOOTROOT_INPUTS,
    "compatibility/hia-bootview/toolchain-lock.json": "e631d503468b2364830a1597fc44076989d276fed510e90e26fb5de65b3d4654",
    "tools/hia_bootview_overlay.py": "03378245304cfbf651bc4a021bf18e297d1bbce5845e584db724b6319e3ffe85",
    "src/disk_init_boot_view.hepta": "c8239ab7e5fe58fe710b07ca9eac87b760f542b095eb9c22687a070c95d77089",
}
PIPELINE_INPUTS = {
    "compatibility/hia-pipeline/toolchain-lock.json": "8aaa6ee0cac9e3a5761d755e05b6a4b14855fbdd888643233757f40256e42dfb",
    "tools/hia_pipeline_overlay.py": "752be07f3a79d2f77263623cfb39ba69513e0c884b3d0fb5a3a0565db0f2e0c3",
    "src/disk_init_pipeline.hepta": "33f0d079210e9d01db59bc974b7fc092cbb6fd567da01f22658d2be52b3c40e3",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
}
EARLY_INPUTS = {
    "compatibility/hia-earlycall/toolchain-lock.json": "44f9cd7ba0caee9a223bb010508cb65fcf95563f465cc4fda0636469c3d495db",
    "tools/hia_earlycall_overlay.py": "612e612de378ea1ff6604aed3791364c5f429535112fda7bcc5f0b8978905768",
    "src/disk_init_early_start.hepta": "5ade4a7c5704e0a1f35a6376265a8cde2292d139d092e88af608cc366699198b",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
}
IMAGE_INPUTS = {
    "compatibility/hia-imagecall/toolchain-lock.json": "355a849138c9a91b00f6dad0ed292a7c82c57d67531b9ecfe4829f156c49cadc",
    "tools/hia_imagecall_overlay.py": "146f5c68aadab5e4b4f1211bcd790551084972606ac6ff3d60665708a72ac8c7",
    "src/disk_init_image_prepare.hepta": "23169e7f61d16161ee34c872e463fd13f5663d62239b35329e81c280cd92d7cc",
}
ENTRY_INPUTS = {
    "compatibility/hia-entrycall/toolchain-lock.json": "7c4fd0c8c25379ab3eb27f58307d932975722363f2f9cedc2c38df7a2020ac59",
    "tools/hia_entrycall_overlay.py": "45b678dba7f168f3e08da58cfd4fd6bdda2edf78db99c6e2a6a33d4b48112eb0",
    "src/disk_init_user_entry.hepta": "b17e702d213a449cd58a2d872b39caee9dec5b9200626ad732ec19d8f85264ad",
}
ADMIT_INPUTS = {
    "compatibility/hia-admitcall/toolchain-lock.json": "724ec4f7dcee9d81a8ae6351269d86c44d65965858a42d2bb6de588c9eb84de4",
    "tools/hia_admitcall_overlay.py": "54901504f87f8bea97512a8638579e55f58c75e297d01c48d27c965a13a7b098",
    "src/disk_init_descriptor_admit.hepta": "2048de4f1c4cb54a310b34a6df2630a473938ff1e5f253fe5e36bba089596892",
}
READY_INPUTS = {
    "compatibility/hia-readycall/toolchain-lock.json": "a521883b3ec93fd9a18b2909b81e01dc74ace2a7dd7897bdf39d87f53c09c3d5",
    "tools/hia_readycall_overlay.py": "acfb862dba5d82ea8c9b465fb01f6bb29cc5375ff0ba0c2c1d78687f2b799aee",
    "src/disk_init_prepare_user.hepta": "a18fd59dd61f992a7baeb6e9157fd9727b60c4f7bab992b960cbdaefc68df725",
}
FRAME_INPUTS = {
    "compatibility/hia-framecall/toolchain-lock.json": "8b84bda3bbb9f9f9dd45eead78dc4daaa0ff0878389c47a19d4cc42d1a922a0e",
    "tools/hia_framecall_overlay.py": "9127a05a1cb73224755a073d11514e542a6c81c9a69dd96d6d749a901aea5314",
    "src/disk_init_callback_frame.hepta": "2f5cf6fe3e0df2f38fec3db57f40a7103ced46d5e5636ff707d781e59f17a599",
}
LAUNCH_INPUTS = {
    "compatibility/hia-launchcall/toolchain-lock.json": "d7a423971f076e6613e0d8038f267e9bbfbece1b35b7f3710a1a08edb13ae028",
    "tools/hia_launchcall_overlay.py": "12f7c998abad3951a7d446f0e95625057d15149d8e4433d32ac9d43e3a8a20f8",
    "tests/fixtures/disk_init_launchcall_probe.hepta": "d46f1cacd468828b5016fe760a4cdaf6378c29c39ec663841fa53db57a187d07",
}
SNAPSHOT_INPUTS = {
    "compatibility/hia-snapcall/toolchain-lock.json": "80822d7dd58e9c517350842c19610ce546ed4b53795a79ccf2c4cba75068c011",
    "tools/hia_snapcall_overlay.py": "4b5ed6edb5cb869c80977dc7a3828550c13167984dd69a852eff98f9d06c08c9",
    "tests/fixtures/disk_init_snapcall_probe.hepta": "fe1e26659941812ac4c7c98bc3560e76cf2a28eccfa4bfccca4f2c7efc4a6848",
}
LOADER_INPUTS = {
    "compatibility/hia-loadcall/toolchain-lock.json": "4fd9860e3211f6b76cf930692ed247e4284e342352b81f970740c48dc767b3a1",
    "tools/hia_loadcall_overlay.py": "5c1d77901c5bb344edf87da10824be0723525a52422737815dac4f49a81fe583",
    "src/disk_init_pages_loader.hepta": "afbad8d9bf40d6dea72787d6f9c603cc9390b4368a6c0e4412ed81e593cb6cc8",
}
ANON_INPUTS = {
    "compatibility/hia-anoncall/toolchain-lock.json": "aafaee84b1a9e4a7a5563a53c70d785ba025df04f554de03ba1c8728b46e41e8",
    "tools/hia_anoncall_overlay.py": "44740d335f42e039f449677036acb96decc1afec64ebd755b32057f857de28b0",
    "src/disk_init_anon_start.hepta": "fe49863909dbea08cf2825a8c5a1b6e6d0968af7b47ec62ad8c79d6644ee1954",
}
TIMER_INPUTS = {
    "compatibility/hia-timercall/toolchain-lock.json": "2e78a3da0f4ba44780a6a71c2dc2f1d1c4f7fead15485bf2727355343d24bb81",
    "tools/hia_timercall_overlay.py": "6be63b0da4fa1b168ae2891f62d881b32770e3a681255c92bc63c16e01a70b13",
    "src/disk_init_timer_activate.hepta": "0241034faa5f9a48dff1015b865cf207ad8c8d67f254d2598fb51d38c72bf580",
}
STAGES = (
    ("bridge/compiler-seed", "bridge/candidate/candidate-seed.hepta", "bridge_seed", "bridge_compiler"),
    ("bridge/compiler-rebuilt", "bridge/candidate/candidate-self.hepta", "bridge_source", "bridge_compiler"),
    *((name, "candidate/candidate-self.hepta", "compiler_source", "compiler")
      for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, expected):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == expected, f"SHA-256 mismatch for {path}")
    return data


def inputs(root, kernel_compiler, *, with_timer=False, with_anon=False, with_loader=False,
           with_snapcall=False, with_launchcall=False, with_framecall=False, with_readycall=False, with_admitcall=False, with_entrycall=False,
           with_imagecall=False, with_earlycall=False, with_pipeline=False, with_bootflow=False,
           with_faultcall=False, with_ingresscall=False, with_bootvector=False, with_framevector=False, with_stopvector=False, with_framepair=False, with_bootpair=False, with_haltframe=False,
           with_haltstop=False, with_boottail=False, with_frametail=False, with_faultgate=False, with_captureview=False, with_bootroot=False, with_start32=False, with_trapbank=False, with_bootdata=False, with_bootview=False):
    manifest = json.loads(checked(MANIFEST, MANIFEST_SHA))
    if with_timer:
        manifest["kernel"].update(TIMER_INPUTS)
    if with_anon:
        manifest["kernel"].update(ANON_INPUTS)
    if with_loader:
        manifest["kernel"].update(LOADER_INPUTS)
    if with_snapcall:
        manifest["kernel"].update(SNAPSHOT_INPUTS)
    if with_launchcall:
        manifest["kernel"].update(LAUNCH_INPUTS)
    if with_framecall:
        manifest["kernel"].update(FRAME_INPUTS)
    if with_readycall:
        manifest["kernel"].update(READY_INPUTS)
    if with_admitcall:
        manifest["kernel"].update(ADMIT_INPUTS)
    if with_ingresscall:
        manifest["kernel"].update(INGRESSCALL_INPUTS)
    if with_faultcall:
        manifest["kernel"].update(FAULTCALL_INPUTS)
    if with_faultgate:
        manifest["kernel"].update(FAULTGATE_INPUTS)
    if with_haltstop:
        manifest["kernel"].update(HALTSTOP_INPUTS)
    if with_captureview:
        manifest["kernel"].update(CAPTUREVIEW_INPUTS)
    if with_frametail:
        manifest["kernel"].update(FRAMETAIL_INPUTS)
    if with_haltframe:
        manifest["kernel"].update(HALTFRAME_INPUTS)
    if with_framepair:
        manifest["kernel"].update(FRAMEPAIR_INPUTS)
    if with_stopvector:
        manifest["kernel"].update(STOPVECTOR_INPUTS)
    if with_framevector:
        manifest["kernel"].update(FRAMEVECTOR_INPUTS)
    if with_bootview:
        manifest["kernel"].update(BOOTVIEW_INPUTS)
    if with_bootdata:
        manifest["kernel"].update(BOOTDATA_INPUTS)
    if with_trapbank:
        manifest["kernel"].update(TRAPBANK_INPUTS)
    if with_start32:
        manifest["kernel"].update(START32_INPUTS)
    if with_bootroot:
        manifest["kernel"].update(BOOTROOT_INPUTS)
    if with_boottail:
        manifest["kernel"].update(BOOTTAIL_INPUTS)
    if with_bootpair:
        manifest["kernel"].update(BOOTPAIR_INPUTS)
    if with_bootvector:
        manifest["kernel"].update(BOOTVECTOR_INPUTS)
    if with_bootflow:
        manifest["kernel"].update(BOOTFLOW_INPUTS)
    if with_pipeline:
        manifest["kernel"].update(PIPELINE_INPUTS)
    if with_earlycall:
        manifest["kernel"].update(EARLY_INPUTS)
    if with_imagecall:
        manifest["kernel"].update(IMAGE_INPUTS)
    if with_entrycall:
        manifest["kernel"].update(ENTRY_INPUTS)
    roots = {"hepta": root, "kernel": ROOT}
    # Only these exact bytes are copied to the isolated authoring tree.
    files = {f"{key}/{path}": checked(base / path, digest)
             for key, base in roots.items() for path, digest in manifest[key].items()}
    core = json.loads(files["kernel/compatibility/hia-toolchain-lock.json"])
    kernel = json.loads(files["kernel/compatibility/hia-kernel-toolchain-lock.json"])
    require(core["commit"] == manifest["commit"] and core["repository"] == manifest["repository"] and
            core["compiler_source_sha256"] == manifest["hepta"][core["compiler_source"]],
            "upstream source identity differs")
    producer = checked(kernel_compiler, kernel["compiler_sha256"])
    locks = {}
    for name, (lock_path, *_) in PROFILES.items():
        if ((name == "timercall" and not with_timer) or (name == "anoncall" and not with_anon)
                or (name == "loadcall" and not with_loader) or (name == "snapcall" and not with_snapcall)
                or (name == "launchcall" and not with_launchcall) or (name == "framecall" and not with_framecall)
                or (name == "readycall" and not with_readycall) or (name == "admitcall" and not with_admitcall)
                or (name == "entrycall" and not with_entrycall) or (name == "imagecall" and not with_imagecall)
                or (name == "earlycall" and not with_earlycall) or (name == "pipeline" and not with_pipeline)
                or (name == "bootflow" and not with_bootflow) or (name == "faultcall" and not with_faultcall)
                or (name == "stopvector" and not with_stopvector)
                or (name == "faultgate" and not with_faultgate)
                or (name == "haltstop" and not with_haltstop)
                or (name == "captureview" and not with_captureview)
                or (name == "frametail" and not with_frametail)
                or (name == "haltframe" and not with_haltframe)
                or (name == "framepair" and not with_framepair)
                or (name == "framevector" and not with_framevector)
                or (name == "bootview" and not with_bootview)
                or (name == "bootdata" and not with_bootdata)
                or (name == "trapbank" and not with_trapbank)
                or (name == "start32" and not with_start32)
                or (name == "bootroot" and not with_bootroot)
                or (name == "boottail" and not with_boottail)
                or (name == "bootpair" and not with_bootpair)
                or (name == "bootvector" and not with_bootvector)
                or (name == "ingresscall" and not with_ingresscall)):
            continue
        lock = locks[name] = json.loads(files["kernel/" + lock_path])
        require(lock["core_authoring_commit"] == core["commit"] and
                lock["core_authoring_source_sha256"] == core["compiler_source_sha256"] and
                lock["native_producer_sha256"] == kernel["compiler_sha256"] and
                lock["bridge_successor_rebuilds"] == 1 and lock["native_successor_rebuilds"] == 3,
                f"unexpected bootstrap chain for {name}")
    return files, producer, locks


def author(stage, overlay, directory, lock):
    for bridge, subdir in ((True, "bridge/candidate"), (False, "candidate")):
        output = stage / directory.name / subdir
        args = [sys.executable, "-I", "-S", "-B", stage / "kernel" / overlay,
                "--root", stage / "hepta", "--output", output]
        if bridge:
            args.append("--bridge")
        subprocess.run(args, cwd=stage, check=True, timeout=180, stdout=subprocess.PIPE)
        report = json.loads((output / "authoring-report.json").read_bytes())
        wanted = lock["bridge_authoring_shape" if bridge else "authoring_shape"]
        require(report["compiler_only_bridge"] is bridge and not report["measurement_only"] and
                {key: report[key] for key in wanted} == wanted, "compiler shape differs")
        target = directory / subdir
        target.mkdir(parents=True, exist_ok=False)
        for name in ("candidate-seed.hepta", "candidate-self.hepta"):
            (output / name).rename(target / name)


def native(compiler, source, target, expected, *, executable):
    raw = subprocess.run([compiler], cwd=target.parent, env={"PATH": ""}, input=source,
                         capture_output=True, check=True, timeout=180)
    require(not raw.stderr and sha256(raw.stdout).hexdigest() == expected,
            f"unexpected compiler output for {target}")
    with target.open("xb") as stream:
        stream.write(raw.stdout)
    if executable:
        target.chmod(0o755)


def profile(name, output, lock, stage=None):
    _, overlay, probe, reference = PROFILES[name]
    directory = output / name
    compiler_hash = lock["native_producer_sha256"]
    if stage:
        author(stage, overlay, directory, lock)
        compiler = stage / "producer"
    checked(directory / "candidate/candidate-seed.hepta", lock["compiler_source_sha256"])
    stages = []
    for target, source, source_key, result_key in STAGES:
        data = checked(directory / source, lock[source_key + "_sha256"])
        expected = lock[result_key + "_sha256"]
        binary = directory / target
        if stage:
            checked(compiler, compiler_hash)
            native(compiler, data, binary, expected, executable=True)
            compiler = binary
        checked(binary, expected)
        require(binary.stat().st_mode & 0o100, f"missing executable mode on {binary}")
        stages.append(dict(path=target, producer_sha256=compiler_hash, source=source,
                           source_sha256=lock[source_key + "_sha256"], result_sha256=expected))
        compiler_hash = expected
    target = directory / "reference.o"
    if stage:
        checked(compiler, compiler_hash)
        payload = (stage / "kernel" / probe).read_bytes()
        if name == "stopvector":
            payload = payload.replace(b"hepta.hia.program.faultcall.v1", b"hepta.hia.program.stopvector.v1", 1)
            require(sha256(payload).hexdigest() == "f030cd1eeda38d74dfbb8cfd662f9b9ba93eed04a752d08775df9fc949d23d17",
                    "stopvector smoke source differs")
        if name == "framevector":
            payload = payload.replace(b"hepta.hia.program.ingresscall.v1", b"hepta.hia.program.framevector.v1", 1)
            require(sha256(payload).hexdigest() == "084314be0538cc27299e3553eb50b6389248a973100d2916b430984af40b0fc7",
                    "framevector smoke source differs")
        if name == "bootvector":
            payload = payload.replace(b"hepta.hia.program.bootflow.v1", b"hepta.hia.program.bootvector.v1", 1)
            require(sha256(payload).hexdigest() == "ce8c0047f0d160d6e0a8b8bf6322266e4eb4f9dd49434636ca19c2a8c5e301e3",
                    "bootvector smoke source differs")
        native(compiler, payload, target, reference, executable=False)
    checked(target, reference)
    return dict(stages=stages, compiler_sha256=compiler_hash, probe=probe, reference_sha256=reference)


def check_tree(output, locks):
    expected = {"report.json"}
    for name in locks:
        expected.add(name + "/reference.o")
        expected.add(name + "/candidate/candidate-seed.hepta")
        for target, source, _, _ in STAGES:
            expected.update((name + "/" + source, name + "/" + target))
    found = set()
    for path in output.rglob("*"):
        require(not path.is_symlink(), "linked compiler output")
        if path.is_dir():
            continue
        require(path.is_file(), "unexpected compiler output")
        found.add(path.relative_to(output).as_posix())
    require(expected == found, "compiler inventory differs")
    profiles = {name: profile(name, output, locks[name]) for name in locks}
    report = dict(status="PASS", manifest_sha256=MANIFEST_SHA, profiles=profiles,
                  full_toolchain_requalification=False, full_linux_acceptance="HOLD")
    expected = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    require((output / "report.json").read_bytes() == expected, "compiler receipt differs")
    return profiles


def restore(root, kernel_compiler, output, verify=False, *, with_timer=False, with_anon=False, with_loader=False,
           with_snapcall=False, with_launchcall=False, with_framecall=False, with_readycall=False, with_admitcall=False, with_entrycall=False,
           with_imagecall=False, with_earlycall=False, with_pipeline=False, with_bootflow=False,
           with_faultcall=False, with_ingresscall=False, with_bootvector=False, with_framevector=False, with_stopvector=False, with_framepair=False, with_bootpair=False, with_haltframe=False,
           with_haltstop=False, with_boottail=False, with_frametail=False, with_faultgate=False, with_captureview=False, with_bootroot=False, with_start32=False, with_trapbank=False, with_bootdata=False, with_bootview=False):
    require(not output.is_symlink(), "linked compiler root")
    output = output.resolve()
    options = dict(with_timer=with_timer, with_anon=with_anon, with_loader=with_loader,
                   with_snapcall=with_snapcall, with_launchcall=with_launchcall, with_framecall=with_framecall,
                   with_readycall=with_readycall, with_admitcall=with_admitcall,
                   with_entrycall=with_entrycall, with_imagecall=with_imagecall, with_earlycall=with_earlycall,
                   with_pipeline=with_pipeline, with_bootflow=with_bootflow, with_faultcall=with_faultcall,
                   with_ingresscall=with_ingresscall, with_bootvector=with_bootvector, with_framevector=with_framevector,
                   with_stopvector=with_stopvector, with_framepair=with_framepair, with_bootpair=with_bootpair, with_haltframe=with_haltframe,
                   with_haltstop=with_haltstop, with_boottail=with_boottail, with_frametail=with_frametail, with_faultgate=with_faultgate,
                   with_captureview=with_captureview,
                   with_bootroot=with_bootroot,
                   with_start32=with_start32,
                   with_trapbank=with_trapbank,
                   with_bootdata=with_bootdata,
                   with_bootview=with_bootview)
    files, producer, locks = inputs(root, kernel_compiler, **options)
    if not verify:
        if output.exists():
            raise FileExistsError(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            stage = Path(tmp)
            builds = stage / "compiled"
            for relative, data in files.items():
                path = stage / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            compiler = stage / "producer"
            compiler.write_bytes(producer)
            compiler.chmod(0o500)
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = {name: pool.submit(profile, name, builds, locks[name], stage) for name in locks}
                profiles = {name: job.result() for name, job in jobs.items()}
            report = dict(status="PASS", manifest_sha256=MANIFEST_SHA, profiles=profiles,
                          full_toolchain_requalification=False, full_linux_acceptance="HOLD")
            (builds / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
            check_tree(builds, locks)
            require(inputs(root, kernel_compiler, **options) == (files, producer, locks), "inputs changed during build")
            builds.rename(output)
    profiles = check_tree(output, locks)
    return dict(status="PASS", compiler_sha256={k: v["compiler_sha256"] for k, v in profiles.items()},
                fresh_native_runs=0 if verify else len(locks) * (len(STAGES) + 1),
                full_toolchain_requalification=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="pinned Hepta source tree or manifest subset")
    parser.add_argument("--kernel-compiler", required=True, type=Path, help="locked kernel-tlb producer")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--verify", action="store_true", help="verify saved sources, binaries and receipt only")
    parser.add_argument("--with-timer", action="store_true", help="also reproduce the Timer-call compiler")
    parser.add_argument("--with-anon", action="store_true", help="also reproduce the Anon-call compiler")
    parser.add_argument("--with-loader", action="store_true", help="also reproduce the Load-call compiler")
    parser.add_argument("--with-snapcall", action="store_true", help="also reproduce the Snap-call compiler")
    parser.add_argument("--with-launchcall", action="store_true", help="also reproduce the Launch-call compiler")
    parser.add_argument("--with-ingresscall", action="store_true", help="also reproduce the callback ingress compiler")
    parser.add_argument("--with-faultcall", action="store_true", help="also reproduce the fault and stop compiler")
    parser.add_argument("--with-stopvector", action="store_true", help="also reproduce the stop view vector ABI")
    parser.add_argument("--with-faultgate", action="store_true", help="also reproduce the HIA IST1 entry compiler")
    parser.add_argument("--with-haltstop", action="store_true", help="also reproduce the terminal stop compiler")
    parser.add_argument("--with-captureview", action="store_true", help="also reproduce the resident callback view compiler")
    parser.add_argument("--with-frametail", action="store_true", help="also reproduce the callback return and stop transfer")
    parser.add_argument("--with-haltframe", action="store_true", help="also reproduce the callback halt terminator")
    parser.add_argument("--with-framepair", action="store_true", help="also reproduce the paired callback result ABI")
    parser.add_argument("--with-framevector", action="store_true", help="also reproduce the callback view vector ABI")
    parser.add_argument("--with-bootview", action="store_true", help="also reproduce the resident boot view compiler")
    parser.add_argument("--with-bootdata", action="store_true", help="also reproduce the data-only image layout compiler")
    parser.add_argument("--with-trapbank", action="store_true", help="also reproduce the relocatable exception vector compiler")
    parser.add_argument("--with-start32", action="store_true", help="also reproduce the 32-bit Multiboot entry compiler")
    parser.add_argument("--with-bootroot", action="store_true", help="also reproduce the direct long-mode boot entry compiler")
    parser.add_argument("--with-boottail", action="store_true", help="also reproduce the boot tail transfer")
    parser.add_argument("--with-bootpair", action="store_true", help="also reproduce the paired boot result ABI")
    parser.add_argument("--with-bootvector", action="store_true", help="also reproduce the boot view vector ABI")
    parser.add_argument("--with-bootflow", action="store_true", help="also reproduce the eight-view boot compiler")
    parser.add_argument("--with-pipeline", action="store_true", help="also reproduce the boot pipeline compiler")
    parser.add_argument("--with-earlycall", action="store_true", help="also reproduce the Early-call compiler")
    parser.add_argument("--with-imagecall", action="store_true", help="also reproduce the Image-call compiler")
    parser.add_argument("--with-entrycall", action="store_true", help="also reproduce the Entry-call compiler")
    parser.add_argument("--with-admitcall", action="store_true", help="also reproduce the Admit-call compiler")
    parser.add_argument("--with-readycall", action="store_true", help="also reproduce the Ready-call compiler")
    parser.add_argument("--with-framecall", action="store_true", help="also reproduce the Frame-call compiler")
    args = parser.parse_args()
    print(json.dumps(restore(args.root, args.kernel_compiler, args.output, args.verify,
                             with_timer=args.with_timer, with_anon=args.with_anon,
                             with_loader=args.with_loader, with_snapcall=args.with_snapcall,
                             with_launchcall=args.with_launchcall,
                             with_framecall=args.with_framecall, with_readycall=args.with_readycall,
                              with_admitcall=args.with_admitcall, with_entrycall=args.with_entrycall,
                              with_imagecall=args.with_imagecall, with_earlycall=args.with_earlycall,
                              with_pipeline=args.with_pipeline, with_bootflow=args.with_bootflow,
                              with_faultcall=args.with_faultcall, with_ingresscall=args.with_ingresscall,
                              with_bootvector=args.with_bootvector, with_framevector=args.with_framevector,
                              with_stopvector=args.with_stopvector, with_framepair=args.with_framepair, with_bootpair=args.with_bootpair,
                              with_haltframe=args.with_haltframe, with_haltstop=args.with_haltstop,
                              with_boottail=args.with_boottail, with_frametail=args.with_frametail, with_faultgate=args.with_faultgate,
                              with_captureview=args.with_captureview,
                              with_bootroot=args.with_bootroot,
                              with_start32=args.with_start32,
                              with_trapbank=args.with_trapbank,
                              with_bootdata=args.with_bootdata,
                              with_bootview=args.with_bootview), sort_keys=True))
