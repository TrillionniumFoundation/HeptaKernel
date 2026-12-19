#!/usr/bin/env python3
"""Fixed public-wrapper bytes and conditional u64 ABI transport.
This new finite data method never imports a subject, emits code, or launches a process.
Private callee execution is not modeled; normal-return and frame conditions stay explicit.
"""
import argparse
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import struct
import sys
import traceback

ROOT = Path("/tmp/heptakernel-8180-f10-public-wrapper-l-02")
METHOD_NAME = "check-public-wrapper-data.py"
MAX_INPUT = 16777216
MAX_REPORT = 8388608
ROOT_SCHEMA = "heptakernel.fixed-public-wrapper-data-manifest.v1"

FIXED_INPUTS = json.loads(r'''[{"role":"source_dispatch_compose","relative_path":"inputs/source_dispatch_compose.data","kind":"ascii_source","identity":{"bytes":76578,"sha256":"a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605","git_blob":"7dfb73ff5862e8bb52743274820b8af36625cbf5"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_dispatch_compose.hepta"}},{"role":"object_dispatch_compose","relative_path":"inputs/object_dispatch_compose.data","kind":"elf_data","identity":{"bytes":66248,"sha256":"9444c830e48e076a622bdcbd810b785971d7a57b2ed89ebf6f38d47cfbd13f98","git_blob":"dbb8d075d7c962a9d92c776471139664b527429e"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/dispatch_compose/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_dispatch_failstop","relative_path":"inputs/source_dispatch_failstop.data","kind":"ascii_source","identity":{"bytes":80612,"sha256":"e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9","git_blob":"ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_dispatch_failstop.hepta"}},{"role":"object_dispatch_failstop","relative_path":"inputs/object_dispatch_failstop.data","kind":"elf_data","identity":{"bytes":69192,"sha256":"954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff","git_blob":"beeeb17d391aac24371acab15c516d00fd8d48aa"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/dispatch_failstop/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_frame_content","relative_path":"inputs/source_frame_content.data","kind":"ascii_source","identity":{"bytes":86275,"sha256":"0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6","git_blob":"a8d56c45715cb26af2b03441f41029177bcaabbe"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_frame_content.hepta"}},{"role":"object_frame_content","relative_path":"inputs/object_frame_content.data","kind":"elf_data","identity":{"bytes":73656,"sha256":"034b3bcb80f2033629b913987b9433f1a9bdb1d6b691b38bdd8485c58959f803","git_blob":"341db744f5176e2455e7fc8ceb3647c8b29b0cc3"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/frame_content/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_idle_compensation","relative_path":"inputs/source_idle_compensation.data","kind":"ascii_source","identity":{"bytes":8458,"sha256":"8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f","git_blob":"8ddaf43736f244d94782661d044a41f78b887597"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_idle_compensation.hepta"}},{"role":"object_idle_compensation","relative_path":"inputs/object_idle_compensation.data","kind":"elf_data","identity":{"bytes":7808,"sha256":"9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627","git_blob":"1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/idle_compensation/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_reserved_compensation","relative_path":"inputs/source_reserved_compensation.data","kind":"ascii_source","identity":{"bytes":13279,"sha256":"9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42","git_blob":"574d30f973e47ae6a3259e565b92ab99b2b45c82"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_reserved_compensation.hepta"}},{"role":"object_reserved_compensation","relative_path":"inputs/object_reserved_compensation.data","kind":"elf_data","identity":{"bytes":12280,"sha256":"2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5","git_blob":"05c67498e3e06cdad1e5ef929b7442f60e614c0b"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/reserved_compensation/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_restore_select","relative_path":"inputs/source_restore_select.data","kind":"ascii_source","identity":{"bytes":84120,"sha256":"2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e","git_blob":"c9e3482dabcacd92167bebcd34f6fc90fe4f256f"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_restore_select.hepta"}},{"role":"object_restore_select","relative_path":"inputs/object_restore_select.data","kind":"elf_data","identity":{"bytes":72256,"sha256":"4c91ae4ebe35c2ee13db707411412c22de08460823e2caf24cd7dcb2a663d64b","git_blob":"c782c962869f30f7ac215d8603dff5128c61bd2d"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/restore_select/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_rollback_compose","relative_path":"inputs/source_rollback_compose.data","kind":"ascii_source","identity":{"bytes":39522,"sha256":"5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5","git_blob":"e014856779b4f36a557de5aa940eb79acdb76fba"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_rollback_compose.hepta"}},{"role":"object_rollback_compose","relative_path":"inputs/object_rollback_compose.data","kind":"elf_data","identity":{"bytes":33224,"sha256":"8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a","git_blob":"d7c7e7c75b70e36e57d93a25c3463620d51559b7"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/rollback_compose/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_stack_bounded_dispatch","relative_path":"inputs/source_stack_bounded_dispatch.data","kind":"ascii_source","identity":{"bytes":85613,"sha256":"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5","git_blob":"d4de068775008199b30699cd89f756220d5b8f6a"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_stack_bounded_dispatch.hepta"}},{"role":"object_stack_bounded_dispatch","relative_path":"inputs/object_stack_bounded_dispatch.data","kind":"elf_data","identity":{"bytes":73120,"sha256":"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469","git_blob":"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/stack_bounded_dispatch/output-1","content_identity_not_bare_blob_claim":true}},{"role":"source_terminal_dispatch","relative_path":"inputs/source_terminal_dispatch.data","kind":"ascii_source","identity":{"bytes":79715,"sha256":"c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a","git_blob":"6b681b7140dccdf55313889c8a217e722f76010d"},"origin":{"commit":"101623746bbf761b6a68803fb0393f48c6c2bb0d","path":"src/x86_native_terminal_dispatch.hepta"}},{"role":"object_terminal_dispatch","relative_path":"inputs/object_terminal_dispatch.data","kind":"elf_data","identity":{"bytes":68512,"sha256":"87a82c6a05d293be30f5d97e506042da8336a28cf2e9c614cdb75c523756e385","git_blob":"ac91ad196c94de40d7d221d5d9171cfc056a1ff6"},"origin":{"archive_manifest":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e","member":"pairs/terminal_dispatch/output-1","content_identity_not_bare_blob_claim":true}},{"role":"raw_inventory","relative_path":"inputs/raw_inventory.data","kind":"ascii_data","identity":{"bytes":23800,"sha256":"7036caa95ce511076a3fb31814c4f702d7f9aa0f11351caff10e0f89ff468c29","git_blob":"b0a22a54a6321c16f8a6643a72cf238949fa8987"},"origin":"raw data inventory"},{"role":"raw_original","relative_path":"inputs/raw_original.data","kind":"ascii_data","identity":{"bytes":80118,"sha256":"c18cc528843f4e9e9a1766dc1695929c0e72f026db93c0abc1b9c53c08fd920f","git_blob":"9d021f6bfe11a480bc721244ef589b9318e40e02"},"origin":"unique c00f6b record"},{"role":"raw_capture_source","relative_path":"inputs/raw_capture_source.data","kind":"ascii_data","identity":{"bytes":6985,"sha256":"f1332a94f896cf2710d5590d9d31a0ec9fcd08acfa3897d0ec056e0c6af35b81","git_blob":"6ad21e6af86d37e6aaee38e122c26af3f3fc02aa"},"origin":"raw reader source; never invoke"},{"role":"raw_capture_plan","relative_path":"inputs/raw_capture_plan.data","kind":"ascii_data","identity":{"bytes":6560,"sha256":"22f6f484877c7a34f16f2848602ae57cc9bb7bd634d22afa7b11738f05e9bb86","git_blob":"846b59e1b44a4dd4dd103fbcf8db476b26726fe0"},"origin":"raw reader fixed input plan"},{"role":"family_projection","relative_path":"inputs/family_projection.data","kind":"ascii_data","identity":{"bytes":119640,"sha256":"e3414a872819ed3fe776555b13c84b1b0f5fba8e253fedba5724740715339ea7","git_blob":"faacb240cce40ffb7aee4d7d727dc958098e69a5"},"origin":"complete saved interval projection"},{"role":"family_original","relative_path":"inputs/family_original.data","kind":"ascii_data","identity":{"bytes":8624,"sha256":"a424c348c6160e0ff24d33accab7b271a5995a86b1153b984371ef771647c5a0","git_blob":"bdb01e0926e46b4d40fc256829130b453377fd3f"},"origin":"unique 7e86d0 to cbd1f2 record"},{"role":"object_table","relative_path":"inputs/object_table.data","kind":"ascii_data","identity":{"bytes":21708,"sha256":"c00ca016fc1f6b075527bb4e79559b6ba5f0894c10e1076b4f8ca45f8503b6d9","git_blob":"3048d8cf6c03fa19575f60bb1dedd97a39c1383e"},"origin":"original nine pairs input/output table"},{"role":"family_inventory","relative_path":"inputs/family_inventory.data","kind":"ascii_data","identity":{"bytes":71822,"sha256":"770e50b59dd5fe308fc37e524f7a87f2dc1930f05e15da7157cac4bfaaa8b00f","git_blob":"2d42c34b71ddc533a0977841dd1bdee266e5dad2"},"origin":"nine source inventory"},{"role":"compiler_template","relative_path":"inputs/compiler_template.data","kind":"ascii_data","identity":{"bytes":115113,"sha256":"2d9f296dacb0bcfbfcb99506b2e1bfaa65a83fe28028cc7341c3a03143281a45","git_blob":"2d0d0f8cb1bedef924f623536ec57daafed2c399"},"origin":"exact kernel authoring template"},{"role":"compiler_numeric","relative_path":"inputs/compiler_numeric.data","kind":"ascii_data","identity":{"bytes":126005,"sha256":"78ab5a68a62a21fb2a8a7f17af3aab13b461280591c7343ff910acd6d95d0ad0","git_blob":"ac9ed0467044f9dd9e762fb4f263f1d51d7a9aac"},"origin":"exact kernel numeric authoring"},{"role":"compiler_candidate","relative_path":"inputs/compiler_candidate.data","kind":"ascii_data","identity":{"bytes":570742,"sha256":"42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715","git_blob":"6fc7d083902a2a5aafd9a3cd8c68bb4fff9d593b"},"origin":"exact reconstructed compiler HIA data"},{"role":"compiler_link_input","relative_path":"inputs/compiler_link_input.data","kind":"ascii_data","identity":{"bytes":570753,"sha256":"b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f","git_blob":"0c525556710436dc2dfe460872f3979defa50867"},"origin":"first-line-only compiler build input data"},{"role":"construction_receipt","relative_path":"inputs/construction_receipt.data","kind":"ascii_data","identity":{"bytes":13564,"sha256":"d421786abc14e97c054c2cce3f8e2fc3bda001762dd90f286c7c73d1cb9b4ca9","git_blob":"f2ad09eef5195f566cc898394b669348a2cfc5a8"},"origin":"original source-construction receipt"},{"role":"compiler_build_report","relative_path":"inputs/compiler_build_report.data","kind":"ascii_data","identity":{"bytes":4363,"sha256":"85c88ac72d38d33cfdd7f52d3ac8d214994ad3a113a555a2e0ed3848c4094917","git_blob":"3f9f2baba431bafe33462daa944a4ab7399954fa"},"origin":"original compiler build pair report"},{"role":"compiler_build_original","relative_path":"inputs/compiler_build_original.data","kind":"ascii_data","identity":{"bytes":9897,"sha256":"36ad0c8fae541698af0e149b75045aa73858dfd4d2713841a45ecd341a33e777","git_blob":"99bbcd0a74d4435cb5aeeea6f143a5099862cb2b"},"origin":"original compiler build receipt"},{"role":"compiler_build_spec","relative_path":"inputs/compiler_build_spec.data","kind":"ascii_data","identity":{"bytes":711,"sha256":"1d8435f5ac9c130d154738f129e73362234f2419d72b6bbd75eaa499077d48b2","git_blob":"729611f94fe9e015210f99949eed0ff493baa7f2"},"origin":"original compiler build spec"},{"role":"lowering_evidence","relative_path":"inputs/lowering_evidence.data","kind":"ascii_data","identity":{"bytes":80043,"sha256":"65efe4d66e782b57d3c04baa24ad1a83dfe246e20b689eac24cef0945a63e2bd","git_blob":"2486ad224dbd18bd89c19eb5ebfcae5ed879bd3e"},"origin":"complete fixed lowering source selection"}]''')
HOSTS = json.loads(r'''[{"role":"host_python","path":"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12","identity":{"bytes":13363368,"sha256":"ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796","git_blob":"fc1b02c448b9d7b4e425bb1b33437054a674e437"}},{"role":"host_bash","path":"/bin/bash","identity":{"bytes":1298416,"sha256":"223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f","git_blob":"f486ce392509734fbb14849290d2e397c380ff54"}},{"role":"host_env","path":"/usr/bin/env","identity":{"bytes":56144,"sha256":"eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e","git_blob":"d97167b4c29f88b4597b7963b341b71323c0c9df"}},{"role":"host_timeout","path":"/usr/bin/timeout","identity":{"bytes":47984,"sha256":"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1","git_blob":"f64c5721a60b5061d44f90afadba5b554e6f5b56"}}]''')
MODULES = json.loads(r'''[{"name":"dispatch_compose","source_role":"source_dispatch_compose","object_role":"object_dispatch_compose","source_path":"src/x86_native_dispatch_compose.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":65500}],"text_identity":{"bytes":65599,"sha256":"0a99dc40f52c08f239fec1a19458bf23af9f4acc51985cded25de383f54d394d","git_blob":"ab300012225c9172a6fcb2ea1f1a792532ea6824"},"original_pair_report":{"bytes":7141,"sha256":"03a8b43b3f058875fbe9bd5b1b9590f7a9325dcb8068a4f707293626b4179e22","git_blob":"01b1a3fe58eae6dac31f918d454252fe2bc7c63f"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":58697,"private_f0_end_by_compiler_order":63502,"private_f0_frame":2976,"private_f0_declared_name_count":149,"private_f0_source_body":{"bytes":4715,"sha256":"e17015458034afcf729ed86299c3563decb0596a03c18eee95f472e18e3e767f","git_blob":"294fbedbd752c6bb5880537c8e59d2dfcab97cc9"},"wrapper_frame":160,"public_call":65585,"public_return":65590,"whole_private_f0_preexisting_match":null},{"name":"dispatch_failstop","source_role":"source_dispatch_failstop","object_role":"object_dispatch_failstop","source_path":"src/x86_native_dispatch_failstop.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":68442}],"text_identity":{"bytes":68541,"sha256":"95e1ea3fe6f99fd3b9103391480a7a7daae6b39372b33aae74d0ea441206e2a9","git_blob":"a98a3e3ca1622b94337a1377c0bda514b407e9e6"},"original_pair_report":{"bytes":7146,"sha256":"ae41d8f8e4e2b47e2bc42dd1b170ee647e66576be32e1425a7a15c9d80b39ac1","git_blob":"450f8679f6135bb8ec80296ecaf67e629e6d5558"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":65767,"private_f0_end_by_compiler_order":66444,"private_f0_frame":960,"private_f0_declared_name_count":23,"private_f0_source_body":{"bytes":896,"sha256":"5144af41a148e161ef736bf649e9ca426fa92640eff465df1f42467c97e4e770","git_blob":"3a1da92832fa742fd8ae787b3a81515a5f3b17ea"},"wrapper_frame":160,"public_call":68527,"public_return":68532,"whole_private_f0_preexisting_match":null},{"name":"frame_content","source_role":"source_frame_content","object_role":"object_frame_content","source_path":"src/x86_native_frame_content.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":72909}],"text_identity":{"bytes":73008,"sha256":"099af28f9ac7bc9d35262391c59963ada1520b6a85ab494b98c818bb3110e1f0","git_blob":"b3e0ecf632ff0f2b6c98d830c8e030bbe686de61"},"original_pair_report":{"bytes":7126,"sha256":"388a0488502ba02c087b3bbc7b3d046fd5f7c490b3007dcfb0f0dbad67046b1b","git_blob":"c9afacf4d7c4c711473308bbd8ad020f31be419b"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":67632,"private_f0_end_by_compiler_order":70911,"private_f0_frame":2320,"private_f0_declared_name_count":108,"private_f0_source_body":{"bytes":3784,"sha256":"a2eb2624d5267a08f3c22858c4824dda079b30730220e8ac71d9d93920ce8067","git_blob":"051d816eea5e4d805d1ae5cadbb12aee49314f44"},"wrapper_frame":160,"public_call":72994,"public_return":72999,"whole_private_f0_preexisting_match":null},{"name":"idle_compensation","source_role":"source_idle_compensation","object_role":"object_idle_compensation","source_path":"src/x86_native_idle_compensation.hepta","roles":{"f12":"f0","f38":"f38","f39":"f39"},"exports":[{"bytes":89,"name":"f0","offset":7069}],"text_identity":{"bytes":7158,"sha256":"10e34c9f7600808ebeea48bdbace0d4f174ffc42b141292fb9c79ea3617d755f","git_blob":"4a888c98b3a51dece71879e20ee7a0425b6e3588"},"original_pair_report":{"bytes":7131,"sha256":"2bdba40e62de437fbf4d6372d591ebfeff6a8f2c433fcbeef66109cb83ec3419","git_blob":"2a709d0f4086a68f022cf703596b13b2f808b3c5"},"argument_names":["slot","before","count","current","selected"],"argument_count":5,"private_f0_entry":2011,"private_f0_end_by_compiler_order":5071,"private_f0_frame":2224,"private_f0_declared_name_count":102,"private_f0_source_body":{"bytes":3612,"sha256":"b9a7a2c80dfe66ebb31e1b4de8cf7f5b5a440151325682b30f3cc6ad0a95f123","git_blob":"65a6b4c830cb239119ff4d0763c875c7353032be"},"wrapper_frame":144,"public_call":7144,"public_return":7149,"whole_private_f0_preexisting_match":"f12"},{"name":"reserved_compensation","source_role":"source_reserved_compensation","object_role":"object_reserved_compensation","source_path":"src/x86_native_reserved_compensation.hepta","roles":{"f10":"f0","f11":"f2","f12":"f4","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":11527}],"text_identity":{"bytes":11626,"sha256":"50e93a7c6ace070b030205ff4d8aca04d020b6fa29f72d4afc7f5e7ebca968cb","git_blob":"e1fcb27e30cc0563989110cdf9a22fd85bf6ee71"},"original_pair_report":{"bytes":7166,"sha256":"ac4e329662715091b9105a7f96b4a31ded9fe6d1db182670e0909af71ef2c1b8","git_blob":"b0d973175a5553f2a1d4f247279139e6a55ebf34"},"argument_names":["slot","before","count","current","selected","reason"],"argument_count":6,"private_f0_entry":6990,"private_f0_end_by_compiler_order":9529,"private_f0_frame":1808,"private_f0_declared_name_count":76,"private_f0_source_body":{"bytes":2165,"sha256":"c1c2497dcf0367d0669d9a015411f7e58bb871ae66fe56391bb9750eb19d09da","git_blob":"6868f4d11c87dfed087cc9a8fba2c9d933c32471"},"wrapper_frame":160,"public_call":11612,"public_return":11617,"whole_private_f0_preexisting_match":"f10"},{"name":"restore_select","source_role":"source_restore_select","object_role":"object_restore_select","source_path":"src/x86_native_restore_select.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":71503}],"text_identity":{"bytes":71602,"sha256":"fcaf6c2512584fed2bc2f924e46ebde21eb53d676c6e428c4dc44008bee6d687","git_blob":"0143b497e538e95b8f0e9822999b3c7715192b5e"},"original_pair_report":{"bytes":7131,"sha256":"0b55fdd99e8084bdbe551ebb975c1aea877850278dcb54dca5a7d0860b18adc2","git_blob":"7f63bcd2bc8db1067be75dc49b85f426a1934ec5"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":66444,"private_f0_end_by_compiler_order":69505,"private_f0_frame":2224,"private_f0_declared_name_count":102,"private_f0_source_body":{"bytes":3507,"sha256":"60026ad8dcbc8ef3e3fd78745e22eb6bb1ca4b5dd6af9bd28cf25f684919f217","git_blob":"fd6851111628ed02370e80de2f5a271e9753f3fe"},"wrapper_frame":160,"public_call":71588,"public_return":71593,"whole_private_f0_preexisting_match":null},{"name":"rollback_compose","source_role":"source_rollback_compose","object_role":"object_rollback_compose","source_path":"src/x86_native_rollback_compose.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":32471}],"text_identity":{"bytes":32570,"sha256":"8a720305ef3a8d32c6bf942cb966a72f29e92b64573dd9b971c348b145e10541","git_blob":"af2ac568d8aca919dbd4e615638acbde3774820f"},"original_pair_report":{"bytes":7141,"sha256":"493fe00e42c6e34c6816eabb2110e602f92a06b013bc4fbfe8010ac7ff78c86f","git_blob":"06e619baa21098671d34c4b002fb35ed4df65d1b"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":28588,"private_f0_end_by_compiler_order":30473,"private_f0_frame":1584,"private_f0_declared_name_count":62,"private_f0_source_body":{"bytes":2344,"sha256":"f02639bffefde268d3d5770fd4e846fa65d7a3b94a34a0aef3c7afef9647df9f","git_blob":"6a61d6603017864932adfbd5337d5251fe4c0d0d"},"wrapper_frame":160,"public_call":32556,"public_return":32561,"whole_private_f0_preexisting_match":null},{"name":"stack_bounded_dispatch","source_role":"source_stack_bounded_dispatch","object_role":"object_stack_bounded_dispatch","source_path":"src/x86_native_stack_bounded_dispatch.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":72371}],"text_identity":{"bytes":72470,"sha256":"2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a","git_blob":"3bf25e67735e57fbac127926dce096fd47d888be"},"original_pair_report":{"bytes":7171,"sha256":"ce32d9c585403be0fee01b38c736b03f8f4f6d0c591c8dfb08a5aa2897d9a5e3","git_blob":"716ecadd8315e217f181cd1843902a670c9fcb7e"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":66742,"private_f0_end_by_compiler_order":70373,"private_f0_frame":2512,"private_f0_declared_name_count":120,"private_f0_source_body":{"bytes":4276,"sha256":"399dc8356d1d23a0f8389d4fa0cbae2e4798618dbdc21c2c5044bff8dd48ff98","git_blob":"1fa0e9ee16403155430c75399699cac4b97bc59a"},"wrapper_frame":160,"public_call":72456,"public_return":72461,"whole_private_f0_preexisting_match":null},{"name":"terminal_dispatch","source_role":"source_terminal_dispatch","object_role":"object_terminal_dispatch","source_path":"src/x86_native_terminal_dispatch.hepta","roles":{"f10":"f10","f11":"f11","f12":"f12","f38":"f38","f39":"f39"},"exports":[{"bytes":99,"name":"f0","offset":67765}],"text_identity":{"bytes":67864,"sha256":"f3ce758b379995c10e1689d4c7606a7aa8edd2daecede616fe111211468de9ea","git_blob":"461cd5120bd8820bdfd670d11f01ff363315fd34"},"original_pair_report":{"bytes":7146,"sha256":"5eda81cc772fcda37ce533abc03ed878af0fc6c6cfd77c56931104c71e1c0f11","git_blob":"a4f90bad4ec51dca7ff47ad02f46e76af63b8756"},"argument_names":["packed","prior","table_ready","frames","tops","before"],"argument_count":6,"private_f0_entry":65030,"private_f0_end_by_compiler_order":65767,"private_f0_frame":944,"private_f0_declared_name_count":22,"private_f0_source_body":{"bytes":931,"sha256":"9a63b8c5080fe62b18be4bcc7fcf56d9da534910bb7d693c2ccdb6b5645395a6","git_blob":"e89487fed3fdbadcf76e487c7d8e670e6825502f"},"wrapper_frame":160,"public_call":67850,"public_return":67855,"whole_private_f0_preexisting_match":null}]''')

PRECONDITIONS = [
 "64-bit ordinary near CALL/RET and the explicitly decoded instruction semantics apply. All touched code, stack and memory accesses complete normally; canonical numeric offsets alone do not prove mappings or permissions.",
 "Use a uniform code load bias. The caller supplies full u64 arguments in RDI, RSI, RDX, RCX, R8 and, where present, R9; RSP+8 is 16-byte aligned at public entry. The method does not observe a live ABI entry.",
 "Let P be public-entry RSP minus eight. Every stated stack offset is nonwrapping and addresses valid ordinary writable RAM. Logical disjointness must also be physical disjointness; alternate virtual mappings must not alias protected data.",
 "The private callee consumes the exact n 16-byte-stride u64 payload slots through RDI and receives the qword result address through RSI. Its complete behavior is outside this wrapper proof except for separately cited preexisting private byte relations.",
 "Conditional normal private return must reach the exact saved call continuation, restore public RBP=P and RSP=P-W, and write one unrestricted u64 q into the designated result qword at P-64. It must preserve the rest of the public activation including incoming return at P+8 and saved external BP at P.",
 "The private callee must preserve RBX and R12-R15 and the applicable external ABI control state, including direction flag, x87 control and MXCSR control bits. The wrapper does not establish this property for a callee by not writing those registers itself.",
 "Allow private activation writes, the designated result and separately specified shared effects only under the callee's required frame condition. The shared state and complete transitive private activation must not physically alias protected public activation, enclosing caller memory, code or immutable argument sources. Offset geometry is not a behavioral preservation proof.",
 "All original private-callee, source-to-machine and environmental conditions remain in force. The two existing full private f0 byte matches do not by themselves discharge the callee's normal-completion or preservation obligations.",
 "No asynchronous interrupt, exception handler, nested entry, concurrent writer or external agent may disturb the activation, code, argument payload, result or control cells used by this conditional relation. No IRQ, atomic, fence, scheduler or SMP guarantee is derived.",
 "CET shadow-stack and other control-flow enforcement state is either outside the model or independently consistent with every CALL and RET here. The extra architectural state is not validated by ordinary stack-slot arithmetic.",
 "For seven source f0 bodies, naming/address association uses the pinned compiler's exact source order, export-name lookup and fixup convention plus a verified entry prologue. The complete body semantics and all transitive stack bounds remain unproved here."
]

def require(ok, code, detail=""):
    if not ok:
        raise ValueError(code + (": " + detail if detail else ""))

def integer(x, low, high, code):
    require(type(x) is int and low <= x <= high, code)
    return x

def identity(raw):
    require(type(raw) is bytes, "bytes identity")
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}

def trio(x):
    require(type(x) is dict, "identity object")
    n=integer(x.get("bytes"),0,MAX_INPUT,"identity length")
    s=x.get("sha256");g=x.get("git_blob")
    require(type(s) is str and re.fullmatch(r"[0-9a-f]{64}",s),"identity SHA")
    require(type(g) is str and re.fullmatch(r"[0-9a-f]{40}",g),"identity Git")
    return {"bytes":n,"sha256":s,"git_blob":g}

def bind(x,y,code):
    require(trio(x)==trio(y),code)

def object_pairs(items):
    out={}
    for k,v in items:
        require(k not in out,"duplicate JSON key",k)
        out[k]=v
    return out

def parse_json(raw, role):
    require(type(raw) is bytes and len(raw)<=MAX_INPUT,"JSON byte bound",role)
    return json.loads(raw.decode("ascii"),object_pairs_hook=object_pairs,parse_float=Decimal,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite "+x)))

def encoded(value):
    # Reports contain generated integers/booleans/strings only, never Decimal timings.
    raw=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")
    require(len(raw)<=MAX_REPORT,"report size")
    return raw

def stable(st):
    return {"dev":st.st_dev,"ino":st.st_ino,"mode":stat.S_IMODE(st.st_mode),"size":st.st_size,
            "mtime_ns":st.st_mtime_ns,"ctime_ns":st.st_ctime_ns,"nlink":st.st_nlink}

def no_symlinks(path):
    p=Path(path)
    require(p.is_absolute(),"absolute path")
    for q in [p,*p.parents]:
        require(not stat.S_ISLNK(os.lstat(q).st_mode),"symlink",str(q))

def read_fixed(path,pin=None,private=True):
    declared=Path(path)
    p=declared if private else declared.resolve(strict=True)
    no_symlinks(p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and a.st_nlink==1,"single regular file",str(p))
        require(0<=a.st_size<=MAX_INPUT,"input size",str(p))
        if private:
            require(stat.S_IMODE(a.st_mode)==0o600,"private mode0600",str(p))
        chunks=[];size=0
        while True:
            block=os.read(fd,65536)
            if not block:break
            chunks.append(block);size+=len(block)
            require(size<=MAX_INPUT,"stream bound")
        raw=b"".join(chunks);z=os.fstat(fd)
    finally:
        os.close(fd)
    end=os.stat(p,follow_symlinks=False)
    require(private or declared.resolve(strict=True)==p,"host path resolution stable",str(declared))
    require(stable(a)==stable(z)==stable(end) and len(raw)==a.st_size,"stable complete file",str(p))
    got=identity(raw)
    if pin is not None:bind(got,pin,"whole input "+str(p))
    return raw,{"path":str(declared),"resolved_path":str(p),"identity":got,"stat":stable(end)}

def write_exclusive(path,data):
    require(not os.path.lexists(path),"fresh output",str(path))
    raw=encoded(data)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw);f.flush();os.fsync(fd)
    finally:
        os.close(fd)
    got,_=read_fixed(path,identity(raw))
    require(got==raw,"output complete readback")
    return identity(raw)

def align8(x):
    return (x+7)//8*8


def bind_identity(x,y,code):
    bind(x,y,code)

def inspect_elf(raw, spec):
    require(type(raw) is bytes and len(raw) <= 1048576, "bounded ELF")
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    require(raw[:16] == ident and len(raw) >= 512, "ELF identity")
    header = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    text_length = spec["text_identity"]["bytes"]
    integer(text_length, 1, 1048576, "text size")
    sym_offset = align8(64 + text_length)
    strings_offset = sym_offset + 72
    section_strings = (b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
                       b".note.GNU-stack\0.rela.text\0")
    section_strings_offset = strings_offset + 4
    shoff = align8(section_strings_offset + len(section_strings))
    expected_header = (1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 7, 4)
    require(header == expected_header and len(raw) == shoff + 7 * 64,
            "complete canonical ELF header/layout", spec["name"])
    require(len(spec["exports"]) == 1, "one saved export")
    export = spec["exports"][0]
    require(set(export) == {"name", "offset", "bytes"} and export["name"] == "f0",
            "saved f0 export")
    integer(export["offset"], 0, text_length - 1, "export offset")
    integer(export["bytes"], 1, text_length, "export bytes")
    require(export["offset"] + export["bytes"] == text_length, "wrapper suffix")
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, 0, 64, text_length, 0, 0, 16, 0),
        (7, 2, 0, 0, sym_offset, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_offset, 4, 0, 0, 1, 0),
        (23, 3, 0, 0, section_strings_offset, len(section_strings), 0, 0, 1, 0),
        (33, 1, 0, 0, shoff, 0, 0, 0, 1, 0),
        (49, 4, 0, 0, shoff, 0, 2, 1, 8, 24),
    ]
    text = raw[64:64 + text_length]
    bind_identity(identity(text), spec["text_identity"], "complete ELF text")
    expected = bytearray(len(raw))
    expected[:16] = ident
    struct.pack_into("<HHIQQQIHHHHHH", expected, 16, *expected_header)
    expected[64:64 + text_length] = text
    symbols = [(0, 0, 0, 0, 0, 0), (0, 3, 0, 1, 0, 0),
               (1, 18, 0, 1, export["offset"], export["bytes"])]
    for index, symbol in enumerate(symbols):
        struct.pack_into("<IBBHQQ", expected, sym_offset + 24 * index, *symbol)
    expected[strings_offset:strings_offset + 4] = b"\0f0\0"
    expected[section_strings_offset:section_strings_offset + len(section_strings)] = section_strings
    for index, section in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", expected, shoff + 64 * index, *section)
    require(bytes(expected) == raw, "every nontext ELF byte reconstructed", spec["name"])
    return text, {
        "whole_object": identity(raw), "text": identity(text), "text_file_offset": 64,
        "section_count": 7, "symbol_count": 3, "undefined_symbols": 0,
        "relocation_records": 0, "section_offsets": {
            "symtab": sym_offset, "strtab": strings_offset,
            "shstrtab": section_strings_offset, "section_table": shoff,
        },
        "all_nontext_bytes_including_zero_padding_reconstructed": True,
        "GNU_stack_section_requests_no_executable_stack": True,
        "actual_process_stack_permissions_observed": False,
        "export": export,
        "public_wrapper": {
            "text_start": export["offset"], "text_end": text_length,
            "bytes": export["bytes"],
            "identity": identity(text[export["offset"]:]),
            "status": "PENDING_SOURCE_ABI_CONTROL_AND_CALLER_BINDING",
            "instructions_decoded_here": False, "semantic_refinement": False,
        },
    }


def py_definitions(raw, expected_count):
    require(type(expected_count) is int and expected_count in (132,133),"fixed authoring function count")
    text=raw.decode("ascii")
    matches=list(re.finditer(r"^def ([A-Za-z_][A-Za-z0-9_]*)\(",text,re.M))
    require(len(matches)==expected_count and len({m[1] for m in matches})==expected_count,
            str(expected_count)+" unique authoring functions")
    return {m[1]:{"offset":m.start(),"raw":text[m.start():matches[i+1].start() if i+1<len(matches) else len(text)]}
            for i,m in enumerate(matches)}

def hia_definitions(raw):
    text=raw.decode("ascii")
    matches=list(re.finditer(r"^fn (f[0-9]+)\([^\n]*\n[\s\S]*?^end\n",text,re.M))
    require(matches and len({m[1] for m in matches})==len(matches),"unique HIA function names")
    cursor=text.find("\n")+1
    if text[cursor:].startswith("exports("):
        cursor=text.find("\n",cursor)+1
    out={}
    for ordinal,m in enumerate(matches):
        require(not text[cursor:m.start()].strip(),"complete function framing")
        out[m[1]]={"offset":m.start(),"raw":m[0],"order":ordinal};cursor=m.end()
    require(not text[cursor:].strip(),"HIA trailing data")
    return out

def bind_lowering(raws, data):
    e=data["lowering_evidence"];construction=data["construction_receipt"]
    require(e["schema"]=="heptakernel.public-wrapper-exact-kernel-lowering-evidence.v1","lowering schema")
    require(e["independent_source_to_machine_compiler_correctness_proof"] is False,"compiler proof limit")
    require(construction["status"]=="EXACT_HISTORICAL_SOURCE_RECONSTRUCTED_NEW_HEADER_DERIVED","original construction")
    keymap={"kernel_authoring_template":"compiler_template","kernel_authoring_numeric":"compiler_numeric",
            "kernel_candidate":"compiler_candidate","kernel_link_input":"compiler_link_input",
            "kernel_construction_receipt":"construction_receipt",
            "kernel_compiler_build_report":"compiler_build_report",
            "compiler_build_original":"compiler_build_original","compiler_build_spec":"compiler_build_spec"}
    for key,role in keymap.items():
        bind(identity(raws[role]),e["whole_inputs"][key],"whole exact compiler chain "+key)
    template=py_definitions(raws["compiler_template"],132)
    numeric=py_definitions(raws["compiler_numeric"],133)
    template_names=list(template);numeric_names=list(numeric)
    require("is_word" in template and "keyword" not in template and "keyword" in numeric,
            "unique numeric keyword expansion")
    keyword_index=template_names.index("is_word")+1
    require(numeric_names==template_names[:keyword_index]+["keyword"]+template_names[keyword_index:],
            "complete ordered authoring names with sole inserted keyword")
    template_text=raws["compiler_template"].decode("ascii")
    numeric_text=raws["compiler_numeric"].decode("ascii")
    require(template_text.count("KEYWORD_FUNCTION")==1 and
            len(re.findall(r"^KEYWORD_FUNCTION$",template_text,re.M))==1 and
            len(re.findall(r"^KEYWORD_FUNCTION$",template["is_word"]["raw"],re.M))==1 and
            "KEYWORD_FUNCTION" not in numeric_text,"one whole-line keyword placeholder after is_word")
    require(numeric["keyword"]["raw"].startswith("def keyword(s:readbuf, begin:u64, size:u64) -> u64:\n") and
            construction["function_names"]["keyword"]=="f33" and keyword_index==33,
            "fixed numeric keyword signature and original HIA association")
    candidate=hia_definitions(raws["compiler_candidate"])
    require(len(candidate)==133 and construction["shape"]=={"blocks":1847,"functions":133,"ops":9560},"original compiler shape")
    require(raws["compiler_candidate"].split(b"\n",1)[0]==b"hia-asm.v1 hepta.hia.program.v8 selfhost","candidate header")
    require(raws["compiler_link_input"].split(b"\n",1)[0]==b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec","derived header")
    require(raws["compiler_candidate"].split(b"\n",1)[1]==raws["compiler_link_input"].split(b"\n",1)[1],"entire unchanged compiler body")
    for role,name in [("compiler_template","kernel-authoring-template.txt"),("compiler_numeric","kernel-authoring-numeric.txt"),
                      ("compiler_candidate","candidate.hepta"),("compiler_link_input","kernel-compiler-link-input.hepta")]:
        bind(identity(raws[role]),construction["outputs"][name],"construction output "+role)
    require(len(e["definitions"])==23,"complete selected lowering definitions")
    receipts=[]
    for d in e["definitions"]:
        name=d["name"]
        for kind,mapping in [("template",template),("numeric",numeric)]:
            part=mapping[name]
            require(part["offset"]==d[kind]["offset"] and part["raw"]==d[kind+"_definition"],"whole authoring definition "+name)
            bind(identity(part["raw"].encode("ascii")),d[kind],"definition identity")
        h=d["candidate"];require(construction["function_names"][name]==h["name"],"HIA name relation")
        part=candidate[h["name"]]
        require(part["offset"]==h["offset"],"candidate definition offset")
        bind(identity(part["raw"].encode("ascii")),h,"candidate complete function")
        receipts.append({"name":name,"template":trio(d["template"]),"numeric":trio(d["numeric"]),
                         "candidate":{"name":h["name"],**trio(h)}})
    a=template["export_wrapper"]["raw"]
    expected_numeric=a.replace("FBASE","4096").replace("FSTRIDE","320").replace("get(w, 56)","state_get32(w, 56)")
    require(expected_numeric==numeric["export_wrapper"]["raw"],"exact wrapper template-to-numeric transformations")
    require(template["normalize"]["raw"]==numeric["normalize"]["raw"],"whole u64 normalizer identity")
    require("return t - @u64@ + 1" in template["read_type"]["raw"],"u64 type1")
    require(re.findall(r"if t == ([0-9]+):",template["normalize"]["raw"])==["14","15","13","16","4","10","3","5"],"type1 has no normalize write")
    compile_body=template["compile"]["raw"]
    require("if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:\n            put(w, 200, 1)" in compile_body,"kernel-tlb profile1")
    require("if get(w, 200) == 3:\n        return kernel_irq_export(o, w, record)" in a,"distinct IRQ profile")
    require("write4(o, at, pos - at - 4)" in template["fix_all"]["raw"],"exact relative fixup formula")
    require("put(w, fb, get(w, 56))" in template["function_start"]["raw"],"function entry recorded before prologue")
    b=data["compiler_build_report"];o=data["compiler_build_original"];spec=data["compiler_build_spec"]
    require(b["schema"]=="heptakernel.new-fixed-compiler-pair-result.v1" and b["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW","original build")
    require(b["actual_compiler_calls"]==2 and b["identical_outputs"] is True and b["first_failure"] is None,"two original successful builds")
    require(o["schema"]=="heptakernel.fixed-compiler-pair-original-execution.v1" and o["kind"]=="compiler_exec","original build receipt")
    require(o["initial_terminal"]["chunk_id"]=="c23580" and o["initial_terminal"]["session_id"]==85614,"original compiler initial")
    require(o["terminal"]["chunk_id"]=="0de023" and o["terminal"]["exit_code"]==0,"original compiler terminal")
    require(o["completed_without_replay"] is True and o["kernel_object_executions"]==0,"historical scope")
    require(b["spec"]==spec,"entire original build spec")
    bind(identity(raws["compiler_build_spec"]),b["spec_identity"],"spec identity")
    bind(identity(raws["compiler_link_input"]),spec["source"],"whole build input")
    embedded=[parse_json(line.encode("ascii"),"original compiler saved line")
              for line in o["first_whole_text_readback"]["output"].splitlines()]
    require([x["path"] for x in embedded]==["compiler-build-01/report.json","compiler-build-01.stdout","compiler-build-01.stderr"],"original build saved paths")
    require(embedded[0]["text"].encode("ascii")==raws["compiler_build_report"],"complete original build report bytes")
    for row,pin in [(embedded[1],o["original_stdout_identity"]),(embedded[2],o["original_stderr_identity"])]:
        bind(identity(row["text"].encode("ascii")),pin,"original compiler stream")
    require(embedded[2]["text"]=="","original compiler empty stderr")
    for c in b["commands"]:
        require(c["attempted"] is True and c["returncode"]==0 and c["stderr"]["bytes"]==0,"original subcompiler")
        bind(c["stdin"],identity(raws["compiler_link_input"]),"original subcompiler input")
        bind(c["stdout"],b["output"],"original subcompiler output")
    bind(b["output"],data["object_table"]["compiler"],"same kernel compiler used for nine objects")
    require(e["modules"]==MODULES,"whole fixed module table in source evidence")
    return {"exact_kernel_source_chain":True,"original_build_terminal":"0de023","selected_complete_definitions":receipts,
            "authoring_inventory":{"template_count":132,"numeric_count":133,"all_names_unique":True,
              "template_ordered_names":template_names,"numeric_ordered_names":numeric_names,
              "sole_inserted_name":"keyword","keyword_index":keyword_index,"original_hia_name":"f33",
              "one_template_placeholder_after_is_word":True,"numeric_placeholder_absent":True},
            "u64_normalization_no_instruction":True,"normal_profile":1,
            "new_compiler_or_constructor_calls":0,"compiler_correctness_proof":False,
            "association_limit":e["entry_binding_limit"]}

def bind_saved(data,raws):
    r=data["raw_inventory"];o=data["raw_original"];p=data["family_projection"];f=data["family_original"]
    require(r["schema"]=="heptakernel.public-wrapper-raw-inventory.v1" and
            r["status"]=="COMPLETE_RAW_BYTES_CAPTURED_NO_ABI_PROOF","original raw capture status")
    require(r["module_count"]==9 and r["wrapper_bytes"]==881 and r["whole_object_bytes"]==476296,"raw totals")
    require(r["all_eleven_afterreads_equal"] is True and len(r["whole_before"])==11 and
            r["whole_before"]==r["whole_after"],"raw eleven complete receipts")
    require(o["schema"]=="heptakernel.public-wrapper-raw-capture-original.v1","raw original schema")
    ob=o["observation"]
    require(ob["invocations"]==1 and ob["session"] is None and
            ob["original_initial"]==ob["original_terminal"] and
            ob["original_terminal"]["chunk_id"]=="c00f6b" and ob["original_terminal"]["exit_code"]==0,"raw unique original")
    bind(o["result"],identity(raws["raw_inventory"]),"raw result complete")
    bind(o["source"],identity(raws["raw_capture_source"]),"raw source data")
    bind(o["plan"],identity(raws["raw_capture_plan"]),"raw plan data")
    for key in ["stdout","stderr"]:
        bind(identity(o[key]["text"].encode("ascii")),o[key],"raw complete stream "+key)
    require(o["stderr"]["text"]=="" and o["failure_absent"] is True,"raw actual no failure")
    term=parse_json(o["stdout"]["text"].encode("ascii"),"raw stdout")
    bind(term["output"],identity(raws["raw_inventory"]),"raw stdout result")
    require(term["whole_afterreads"]==11,"raw stdout receipts")
    require(p["schema"]=="heptakernel.f10-family-byte-actual-saved-projection.v1" and p["status"]=="FIXED_PRIVATE_SLICE_BYTE_RELATIONS_PASS","saved family status")
    require(f["schema"]=="heptakernel.f10-family-byte-relations-original-execution.v1","family original schema")
    require(f["original_initial"]["chunk_id"]=="7e86d0" and f["original_initial"]["session_id"]==78506 and
            f["original_terminal"]["chunk_id"]=="cbd1f2" and f["original_terminal"]["exit_code"]==0,"family original terminal")
    bind(f["saved_projection"],identity(raws["family_projection"]),"family full projection")
    bind(f["report"],p["source_full_report"],"family report content identity")
    require(f["failure_absent"] is True and p["all_37_whole_afterreads_equal"] is True,
            "family complete saved receipt status")
    family_before=p["complete_whole_before"];family_after=p["complete_whole_after"]
    require(type(family_before) is dict and type(family_after) is dict and
            len(family_before)==37 and set(family_before)==set(family_after),"family thirty-seven receipt keys")
    for role,receipt in family_before.items():
        saved=family_after[role]
        require(type(receipt) is dict and type(saved) is dict and
                set(saved)=={"equal_to_before","whole"} and saved["equal_to_before"] is True and
                type(saved["whole"]) is dict and saved["whole"]==receipt,
                "family complete enveloped receipt "+role)
    require(f["all_nine_public_wrappers_pending"] is True and p["all_public_wrappers_pending"] is True,"preserve original wrapper status")
    for key in ["stdout","stderr"]:
        bind(identity(f["streams"][key]["full_text"].encode("ascii")),f["streams"][key],"family complete stream")
    require(f["streams"]["stderr"]["full_text"]=="","family empty stderr")
    require(data["object_table"]["module_count"]==9 and data["object_table"]["original_compiler_calls"]==18,"original object count")
    rawmap={x["module"]:x for x in r["modules"]};pmap={x["module"]:x for x in p["modules"]}
    table={x["name"]:x for x in data["object_table"]["modules"]}
    require(set(rawmap)==set(pmap)==set(table)=={x["name"] for x in MODULES},"all nine actual modules")
    return rawmap,pmap,table

def source_signature(raw,spec):
    s=raw.decode("ascii")
    require(s.startswith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"),"exact source profile")
    parts=hia_definitions(raw);names=list(parts)
    require(names[-3:]==["f0","f38","f39"],"private f0 directly precedes canonical helpers")
    body=parts["f0"]["raw"]
    bind(identity(body.encode("ascii")),spec["private_f0_source_body"],"complete private f0 source")
    m=re.fullmatch(r"fn f0\(([^)]*)\) -> \(u64\) effects\(privilege,atomic,read,write,trap\) entry\(start\)",body.splitlines()[0])
    require(m is not None,"full u64 f0 signature")
    params=m[1].split(",");names=[x.split(":")[0] for x in params]
    require(len(params)==spec["argument_count"] and len(params) in (5,6) and params==[n+":u64" for n in spec["argument_names"]],"all full-u64 arguments")
    require(body.splitlines()[1]=="block start("+m[1]+")","entry block parameters match signature")
    declarations=re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*):(u64|u32|bool)\b",body)
    unique=[];types={}
    for name,typ in declarations:
        if name not in types:
            unique.append(name);types[name]=typ
        else:
            require(types[name]==typ,"repeated SSA name type")
    require(unique[:len(params)]==names and len(unique)==spec["private_f0_declared_name_count"],"complete named slot count")
    frame=(len(unique)+1)*16+576
    require(frame==spec["private_f0_frame"] and 16<=frame<=4096,"source-derived single-probe frame")
    return {"parameters":names,"types":["u64"]*len(params),"result":"u64","source_order":parts["f0"]["order"],
            "whole_body":identity(body.encode("ascii")),"declared_name_count":len(unique),
            "private_frame":frame,"name_to_slot_enumeration":dict(zip(unique,range(len(unique)))),
            "complete_private_body_semantics_proved_here":False}


def reg(name):
    return {"kind":"reg","name":name,"width":64}

def mem(base,disp):
    return {"kind":"mem","base":base,"displacement":disp,"width":64,"address_width":64}

def immediate(value):
    return {"kind":"imm","encoded_width":32,"signed_value":value,"effective_u64":str(value & ((1<<64)-1))}

def decode_one(code,at,start):
    require(type(code) is bytes and type(at) is int and 0<=at<len(code),"bounded decode cursor")
    p=at;tail=code[p:]
    def take(n):
        require(n<=len(code)-p,"TRUNCATED_INSTRUCTION")
        return code[p:p+n]
    def disp_at(rel):
        require(rel+4<=len(tail),"TRUNCATED_DISPLACEMENT")
        return struct.unpack_from("<i",tail,rel)[0]
    operands=[];reads=[];writes=[];flags=[];kind="next";target=None
    if tail[:1]==b"\x55":
        n=1;op="PUSH";operands=[reg("RBP")];reads=["RBP","RSP"];writes=["RSP"]
    elif tail[:3]==b"\x48\x89\xe5":
        n=3;op="MOV";operands=[reg("RBP"),reg("RSP")];reads=["RSP"];writes=["RBP"]
    elif tail[:3]==b"\x48\x81\xec":
        n=7;v=disp_at(3);op="SUB";operands=[reg("RSP"),immediate(v)]
        reads=["RSP"];writes=["RSP"];flags=["CF","PF","AF","ZF","SF","OF"]
    elif tail[:3] in {b"\x48\x89\xf8",b"\x48\x89\xf0",b"\x48\x89\xd0",
                       b"\x48\x89\xc8",b"\x4c\x89\xc0",b"\x4c\x89\xc8"}:
        n=3;op="MOV"
        source={b"\x48\x89\xf8":"RDI",b"\x48\x89\xf0":"RSI",b"\x48\x89\xd0":"RDX",
                b"\x48\x89\xc8":"RCX",b"\x4c\x89\xc0":"R8",b"\x4c\x89\xc8":"R9"}[tail[:3]]
        operands=[reg("RAX"),reg(source)];reads=[source];writes=["RAX"]
    elif tail[:3] in {b"\x48\x89\x85",b"\x48\x89\xb5"}:
        n=7;op="MOV";source="RAX" if tail[2]==0x85 else "RSI"
        operands=[mem("RBP",disp_at(3)),reg(source)];reads=["RBP",source]
    elif tail[:3] in {b"\x48\x8b\x85",b"\x48\x8b\x87"}:
        n=7;op="MOV";base="RBP" if tail[2]==0x85 else "RDI"
        operands=[reg("RAX"),mem(base,disp_at(3))];reads=[base];writes=["RAX"]
    elif tail[:4]==b"\x48\x8b\x04\x24":
        n=4;op="MOV";operands=[reg("RAX"),mem("RSP",0)];reads=["RSP"];writes=["RAX"]
    elif tail[:3] in {b"\x48\x8d\xbd",b"\x48\x8d\xb5"}:
        n=7;op="LEA";destination="RDI" if tail[2]==0xbd else "RSI"
        operands=[reg(destination),mem("RBP",disp_at(3))];reads=["RBP"];writes=[destination]
    elif tail[:1]==b"\xe8":
        n=5;v=disp_at(1);op="CALL";target=start+p+n+v
        operands=[{"kind":"rel","encoded_width":32,"signed_displacement":v,"target_text_offset":target}]
        reads=["RSP"];writes=["RSP"];kind="call"
    elif tail[:1]==b"\xc9":
        n=1;op="LEAVE";reads=["RBP"];writes=["RSP","RBP"]
    elif tail[:1]==b"\xc3":
        n=1;op="RET";reads=["RSP"];writes=["RSP"];kind="return"
    else:
        raise ValueError("UNSUPPORTED_WRAPPER_ENCODING: "+str(start+p)+" "+tail[:8].hex())
    raw=take(n);off=start+p
    row={"offset":off,"size":n,"raw_hex":raw.hex(),"mnemonic":op,"operands":operands,
         "GPR_reads":reads,"GPR_writes":writes,"operand_width":64,
         "flags_read":[],"flags_write":flags,
         "flow":{"kind":kind,"next":off+n if kind!="return" else None}}
    if kind=="call":
        row["flow"].update({"target":target,"normal_return":off+n,
                            "normal_return_assumed_not_executed":True,
                            "CET_additional_state_not_modeled":True})
    if op=="RET":row["flow"]["CET_and_return_address_validity_assumed"]=True
    if op=="LEA":row["memory_access"]=False
    elif op in ("PUSH","LEAVE","RET","CALL"):row["implicit_stack_access"]=True
    elif any(x["kind"]=="mem" for x in operands):row["memory_access"]=True
    return row

def decode_complete(code,start,maximum):
    require(1<=len(code)<=maximum,"finite code slice")
    out=[];at=0
    while at<len(code):
        require(len(out)<64,"instruction count bound")
        row=decode_one(code,at,start);out.append(row);at+=row["size"]
    require(at==len(code) and b"".join(bytes.fromhex(r["raw_hex"]) for r in out)==code,"complete independent raw framing")
    return out

def want(row,mnemonic,operands):
    require(row["mnemonic"]==mnemonic and row["operands"]==operands,"exact typed wrapper operation",str(row["offset"]))
    require(row["operand_width"]==64 and row["flags_read"]==[],"full-width/no flag read")

def no_overlap(ranges):
    for a in ranges:
        require(type(a) is list and len(a)==2 and all(type(v) is int for v in a) and a[0]<a[1],"cell interval")
    for i,a in enumerate(ranges):
        for b in ranges[i+1:]:
            require(a[1]<=b[0] or b[1]<=a[0],"OVERLAPPING_ABI_CELLS")

def check_cells(count,frame,arguments,result):
    require(count in (5,6) and frame==16*(count+4),"wrapper frame formula")
    require(arguments==[[-frame+16*i,-frame+16*i+8] for i in range(count)],"EXACT_ARGUMENT_CELLS")
    require(result==[-64,-56],"EXACT_RESULT_CELL")
    no_overlap(arguments+[result,[0,8],[8,16],[-frame-8,-frame]])
    return True

def exact_call(row,entry):
    require(row["mnemonic"]=="CALL" and row["flow"]["target"]==entry,"CALL_TARGET_NOT_EXACT_PRIVATE_ENTRY")

def private_entry_prefix(text,spec,signature,wrapper):
    n=spec["argument_count"];frame=spec["private_f0_frame"];at=spec["private_f0_entry"]
    size=22+14*n
    require(at+size<=spec["private_f0_end_by_compiler_order"],"bounded complete private entry prefix")
    code=text[at:at+size];rows=decode_complete(code,at,128)
    require(len(rows)==5+2*n,"private prefix exact rows")
    want(rows[0],"PUSH",[reg("RBP")])
    want(rows[1],"MOV",[reg("RBP"),reg("RSP")])
    want(rows[2],"SUB",[reg("RSP"),immediate(frame)])
    want(rows[3],"MOV",[reg("RAX"),mem("RSP",0)])
    want(rows[4],"MOV",[mem("RBP",-8),reg("RSI")])
    params=[]
    for i,name in enumerate(signature["parameters"]):
        want(rows[5+2*i],"MOV",[reg("RAX"),mem("RDI",16*i)])
        want(rows[6+2*i],"MOV",[mem("RBP",-32-16*i),reg("RAX")])
        params.append({"source_parameter":name,"width":64,"external_register":wrapper["argument_registers"][i],
                       "wrapper_payload_relative_P":[-spec["wrapper_frame"]+16*i,-spec["wrapper_frame"]+16*i+8],
                       "private_payload_read_relative_RDI":[16*i,16*i+8],
                       "private_SSA_store_relative_child_RBP":[-32-16*i,-24-16*i],
                       "value":"arg"+str(i),"truncate_or_sign_extend":False})
    require(all(r["flow"]["kind"]=="next" for r in rows),"entry prefix has no hidden control")
    q=-spec["wrapper_frame"];child_bp=q-16
    child=[child_bp-frame,q]
    controls={"private_saved_public_BP":[child_bp,child_bp+8],
              "private_incoming_return":[q-8,q],
              "private_saved_result_pointer":[child_bp-8,child_bp]}
    # Convert all child-local payload slots to public-P coordinates before overlap.
    child_data=[[child_bp-8,child_bp]]+[[child_bp-32-16*i,child_bp-24-16*i] for i in range(n)]
    no_overlap(child_data+[controls["private_saved_public_BP"],controls["private_incoming_return"]])
    require(all(child[0]<=a[0]<a[1]<=q for a in child_data),"private entry locals inside activation")
    require(child[1]==wrapper["public_activation_relative_P"][0],"child immediately below public allocation")
    no_overlap([child,wrapper["public_activation_relative_P"]])
    return {"scope":"complete entry prologue and initial parameter copies only",
            "range":[at,at+size],"raw_identity":identity(code),"rows":rows,
            "private_source_function":"f0","private_frame_bytes":frame,
            "child_RBP_relative_P":child_bp,"child_entry_activation_relative_P":child,
            "child_control_cells_relative_P":controls,
            "probe":{"offset":rows[3]["offset"],"address_relative_P":child_bp-frame,"read_bytes":8,"normal_read_required":True},
            "parameter_transfers":params,"saved_result_pointer":{"private_cell_relative_child_RBP":[-8,0],"value_relative_P":-64},
            "public_result_vs_child_activation_disjoint":True,
            "complete_transitive_activation_bound_proved":False,
            "private_body_after_this_prefix_not_interpreted":True,
            "private_f0_source_association":"pinned compiler export-name/order/fixup convention plus this complete typed entry prefix"}

def wrapper_relation(rows,spec):
    n=spec["argument_count"];w=spec["wrapper_frame"]
    require(len(rows)==9+2*n,"complete wrapper instruction count")
    want(rows[0],"PUSH",[reg("RBP")])
    want(rows[1],"MOV",[reg("RBP"),reg("RSP")])
    want(rows[2],"SUB",[reg("RSP"),immediate(w)])
    argument_registers=["RDI","RSI","RDX","RCX","R8","R9"][:n]
    cells=[[-w+16*i,-w+16*i+8] for i in range(n)]
    check_cells(n,w,cells,[-64,-56])
    for i,r in enumerate(argument_registers):
        want(rows[3+2*i],"MOV",[reg("RAX"),reg(r)])
        want(rows[4+2*i],"MOV",[mem("RBP",-w+16*i),reg("RAX")])
    k=3+2*n
    want(rows[k],"LEA",[reg("RDI"),mem("RBP",-w)])
    want(rows[k+1],"LEA",[reg("RSI"),mem("RBP",-64)])
    exact_call(rows[k+2],spec["private_f0_entry"])
    require(rows[k+2]["offset"]==spec["public_call"] and rows[k+2]["flow"]["normal_return"]==spec["public_return"],"exact public call/return offset")
    want(rows[k+3],"MOV",[reg("RAX"),mem("RBP",-64)])
    want(rows[k+4],"LEAVE",[])
    want(rows[k+5],"RET",[])
    require(sum(r["flow"]["kind"]=="call" for r in rows)==1 and rows[-1]["flow"]["kind"]=="return","one call and one return")
    def address(offset):
        return {"kind":"address","base":"P","offset":offset}
    regs={r:"initial_"+r for r in ["RAX","RBX","RCX","RDX","RSI","RDI","R8","R9","R10","R11","R12","R13","R14","R15"]}
    regs.update({"RBP":"outer_BP","RSP":address(8)})
    for i,r in enumerate(argument_registers):regs[r]="arg"+str(i)
    memory={8:"outer_return"};trace=[];call_pre=None;writes=[]
    for row in rows:
        before={"registers":dict(regs),"memory_qwords_relative_P":{str(a):v for a,v in memory.items()}}
        op=row["mnemonic"];ops=row["operands"];effects=[]
        if op=="PUSH":
            require(regs["RSP"]==address(8),"entry SP")
            memory[0]=regs["RBP"];regs["RSP"]=address(0)
            writes.append({"offset":row["offset"],"kind":"PUSH_control","range":[0,8],"value":memory[0]})
            effects.append({"write":[0,8],"value":memory[0]})
        elif op=="SUB":
            require(regs["RSP"]==address(0),"one allocation")
            regs["RSP"]=address(-w)
        elif op=="MOV":
            dst,src=ops
            if dst["kind"]=="reg" and src["kind"]=="reg":
                regs[dst["name"]]=regs[src["name"]]
            elif dst["kind"]=="mem":
                require(regs["RBP"]==address(0),"stable public RBP")
                off=dst["displacement"];memory[off]=regs[src["name"]]
                writes.append({"offset":row["offset"],"kind":"argument_payload","range":[off,off+8],"value":memory[off]})
                effects.append({"write":[off,off+8],"value":memory[off]})
            else:
                require(src["base"]=="RBP" and regs["RBP"]==address(0),"result reload address")
                off=src["displacement"];require(off in memory,"result initialized by conditional summary")
                regs[dst["name"]]=memory[off];effects.append({"read":[off,off+8],"value":memory[off]})
        elif op=="LEA":
            require(regs["RBP"]==address(0),"LEA frame base")
            regs[ops[0]["name"]]=address(ops[1]["displacement"])
        elif op=="CALL":
            require(regs["RBP"]==address(0) and regs["RSP"]==address(-w),"call stack")
            require(regs["RDI"]==address(-w) and regs["RSI"]==address(-64),"internal argument/result pointers")
            require([memory[-w+16*i] for i in range(n)]==["arg"+str(i) for i in range(n)],"all unrestricted u64 arguments")
            require(memory[0]=="outer_BP" and memory[8]=="outer_return","both public control cells intact before call")
            call_pre={"RBP_relative_P":0,"RSP_relative_P":-w,"argument_pointer_relative_P":-w,
                      "result_pointer_relative_P":-64,"argument_values":["arg"+str(i) for i in range(n)],
                      "argument_widths":[64]*n,"control_cells":{"saved_BP":"outer_BP","incoming_return":"outer_return"},
                      "memory_qwords_relative_P":{str(a):v for a,v in memory.items()}}
            ret={"kind":"code_address","load_bias":"same_B","text_offset":row["flow"]["normal_return"]}
            memory[-w-8]=ret
            writes.append({"offset":row["offset"],"kind":"CALL_control","range":[-w-8,-w],"value":ret})
            effects.append({"write":[-w-8,-w],"value":ret,"architectural_normal_CALL":True})
            # This is an explicit premise application, not a simulation of the private body.
            for name in ["RAX","RCX","RDX","RSI","RDI","R8","R9","R10","R11"]:
                regs[name]="unknown_after_private_call_"+name
            memory[-64]="q"
            effects.append({"assumed_normal_private_return":True,"callee_executed":False,
                            "result_write":[-64,-56],"value":"q","q_width":64,"q_interval":["0","18446744073709551615"],
                            "preserved_wrapper_except_result":True,"preserved_nonvolatile_GPR_and_ABI_control_state":"explicit precondition",
                            "RBP_return_relative_P":0,"RSP_return_relative_P":-w,"flags":"all unknown"})
        elif op=="LEAVE":
            require(regs["RBP"]==address(0) and memory[0]=="outer_BP","saved external BP preserved")
            regs["RSP"]=address(8);regs["RBP"]=memory[0];effects.append({"read":[0,8],"value":"outer_BP"})
        elif op=="RET":
            require(regs["RSP"]==address(8) and memory[8]=="outer_return","incoming external return preserved")
            require(regs["RAX"]=="q" and regs["RBP"]=="outer_BP","full u64 result and BP")
            regs["RSP"]=address(16);effects.append({"read":[8,16],"value":"outer_return","normal_RET_required":True,"CET_state_assumed":True})
        else:
            raise ValueError("unmodeled wrapper operation")
        after={"registers":dict(regs),"memory_qwords_relative_P":{str(a):v for a,v in memory.items()}}
        trace.append({"offset":row["offset"],"raw_hex":row["raw_hex"],"operation":op,"before":before,"effects":effects,"after":after})
    require(call_pre is not None and regs["RAX"]=="q" and regs["RSP"]==address(16),"conditional full result")
    require(all(regs[r]=="initial_"+r for r in ["RBX","R12","R13","R14","R15"]),"conditional nonvolatile registers")
    return {"argument_registers":argument_registers,"argument_cells_relative_P":cells,"result_cell_relative_P":[-64,-56],
            "public_frame_bytes":w,"public_activation_relative_P":[-w,16],
            "public_control_cells_relative_P":{"saved_external_BP":[0,8],"incoming_external_return":[8,16]},
            "inner_CALL_control_cell_relative_P":[-w-8,-w],
            "call_prestate":call_pre,"normal_return":{"RAX":"q","q_width":64,"q_interval":["0","18446744073709551615"],
              "RBP":"outer_BP","RSP_relative_P":16,"RSP_relative_public_entry":8,"target":"outer_return","conditional":True},
            "trace":trace,"wrapper_ordinary_and_control_writes":writes,
            "callee_summary_is_an_assumption_not_a_proof":True,
            "memory_or_hardware_validity_observed":False,"no_output_value_narrowing":True,
            "stack_bound":{"wrapper_and_CALL_max_depth_below_public_entry":w+16,
              "including_arbitrary_private_peak_formula":"8 + W + D_private",
              "D_private_baseline":"at public wrapper's private CALL instruction before its return-word push; includes all callee control words and transitive depth",
              "from_before_external_CALL_add_bytes":8,"complete_numeric_transitive_bound_proved":False}}


def finite_local_refusals(first_rows):
    records=[]
    def reject(name,expected,fn):
        try:
            fn()
        except ValueError as e:
            require(str(e).startswith(expected),"wrong local refusal",name)
            records.append({"name":name,"expected":expected,"observed":str(e),"rejected":True})
        else:
            raise ValueError("negative control accepted "+name)
    reject("unsupported PUSH variant","UNSUPPORTED_WRAPPER_ENCODING",
           lambda: decode_one(b"\x54",0,0))
    reject("result overlaps argument payload","OVERLAPPING_ABI_CELLS",
           lambda: no_overlap([[-64,-56],[-64,-56]]))
    call=next(r for r in first_rows if r["mnemonic"]=="CALL")
    bad={**call,"flow":{**call["flow"],"target":call["flow"]["target"]+1}}
    reject("CALL into private entry interior","CALL_TARGET_NOT_EXACT_PRIVATE_ENTRY",
           lambda: exact_call(bad,call["flow"]["target"]))
    require(len(records)==3,"exactly three finite predicate controls")
    return records

def analyze(raws):
    json_roles=["raw_inventory","raw_original","raw_capture_plan","family_projection","family_original",
                "object_table","family_inventory","construction_receipt","compiler_build_report",
                "compiler_build_original","compiler_build_spec","lowering_evidence"]
    data={r:parse_json(raws[r],r) for r in json_roles}
    lowering=bind_lowering(raws,data)
    rawmap,pmap,table=bind_saved(data,raws)
    out=[];reference_rows=None
    totals={"modules":0,"public_wrapper_bytes":0,"public_wrapper_instructions":0,"private_entry_prefix_bytes":0,
            "private_entry_prefix_instructions":0,"public_CALLs":0,"public_RETs":0,"full_u64_arguments":0,
            "preexisting_full_private_f0_matches":0,"full_private_f0_bodies_unproved":0}
    for spec in MODULES:
        name=spec["name"];obj=raws[spec["object_role"]];source=raws[spec["source_role"]]
        tab=table[name];saved=pmap[name];cap=rawmap[name]
        for x in [tab["output"],saved["object_identity"],cap["whole_object"]]:
            bind(identity(obj),x,"same complete fixed object")
        for x in [tab["source"],saved["source_identity"]]:
            bind(identity(source),x,"same complete source")
        require(tab["exports"]==spec["exports"] and tab["whole_pair_equal"] is True and
                tab["original_compiler_calls"]==2 and tab["target_executions"]==0,"original pair scope")
        signature=source_signature(source,spec)
        text,elf=inspect_elf(obj,spec)
        public=spec["exports"][0];wrapper_bytes=text[public["offset"]:]
        require(wrapper_bytes.hex()==cap["raw_hex"],"all original raw wrapper bytes")
        bind(identity(wrapper_bytes),cap["raw_identity"],"original raw wrapper slice")
        bind(identity(wrapper_bytes),saved["whole_ELF"]["public_wrapper"]["identity"],"saved private review wrapper identity")
        require(cap["public_symbol"]["text_start"]==public["offset"] and cap["public_symbol"]["text_end"]==len(text),"raw public symbol boundaries")
        require(saved["wrapper_status"]=="PENDING_SOURCE_ABI_CONTROL_AND_CALLER_BINDING","preserve historical pending status")
        rows=decode_complete(wrapper_bytes,public["offset"],128)
        relation=wrapper_relation(rows,spec)
        prefix=private_entry_prefix(text,spec,signature,relation)
        helper=saved["private_function_ranges"]["f38"]
        require(helper["mapped_text_range"][0]==spec["private_f0_end_by_compiler_order"],"next function boundary convention")
        selected=spec["whole_private_f0_preexisting_match"]
        exact_private=None
        if selected is not None:
            d=saved["private_function_ranges"][selected]
            require(d["source"]["actual_source_name"]=="f0" and d["source"]["source_function_is_exported_f0"] is True,"prior selected f0 source")
            require(d["mapped_text_range"]==[spec["private_f0_entry"],spec["private_f0_end_by_compiler_order"]],"complete prior f0 range")
            require(d["complete_reconstructed_byte_equality"] is True and
                    d["source"]["complete_body_equal_after_only_name_replacements"] is True,"prior complete equality")
            a,z=d["mapped_text_range"];bind(identity(text[a:z]),d["mapped_slice"],"current complete selected f0 bytes")
            bind(signature["whole_body"],d["source"]["body_identity"],"prior whole source body")
            exact_private={"canonical":selected,"range":d["mapped_text_range"],"identity":trio(d["mapped_slice"]),
                           "current_bytes_reread":True,"semantic_proof_reexecuted":False,
                           "runtime_or_hardware_qualification":False}
            totals["preexisting_full_private_f0_matches"]+=1
        else:
            totals["full_private_f0_bodies_unproved"]+=1
        out.append({"module":name,"source":identity(source),"object":identity(obj),
                    "public_symbol":public,"text":identity(text),"all_nontext_ELF_bytes_reconstructed":True,
                    "complete_public_wrapper_raw":wrapper_bytes.hex(),"wrapper_identity":identity(wrapper_bytes),
                    "public_rows":rows,"private_source_signature":signature,
                    "conditional_wrapper_relation":relation,"complete_private_entry_prefix":prefix,
                    "preexisting_complete_private_f0_match":exact_private,
                    "whole_private_f0_behavior_proved_by_this_method":False,
                    "normal_call_completion_or_live_stack_observed":False,
                    "seven_body_scope_limit":selected is None})
        if reference_rows is None:reference_rows=rows
        totals["modules"]+=1;totals["public_wrapper_bytes"]+=len(wrapper_bytes)
        totals["public_wrapper_instructions"]+=len(rows)
        totals["private_entry_prefix_bytes"]+=prefix["raw_identity"]["bytes"]
        totals["private_entry_prefix_instructions"]+=len(prefix["rows"])
        totals["public_CALLs"]+=sum(r["mnemonic"]=="CALL" for r in rows)
        totals["public_RETs"]+=sum(r["mnemonic"]=="RET" for r in rows)
        totals["full_u64_arguments"]+=spec["argument_count"]
    expected={"modules":9,"public_wrapper_bytes":881,"public_wrapper_instructions":187,
              "private_entry_prefix_bytes":940,"private_entry_prefix_instructions":151,
              "public_CALLs":9,"public_RETs":9,"full_u64_arguments":53,
              "preexisting_full_private_f0_matches":2,"full_private_f0_bodies_unproved":7}
    require(totals==expected,"complete wrapper and entry totals")
    controls=finite_local_refusals(reference_rows)
    return {"schema":"heptakernel.fixed-public-wrapper-data-result.v1",
            "status":"FIXED_WRAPPER_BYTES_AND_CONDITIONAL_U64_TRANSPORT_PASS",
            "lowering_source_evidence":lowering,"totals":totals,"modules":out,"preconditions":PRECONDITIONS,
            "finite_predicate_controls":controls,
            "original_private_match_scope_unchanged":True,
            "qualification":{"all_881_wrapper_bytes_independently_decoded":True,
              "conditional_wrapper_transport":True,
              "nine_complete_private_f0_body_proofs":False,
              "whole_kernel_or_hardware_runtime":False,"unconditional_external_ABI_qualification":False,
              "numeric_complete_transitive_stack_bound":False},
            "calls":{"full_analysis":1,"local_refusal_predicates":3,"old_author_or_decoder":0,
                     "compiler_or_constructor":0,"CPU_emulator":0,"target_or_guest":0,"owner_or_loader":0}}

def validate_manifest(m,self_id):
    require(set(m)=={"schema","root","method","inputs","modules","hosts","limits","calls","outputs"},"manifest keys")
    require(m["schema"]==ROOT_SCHEMA and m["root"]==str(ROOT),"manifest root/schema")
    bind(m["method"],self_id,"whole current method")
    require(m["inputs"]==FIXED_INPUTS and m["modules"]==MODULES and m["hosts"]==HOSTS,"complete frozen tables")
    require(m["limits"]=={"cpu_seconds":45,"address_space_bytes":536870912,"file_bytes":8388608,
                          "outer_wall_seconds":65,"maximum_raw_input_bytes":16777216},"fixed resource limits")
    require(m["calls"]=={"analysis":1,"local_refusal_predicates":3,"old_methods":0,"target":0,"compiler":0},"fixed call budget")
    require(m["outputs"]=={"directory":"data-01","result":"wrapper-data-result.json","failure":"failure.json"},"fixed outputs")

def install_limits():
    resource.setrlimit(resource.RLIMIT_CPU,(45,45))
    resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
    resource.setrlimit(resource.RLIMIT_FSIZE,(8388608,8388608))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))

def main():
    install_limits()
    parser=argparse.ArgumentParser()
    parser.add_argument("--self-sha256",required=True)
    parser.add_argument("--manifest-sha256",required=True)
    args=parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{64}",args.self_sha256) and re.fullmatch(r"[0-9a-f]{64}",args.manifest_sha256),"bootstrap pins")
    require(Path(__file__)==ROOT/METHOD_NAME,"fixed source path")
    no_symlinks(ROOT)
    require(stat.S_ISDIR(os.lstat(ROOT).st_mode) and stat.S_IMODE(os.lstat(ROOT).st_mode)==0o700,"private root")
    require(not os.path.lexists(ROOT/"data-01") and not os.path.lexists(ROOT/"admission-failure.json"),"fresh output paths")
    before={};entries=[];raws={};after={};first=None;analysis=None
    method,mr=read_fixed(ROOT/METHOD_NAME)
    require(identity(method)["sha256"]==args.self_sha256,"self SHA precondition")
    before["method"]=mr;entries.append(("method",ROOT/METHOD_NAME,identity(method),True))
    manifest,pr=read_fixed(ROOT/"manifest.json")
    require(identity(manifest)["sha256"]==args.manifest_sha256,"manifest SHA precondition")
    before["manifest"]=pr;entries.append(("manifest",ROOT/"manifest.json",identity(manifest),True))
    parsed=parse_json(manifest,"manifest");validate_manifest(parsed,identity(method))
    for row in FIXED_INPUTS:
        path=ROOT/row["relative_path"]
        raw,receipt=read_fixed(path,row["identity"]);raws[row["role"]]=raw;before[row["role"]]=receipt
        entries.append((row["role"],path,row["identity"],True))
    for row in HOSTS:
        raw,receipt=read_fixed(row["path"],row["identity"],False);before[row["role"]]=receipt
        entries.append((row["role"],Path(row["path"]),row["identity"],False))
    require(len(before)==len(entries)==41,"forty-one complete admission reads")
    require(Path(sys.executable).resolve()==Path(HOSTS[0]["path"]).resolve(),"exact Python executable")
    require(sys.flags.isolated==1 and sys.flags.no_site==1 and sys.dont_write_bytecode,"isolated standard library invocation")
    os.mkdir(ROOT/"data-01",0o700)
    begin={"schema":"heptakernel.fixed-public-wrapper-data-begin.v1","method":identity(method),
           "manifest":identity(manifest),"whole_before":before,"analysis_calls_so_far":0,"no_retry":True}
    write_exclusive(ROOT/"data-01"/"begin.json",begin)
    try:
        analysis=analyze(raws)
    except BaseException as e:
        first={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(),
               "analysis_calls":1,"rerun_allowed":False}
    post_errors=[]
    for role,path,pin,private in entries:
        try:
            _,receipt=read_fixed(path,pin,private);after[role]=receipt
            require(receipt==before[role],"whole stable afterread "+role)
        except BaseException as e:
            post_errors.append({"role":role,"type":type(e).__name__,"message":str(e)})
    if first is None and post_errors:
        first={"type":"AfterReadFailure","message":"complete afterread requirement failed",
               "errors":post_errors,"analysis_calls":1,"rerun_allowed":False}
    if first is not None:
        report={"schema":"heptakernel.fixed-public-wrapper-data-failure.v1","status":"FAILED",
                "first_failure":first,"whole_before":before,"whole_after":after,"afterread_errors":post_errors,
                "method":identity(method),"manifest":identity(manifest),"old_methods_and_targets_called":0}
        write_exclusive(ROOT/"data-01"/"failure.json",report)
        print(json.dumps({"status":"FAILED","error":first["message"]}),file=sys.stderr)
        return 1
    require(analysis is not None and len(after)==41,"all complete afterreads")
    analysis.update({"method":identity(method),"manifest":identity(manifest),
                     "whole_before":before,"whole_after":after,"all_41_whole_afterreads_equal":True,
                     "first_failure":None,"ref_writes":0})
    out=write_exclusive(ROOT/"data-01"/"wrapper-data-result.json",analysis)
    print(json.dumps({"schema":"heptakernel.fixed-public-wrapper-data-terminal.v1","status":analysis["status"],
                      "report":out,"totals":analysis["totals"],"whole_afterreads":41,
                      "local_refusal_predicates":3,"full_analysis_calls":1,
                      "complete_private_callee_behavior_proved":False,
                      "old_method_compiler_target_guest_calls":0},sort_keys=True))
    return 0

if __name__=="__main__":
    try:
        code=main()
    except BaseException as e:
        # A pre-admission failure is terminal too; never overwrite existing output.
        try:
            if ROOT.is_dir() and not os.path.lexists(ROOT/"admission-failure.json"):
                write_exclusive(ROOT/"admission-failure.json",
                  {"status":"PRE_ADMISSION_OR_PRESERVATION_FAILURE","type":type(e).__name__,
                   "message":str(e),"traceback":traceback.format_exc(),"retry_allowed":False})
        except BaseException:
            pass
        raise
    raise SystemExit(code)
