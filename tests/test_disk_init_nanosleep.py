#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe a relative nanosleep in one live pair on the disk-init image."""
import argparse
import ctypes
import platform
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'tools')]
import test_disk_init_hpet_claim_boot as claim
from compose_disk_init_nanosleep import compose, route, once
from test_disk_init_timed_pair import (
    COMPILER, QEMU, compressed_snapshot, digest, json_bytes, read_capture, require, run, unpack,
)

prior, old, timer = claim.prior, claim.old, claim.timer
PINS = {
    'sleep-adapter.hepta': '0eff19221f35327243eb89c8265de1ec5f4ce0f643fbc3cd724dddc8e9057a32',
    'sleep-route.raw.o': 'e5a3e75342263d7e373ed39d66638dc66e90b51d837ce89079c548029271aa13',
    'sleep-route.o': '7b72e798ddd3bb79f10190ca02f6d8e2fb8fedc915438bc553efb09a9abf752b',
    'sleep.hepta': 'fe69b9efc2dfe8cf47c5bf05485faa9fe1c2c49d8597bca42f929c9abeddb75e',
    'sleep.raw.o': 'ee1998f35ddce0fbaf0efcc65ec1caca1a98af8a79d55248d28c8ef818c42281',
    'sleep.o': '9ccb70c61b2ab9b1b6cedfbc39ce3f135ebe3df0dae5f964f817377b1ac2eec8',
    'sleep.elf': '6b0d4c3655c22e3f519e12943f5f172c8dbeacfdd72df8bcd39b76c5bc234fac',
    'sleep': 'bdb30f9bb9f3b4c24f217b212537b86a01fc9df6fb9a7577c74c8b4c6d4c479f',
}

CLOCK_PINS = {
    'sleep-adapter.hepta': '0fb04c12afff65f28ce58425561bcc176052fa5d43cf73739dd022619a57b08b',
    'sleep-route.raw.o': '308c145f76f26bd091d5cc19c4cf0b6fe7786c046f6f3db9a57386f225b845d1',
    'sleep-route.o': '3b582717b29496c8f34240439f07d7a189e7bc65ed33be4acb47a4dd121cf63a',
    'sleep.hepta': '1d683353772e3731a389c69de94d7eaa2ce1bb8c478d21fef21f2e2096fbf9cd',
    'sleep.raw.o': '42b2213451d483a0cd29ac426a8dc95179a241a435732b3a2bc600b362fe0261',
    'sleep.o': 'c88c939071e71147bbe0747ab8118f2cc2bf1926741b4c9f13f201244a8945c2',
    'sleep.elf': '8eb4903357d49f56519e15a8b982a077cda5419b33081589e7ace3ef39aa2e2c',
    'sleep': '4e5ea515728eff74114281c584e0cf447a82d7a6dd3ced77c58815b6ecb9e63e',
}

SERIES_PINS = {
    'sleep-adapter.hepta': '0fb04c12afff65f28ce58425561bcc176052fa5d43cf73739dd022619a57b08b',
    'sleep-route.raw.o': '308c145f76f26bd091d5cc19c4cf0b6fe7786c046f6f3db9a57386f225b845d1',
    'sleep-route.o': '3b582717b29496c8f34240439f07d7a189e7bc65ed33be4acb47a4dd121cf63a',
    'sleep.hepta': 'd20c3f228b77d6b542737adffb96ff514b4b8f61830c256fca18ecf16dede0d0',
    'sleep.raw.o': 'fe32b29e6ff5cdf09f81e5c0a703448a1a98279a9c250e647307678a585142b6',
    'sleep.o': '794292df698f5c5922e1699e3d1556d5cfee3d7bbe3806b0672ecc36a8317646',
    'sleep.elf': 'ead1505ead8de96836447025c3ac5738f895fe51b75c4bb52ebb560647dccc48',
    'sleep': 'f9346ace47b7b0f3c0c23730f0cfd7a47229cd343ccc26c0484fcbae9b3fdfb6',
}

RING_PINS = {
    'sleep-adapter.hepta': '0fb04c12afff65f28ce58425561bcc176052fa5d43cf73739dd022619a57b08b',
    'sleep-route.raw.o': '308c145f76f26bd091d5cc19c4cf0b6fe7786c046f6f3db9a57386f225b845d1',
    'sleep-route.o': '3b582717b29496c8f34240439f07d7a189e7bc65ed33be4acb47a4dd121cf63a',
    'sleep.hepta': '7186298f1177f120d44b80b50f816cd33937101f561007eef6f385edf7802fa2',
    'sleep.raw.o': '1619244a108901198bc6f3efc19259c08a8f80fe1ba8d52cb9c3cf941715000b',
    'sleep.o': 'd321da75817a537ee1e53c3927a96f1dea2510f31579d20b3b8b7333ff640568',
    'sleep.elf': 'ee5bd83481092e417c9d535a3bb281551ba5e70a977fd2273c0c2451f70c93cb',
    'sleep': '5323f3707e894107e201bb450157e00a04a3e194969c3bc1ba96d8d9dec7b647',
}

SECONDS_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': '12abde77ddd46d66ebfc77d3e001fcd8675ae5048b1f9215980160abcd861b1a',
    'sleep.raw.o': '51419a0bbde157135cb3afc0eab5e0de446b5f67a03a921f2fa28be072fcb26c',
    'sleep.o': 'fad61652dfc5bdd23c7de1e0a7c752ad990ad075a62b441848edf7755de24ca0',
    'sleep.elf': 'edc504cb804e0186b87192e60f1166fa259f552959d34fc00ef301b07668589a',
    'sleep': '03ac38411ed619be7e077ff5940bb48a03b77b0d524be9be82f3abfefe39aa54',
}

EXIT_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': '38327dacaa651c989e4e8065d64b163cd049a3bbf4b631951d0c326b6d993497',
    'sleep.raw.o': '99eadc6d1231f33e60754531bf0ad0b96c83815da4060486fb0181b287727842',
    'sleep.o': '879d74c361719ccefbb81241130003547c7b0b65ed9b1a5aa0f7d5cd1da48d3d',
    'sleep.elf': 'b6553718d09e2f6db8e887813d7c22c88bfc0209aeac1f4ef95a21e45fd7b1a1',
    'sleep': 'e9b9c1e59aec8de31f0d6e8c499e289e20d5bb19b920c9a3f3227766fcea45c1',
}

GPR_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': '928d1384f59f66ff57272de1a4f4ebb7c3f726cc99e296aaa3b407cc26b4d007',
    'sleep.raw.o': '7ec78a84cfc6c1ff6a90b337be339c3a6f42fa5a170492fabfcd3e73061151e1',
    'sleep.o': 'e3945e33481ef2e37d04f373ff6fe77b7d124a0ab2169781672e44f5fa9945da',
    'sleep.elf': '9b747a14437692a09fa007ef842d361dd7a8717fe8721ecf633400675f6f84f7',
    'sleep': '6f63b30fb4c9a6246f7e0936e67343616828627aa85b568287a0aee3d1b04d85',
}

GPR = {
    'general_zero': (35, 1, 1, 0, 0),
    'general_one': (230, 11, 2, 2, 1),
    'general_empty_marker': (35, 999999, 4, 1, 0xfedcba9876543210),
    'general_empty_tag': (230, 1000001, 9, 3, 0xabababababababab),
    'general_empty_live': (35, 4000011, 128, 0, 0x1234812348123456),
    'general_high': (230, 9999999, 255, 1, 1 << 63),
    'general_max': (35, 11, 509, 3, 0xffffffffffffffff),
    'general_mix': (230, 1, 510, 2, 0xabcdeffedcba1357),
}

# Run the same eight register patterns, exiting without unwinding.
# The last field is the exit_group syscall offset in the user code.
LEAVES = {
    'leaf'+str(args[2]): (*args, offset)
    for args, offset in zip(GPR.values(), (704, 776, 801, 1025, 2031, 2816, 3451, 3836), strict=True)
}

REGISTER_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': 'a47fc3b9a533a5ff0d4e0462848431896b051dacf4614f39650ed6636d203e69',
    'sleep.raw.o': '27a41ed81357752bbedb9bbdbef5cd7a780dacc7e50a7a4a10e2c9bb2915acd5',
    'sleep.o': '48be83b5ebef541d86f0015297ea171624a0c71730fd188cae52445a45cec2eb',
    'sleep.elf': '8672a4e8c70a5a3ad668dece7ecde438b0e9c5cc1b283e610e3c876a3c12eb63',
    'sleep': '349ea24847df0df3280a3b3de4e80b8e26b611ea44b8651ac409dc525784a22e',
}

# Include values the poll fixture interprets as counts or refuses.
# The last field is the preserved R12 value.
REGISTER = {
    'cookie1': (35, 1, 1, 1, 1),
    'cookie60': (230, 11, 2, 0, 60),
    'cookie61': (35, 899, 9, 2, 61),
    'cookie32': (230, 10001, 16, 3, 0xffffffff),
    'cookie63': (35, 100001, 128, 3, 1 << 63),
    'cookie64': (230, 9999999, 255, 2, 0xffffffffffffffff),
    'cookie_alt': (35, 1000001, 509, 1, 0xa5a5a5a55a5a5a5a),
    'cookie_mix': (230, 11, 510, 0, 0xabcdeffedcba1357),
}

STACK_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': '39a6ab8d7bff2b5f80486e6b5923bdffea7a1176f0873f586a098b4afa7976a2',
    'sleep.raw.o': 'bd868aa635a88a2d1d29c05cb32eba062468e22deaf671400e08af7b9b249f1a',
    'sleep.o': 'ef664e5b8d1e4585f5a1185cfdcc427ddef1ba13d8d75ff6620b5f8211b10d16',
    'sleep.elf': '1d24f003d5d41504c60b34cd78e5e6e03a93f826a6ae3d2d3623f3d64dc497a3',
    'sleep': 'c50d4a723a66c0acf2cefa22a59dee9ce316c5f83490baa3b501f5e019b9aa8a',
}

# syscall, positive duration, nested calls, arithmetic flag pattern
NESTED = {
    'level1': (35, 1, 1, 0),
    'level2': (230, 11, 2, 1),
    'level9': (35, 999999, 9, 2),
    'level16': (230, 1000001, 16, 3),
    'level128': (35, 9999999, 128, 1),
    'level255': (230, 10000001, 255, 2),
    'level509': (35, 1000011, 509, 3),
    'level510': (230, 1, 510, 0),
}
SLEEP_FLAGS = (0x246, 0x247, 0x202, 0x297)

SITES_PINS = {
    'sleep-adapter.hepta': 'd9c006ef27deb758d2e1f5239b3f1191f638ce492bbec4266ada534d3615ade5',
    'sleep-route.raw.o': '6c9365d9c756b0d7f22b3ef67e0f5815804429984ee62c9da3b7cec5a5058926',
    'sleep-route.o': '1f114df17eb132a8fe1ee5af0b1cee0c947f71b9bb4a49fea87556335b33640f',
    'sleep.hepta': '18cead44bfe4b445d52e84b9017d2a7bd7756681ef0fa11eb94d62be054ffd08',
    'sleep.raw.o': '9632028a780b60de24bbdde10b3cc06e86879da268fc1cb286151a355b55d010',
    'sleep.o': '9876011a71f4e6b96fe5c32124a6c1def57e1941bb9fea850758b14e4b96ae36',
    'sleep.elf': '997095f9abe1d13ffde13715e78031aeda5af30135a6f9801f333555b1b96a7a',
    'sleep': '14e27cf6790ad1323dd6ea3ed62fbd6dde1c471d53c4b76d330c17bcd79e27b9',
}

# Number of separate SYSCALL instructions and which variant comes first.
MIX = {'mixed3': (3, 0), 'mixed6': (6, 0), 'mixed34': (34, 1), 'mixed48': (48, 0)}

WRAPS = {
    'after63': (230, 1, 63),
    'after64': (35, 10, 64),
    'after65': (230, 11, 65),
    'after129': (35, 1, 129),
    'page256': (230, 1, 256),
}

# syscall, nanoseconds per request, consecutive calls
SEQUENCES = {
    'duo': (35, 1, 2),
    'eight': (230, 1000001, 8),
    'coarse': (35, 10000001, 3),
    'long_pair': (230, 60000000, 2),
    'limit32': (35, 11, 32),
    'clock32': (230, 999999, 32),
    'over32': (35, 10, 33),
    'clock33': (230, 1, 33),
}

# tv_sec, tv_nsec, user address, signed result, clock id, flags
CLOCKS = {
    'real': (0, 1, 0x600000, 0, 0, 0),
    'mono': (0, 10000001, 0x600ff0, 0, 1, 0),
    'boot': (0, 60000000, 0x600003, 0, 7, 0),
    'tai': (0, 11, 0x600010, 0, 11, 0),
    'no_wait': (0, 0, 0x600001, 0, 1, 0),
    'badtime': (0, -1, 0x600000, -22, 1, 0),
    'badsec': (-1, 0, 0x600010, -22, 7, 0),
    'badnano': (0, 1000000000, 0x600018, -22, 0, 0),
    'thread': (0, 1, 0x600008, -95, 3, 0),
    'raw_clock': (0, 1, 0x600008, -95, 4, 0),
    'coarse_real': (0, 1, 0x600010, -95, 5, 0),
    'coarse_mono': (0, 1, 0x600010, -95, 6, 0),
    'invalid_id': (0, 1, 0x600000, -22, 12, 0),
    'reserved_id': (0, 1, 0x600000, -22, 15, 0),
    'badaddr': (0, 0, 0, -14, 1, 0),
    'partial': (0, 1, 0x600ff1, -14, 11, 0),
    'absolute': (0, 10, 0x600000, -38, 1, 1),
    'over': (0, 60000001, 0x600000, -38, 0, 0),
}

# tv_sec, tv_nsec, user address, signed result
CASES = {
    'nano': (0, 1, 0x600000, 0),
    'one_tick': (0, 10, 0x600008, 0),
    'rounded': (0, 11, 0x600003, 0),
    'short': (0, 999999, 0x600010, 0),
    'edge_ns': (0, 10000001, 0x600ff0, 0),
    'limit': (0, 60000000, 0x600800, 0),
    'zero': (0, 0, 0x600001, 0),
    'null': (0, 0, 0, -14),
    'below': (0, 1, 0x5fffff, -14),
    'overlap': (0, 1, 0x600ff1, -14),
    'seconds': (-1, 0, 0x600000, -22),
    'negative': (0, -1, 0x600000, -22),
    'billion': (0, 1000000000, 0x600000, -22),
    'large': (0, 60000001, 0x600000, -38),
    'longer': (1, 1, 0x600000, -38),
}


def last_site(task):
    if task in GPR or task in LEAVES:
        return 0x400002f2, 0x600003, NESTED[task][0]
    if task in NESTED:
        return (0x400002aa if task in REGISTER else 0x40000292), 0x600003, NESTED[task][0]
    if task in MIX:
        rounds, flip = MIX[task]
        i = rounds-1
        return 0x40000100+370+64*i, 0x600000+16*i, (230 if (i+flip)&1 else 35)
    if task in SEQUENCES or task in WRAPS:
        nr, _, rounds = (SEQUENCES | WRAPS)[task]
        return 0x400001e7, 0x600000+16*(rounds-1), nr
    if task in CASES or task in CLOCKS:
        sec, ns, addr, err = (CASES | CLOCKS)[task][:4]
        if (sec or ns) and not err:
            return 0x400001e7, addr, 230 if task in CLOCKS else 35
    return 0, 0, 0


def enable_seconds():
    # Preserve the two old boundary cases at their original addresses.
    for cases, key in ((CASES, 'large'), (CASES, 'longer'), (CLOCKS, 'over')):
        sec, ns, addr, _, *extra = cases[key]
        cases[key] = (sec, ns, addr, 0, *extra)
    CASES.update(
        almost_second=(0, 999999999, 0x600ff0, 0),
        exact_second=(1, 0, 0x600003, 0),
        invalid_subsecond=(2, 1000000000, 0x600008, -22),
        above_max=(9223372036, 854771713, 0x600000, -38),
        too_many=(9223372037, 0, 0x600010, -38),
        invalid_huge=(9223372037, 1000000000, 0x600010, -22),
    )
    CLOCKS.update(
        clock_second=(1, 999999, 0x600ff0, 0, 1, 0),
        clock_huge=(9223372037, 0, 0x600003, -38, 7, 0),
        clock_bad=(1, -1, 0x600010, -22, 11, 0),
    )


def linux(clocks=False):
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'Linux x86-64 oracle')
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    checks = 0
    inputs = list(CASES.values())
    if clocks:
        inputs.extend(CLOCKS.values())
    for seconds, ns, addr, expected, *options in inputs:
        # A missing byte in our window need not be inaccessible on Linux.
        if expected == -38 or (expected == -14 and addr):
            continue
        data = (ctypes.c_long * 2)(seconds, ns)
        rem = (ctypes.c_long * 2)(17, 29)
        start = time.monotonic_ns()
        params = [230, *options] if options else [35]
        rc = syscall(*params, ctypes.byref(data) if addr else None, ctypes.byref(rem))
        elapsed = time.monotonic_ns() - start
        require((-ctypes.get_errno() if rc == -1 else rc) == expected and list(rem) == [17, 29],
                f'Linux result or remainder {params} {expected=} {rc=} {ctypes.get_errno()=}')
        require(expected or elapsed >= seconds*1000000000+ns, 'early return from Linux')
        checks += 1
    return checks


def linux_wraps():
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    count = 0
    for nr, ns, rounds in WRAPS.values():
        args = [230, 1, 0] if nr == 230 else [35]
        page = (ctypes.c_long*512)()
        rem = (ctypes.c_long*2)(17, 29)
        for i in range(rounds):
            page[i*2+1] = ns
            start = time.monotonic_ns()
            rc = syscall(*args, ctypes.byref(page, i*16), ctypes.byref(rem))
            require(rc == 0 and time.monotonic_ns()-start >= ns and list(rem) == [17, 29],
                    'Linux ring wait')
            count += 1
    return count


def model(work, compiler, data, clocks, series=False, ring=False, seconds=False, sites=False, stack=False, register=False, gpr=False, leaf=False):
    # Mirror the claim test's single substitution for host execution.
    trial = once(data, b'exports(f0,f44)\n', b'exports(f0,f44,f31,f32)\n')
    trial = once(trial, b'  _ = x86.tlb.invlpg(page)',
                 b'''  watch:u64 = const() {"value":5066752}
  _ = call(watch,zero,page) {"function":"store64"}''')
    (work/'sleep-host.o').write_bytes(run(compiler, cwd=work, input=trial, env={'PATH': ''}))
    sections = dict(packet=0x480f60, interrupt=0x4c0f60, clock_state=0x4c1500,
                    tasks=0x4d1700, wait_clock=0x4d2000, test_pdpt=0x420000,
                    test_pd=0x4d3000, test_pt=0x4d4000, test_flush=0x4d5000)
    options = [f'-Wl,--section-start=.{name}={address:#x}' for name, address in sections.items()]
    trials = [('nanosleep', b'42 nanosleep calls, 390 stale receipts refused\n'),
                           ('hpet_claim', b'9 clean retries\n560 waits, 2808 receipts, 33033 refusals\n')]
    if seconds:
        trials[0] = ('nanosleep', b'72 nanosleep calls, 690 stale receipts refused\n')
        options.append('-DWIDE_TIMESPEC')
    if sites:
        options.append('-DSLEEP_SITES')
        trials.append(('sleep_sites', b'7676 sleep sites, 61440 refused\n'))
    if stack:
        options.append('-DSLEEP_STACK')
        trials.append(('sleep_stack', b'4096 user stacks, 28736 refused\n'))
    if register:
        options.append('-DSLEEP_REGISTER')
        trials.append(('sleep_register', b'438 register waits, 1168 refused\n'))
    if gpr:
        trials.append(('sleep_gpr', b'260 GPR waits, 7540 refused\n'))
    if leaf:
        trials.append(('sleep_exit', b'3838 leaf exits, 81422 refused\n'))
    if clocks:
        trials.append(('clock_sleep', b'32 clock sleeps, 224 stale receipts refused\n'))
    if ring:
        trials.append(('sleep_ring', b'2311 ring waits, 22970 refused\n'))
    elif series:
        trials.append(('sleep_series', b'560 consecutive calls, 3169 refused\n'))
    for name, expected in trials:
        process = ['-Wl,--section-start=.process_state=0x4145b0'] if name == 'sleep_exit' else []
        run('cc', *process, '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
            '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
            HERE/f'fixtures/disk_init_{name}.c', 'sleep-host.o', '-o', 'sleep-model', cwd=work)
        require(run(work/'sleep-model') == expected, 'host model '+name)


def build(args, work):
    disks, _ = claim.build(args, work)
    compiler = args.compiler.resolve()
    data = compose((work/'claim.hepta').read_bytes())
    adapter = route((work/'timed-adapter.hepta').read_bytes())
    pins = PINS
    if args.relative_clocks:
        import compose_disk_init_clock_sleep as clocks
        require(digest(data) == PINS['sleep.hepta'] and digest(adapter) == PINS['sleep-adapter.hepta'],
                'parent sleep inputs')
        data, adapter = clocks.compose(data), clocks.route(adapter)
        pins = CLOCK_PINS
    if args.sleep_series:
        import compose_disk_init_sleep_series as sequence
        require(digest(data) == CLOCK_PINS['sleep.hepta'] and
                digest(adapter) == CLOCK_PINS['sleep-adapter.hepta'], 'parent clock inputs')
        data, pins = sequence.compose(data), SERIES_PINS
    if args.sleep_ring:
        import compose_disk_init_sleep_ring as ring
        require(digest(data) == SERIES_PINS['sleep.hepta'] and
                digest(adapter) == SERIES_PINS['sleep-adapter.hepta'], 'parent series inputs')
        data, pins = ring.compose(data), RING_PINS
    if args.sleep_seconds:
        import compose_disk_init_sleep_seconds as wide
        require(digest(data) == RING_PINS['sleep.hepta'] and
                digest(adapter) == RING_PINS['sleep-adapter.hepta'], 'parent ring inputs')
        data, adapter, pins = wide.compose(data), wide.route(adapter), SECONDS_PINS
    if args.sleep_sites:
        import compose_disk_init_sleep_sites as sites
        require(digest(data) == SECONDS_PINS['sleep.hepta'] and
                digest(adapter) == SECONDS_PINS['sleep-adapter.hepta'], 'parent seconds inputs')
        data, pins = sites.compose(data), SITES_PINS
    if args.sleep_stack:
        import compose_disk_init_sleep_stack as nesting
        require(digest(data) == SITES_PINS['sleep.hepta'] and
                digest(adapter) == SITES_PINS['sleep-adapter.hepta'], 'parent site inputs')
        data, pins = nesting.compose(data), STACK_PINS
    if args.sleep_register:
        import compose_disk_init_sleep_register as preserve
        require(digest(data) == STACK_PINS['sleep.hepta'] and
                digest(adapter) == STACK_PINS['sleep-adapter.hepta'], 'parent stack inputs')
        data, pins = preserve.compose(data), REGISTER_PINS
    if args.sleep_gpr:
        import compose_disk_init_sleep_gpr as general
        require(digest(data) == REGISTER_PINS['sleep.hepta'] and
                digest(adapter) == REGISTER_PINS['sleep-adapter.hepta'], 'parent register inputs')
        data, pins = general.compose(data), GPR_PINS
    if args.sleep_exit:
        import compose_disk_init_sleep_exit as leaf
        require(digest(data) == GPR_PINS['sleep.hepta'] and
                digest(adapter) == GPR_PINS['sleep-adapter.hepta'], 'parent GPR inputs')
        data, pins = leaf.compose(data), EXIT_PINS
    for name, exe, code, target in [('sleep', compiler, data, 'sleep'),
                                    ('sleep-adapter', work/'yieldcall-2', adapter, 'sleep-route')]:
        (work/(name+'.hepta')).write_bytes(code)
        raw = run(exe, cwd=work, input=code, env={'PATH': ''})
        require(raw == run(exe, cwd=work, input=code, env={'PATH': ''}), 'HIA repeat '+name)
        (work/(target+'.raw.o')).write_bytes(raw)
    model(work, compiler, data, args.relative_clocks, args.sleep_series, args.sleep_ring, args.sleep_seconds, args.sleep_sites, args.sleep_stack, args.sleep_register, args.sleep_gpr, args.sleep_exit)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'sleep-route.raw.o', 'sleep-route.o', cwd=work)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq', '--redefine-sym',
        'f44=native_disk_init_yield', 'sleep.raw.o', 'sleep.o', cwd=work)
    objects = sorted((work / 'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'object position')
    objects[44] = work / 'sleep.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'hp.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'sleep.elf', 'runtime.o', *objects,
        'sleep-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'sleep.elf', 'sleep', cwd=work)
    for key, expected in pins.items():
        require(digest((work / key).read_bytes()) == expected, 'clock build '+key)
    syms = {key: int(addr, 16) for addr, key in re.findall(
        r'^([0-9a-f]+) . (\w+)$', run('nm', work/'sleep.elf').decode(), re.M)}
    expected = dict(wait_clock=0x4d2000, hpet_pd=0x4d3000, hpet_pt=0x4d4000, pdpt=0x420000,
                    task_work=0x4d1700, task_end=0x4d2000, __kernel_end=0x4d5000,
                    native_disk_init_timer_irq=0x2533f1, native_disk_init_yield=0x25342c,
                    native_disk_init_usercopy_frame=0x328be7, __wrap_native_disk_init_usercopy_frame=0x34d11c)
    if args.relative_clocks:
        expected.update(native_disk_init_timer_irq=0x253fe8, native_disk_init_yield=0x254023,
                        native_disk_init_usercopy_frame=0x3297e7, __wrap_native_disk_init_usercopy_frame=0x34e51d)
    if args.sleep_series:
        expected.update(native_disk_init_timer_irq=0x2549ca, native_disk_init_yield=0x254a05,
                        native_disk_init_usercopy_frame=0x32a1c7, __wrap_native_disk_init_usercopy_frame=0x34eefd)
    if args.sleep_ring:
        expected.update(native_disk_init_timer_irq=0x254ef8, native_disk_init_yield=0x254f33,
                        native_disk_init_usercopy_frame=0x32a6f7, __wrap_native_disk_init_usercopy_frame=0x34f42d)
    if args.sleep_seconds:
        expected.update(native_disk_init_timer_irq=0x25512b, native_disk_init_yield=0x255166,
                        native_disk_init_usercopy_frame=0x32a927, __wrap_native_disk_init_usercopy_frame=0x34f6c2)
    if args.sleep_sites:
        expected.update(native_disk_init_timer_irq=0x255c0b, native_disk_init_yield=0x255c46,
                        native_disk_init_usercopy_frame=0x32b407, __wrap_native_disk_init_usercopy_frame=0x3501a2)
    if args.sleep_stack:
        expected.update(native_disk_init_timer_irq=0x2563ff, native_disk_init_yield=0x25643a,
                        native_disk_init_usercopy_frame=0x32bbf7, __wrap_native_disk_init_usercopy_frame=0x350992)
    if args.sleep_register:
        expected.update(native_disk_init_timer_irq=0x256777, native_disk_init_yield=0x2567b2,
                        native_disk_init_usercopy_frame=0x32bf77, __wrap_native_disk_init_usercopy_frame=0x350d12)
    if args.sleep_gpr:
        expected.update(native_disk_init_timer_irq=0x256fc9, native_disk_init_yield=0x257004,
                        native_disk_init_usercopy_frame=0x32c7c7, __wrap_native_disk_init_usercopy_frame=0x351562)
    if args.sleep_exit:
        expected.update(native_disk_init_timer_irq=0x2575aa, native_disk_init_yield=0x2575e5,
                        native_disk_init_usercopy_frame=0x32cda7, __wrap_native_disk_init_usercopy_frame=0x351b42)
    require(expected.items() <= syms.items(), 'dedicated HPET tables or dispatch addresses')
    for task, (sec, ns, addr, expected) in CASES.items():
        run('as', '--64', '--defsym', f'nanos={ns}', '--defsym', f'address={addr}', '--defsym',
            f'seconds={sec}', '--defsym', f'expected={expected}', HERE/'fixtures/disk_init_nanosleep.S',
            '-o', task+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
        disks[task] = prior.disk(prior.init_elf((work/(task+'.bin')).read_bytes()))
    if args.relative_clocks:
        for task, (sec, ns, addr, rc, clock_id, flags) in CLOCKS.items():
            run('as', '--64', '--defsym', f'nanos={ns}', '--defsym', f'address={addr}', '--defsym',
                f'seconds={sec}', '--defsym', f'expected={rc}', '--defsym', f'clock_id={clock_id}',
                '--defsym', f'clock_flags={flags}', HERE/'fixtures/disk_init_clock_sleep.S',
                '-o', task+'.o', cwd=work)
            run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
            disks[task] = prior.disk(prior.init_elf((work/(task+'.bin')).read_bytes()))
    if args.sleep_series:
        for task, (nr, ns, rounds) in (SEQUENCES | (WRAPS if args.sleep_ring else {})).items():
            run('as', '--64', '--defsym', f'nanos={ns}', '--defsym', f'rounds={rounds}',
                '--defsym', f'mode={nr}', HERE/'fixtures/disk_init_sleep_series.S',
                '-o', task+'.o', cwd=work)
            run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
            disks[task] = prior.disk(prior.init_elf((work/(task+'.bin')).read_bytes()))
    if args.sleep_sites:
        for task, (rounds, flip) in MIX.items():
            run('as', '--64', '--defsym', f'rounds={rounds}', '--defsym', f'flip={flip}',
                HERE/'fixtures/disk_init_sleep_sites.S', '-o', task+'.o', cwd=work)
            run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
            code = (work/(task+'.bin')).read_bytes()
            for i in range(rounds):
                pos = 368+64*i
                require(code[pos:pos+2] == b'\x0f\x05', 'instruction site')
            disks[task] = prior.disk(prior.init_elf(code))
    if args.sleep_stack:
        for task, (nr, ns, depth, shape) in NESTED.items():
            source, offset, params = 'stack', 400, []
            if task in LEAVES:
                source, offset = 'exit', 496
                token, site = LEAVES[task][-2:]
                params = ['--defsym', f'token={token:#x}', '--defsym', f'site={site}']
            elif task in GPR:
                source, offset = 'gpr', 496
                params = ['--defsym', f'token={GPR[task][-1]:#x}']
            elif task in REGISTER:
                source, offset = 'register', 424
                params = ['--defsym', f'token={REGISTER[task][-1]:#x}']
            run('as', '--64', '--defsym', f'nanos={ns}', '--defsym', f'depth={depth}',
                '--defsym', f'mode={nr}', '--defsym', f'shape={shape}', '--defsym', 'address=6291459',
                *params, HERE/f'fixtures/disk_init_sleep_{source}.S', '-o', task+'.o', cwd=work)
            run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
            code = (work/(task+'.bin')).read_bytes()
            if task in LEAVES:
                require(code[offset:offset+2] == b'\x0f\x05' and code[site:] == b'\x0f\x05\x0f\x0b',
                        'leaf sleep and exit sites')
            else:
                require(code[offset:offset+3] == b'\x0f\x05\xc3', 'nested return site')
            disks[task] = prior.disk(prior.init_elf(code))
    return disks, timer.stack_bounds(work/'sleep.elf', syms, reads=9 if args.relative_clocks else 7)


def series_snapshot(areas, cpu_text, trace, task, ring):
    ip = 0x400001e7
    if task in MIX:
        budget, _ = MIX[task]
        ip, _, nr = last_site(task)
        ns = 11+(budget-1)*500000
    else:
        nr, ns, budget = (SEQUENCES | WRAPS)[task]
    require(len(areas) == 13 and len(areas[7]) == 172, 'series extent')
    runtime, faults, irq = areas[:3]
    pages = areas[3:7]+[areas[7][:32]]
    process, request = areas[8:10]
    require(areas[-3:] == [[0x4d3023], [0x4d4023], [0x80000000fed0007b]], 'series mapping')
    clock = areas[7][32:]
    completed = budget if ring else min(32, budget)
    skipped = max(0, completed-32)
    rejected = budget > completed
    durations = []
    prior_tick, last_sample = len(prior.SLOTS), 0
    total_elapsed = 0
    requested_ns = 0
    for index in range(skipped, completed):
        offset = 8+(index & 31)*4
        origin, previous, current, tick = clock[offset:offset+4]
        request_ns = 11+index*500000 if task in MIX else ns
        requested_ns += request_ns
        due = origin+(request_ns+9)//10
        span = tick-prior_tick
        require(last_sample <= origin <= previous < due <= current, 'successive HPET crossings')
        if index == skipped and skipped:
            # The predecessor's timestamp has been overwritten. Bound the
            # entire prefix, without guessing the length of its final wait.
            lo, hi = (1, 1) if previous == origin else (2, 16)
            require(skipped+lo <= span <= 16*skipped+hi, 'overwritten tick prefix')
        else:
            require(0 < span <= 16 and (previous == origin) == (span == 1), 'sleep tick count')
        durations.append(span)
        total_elapsed += (current-origin)*10
        last_sample, prior_tick = current, tick
    final_ptr = 0x600000+16*(completed-1)
    tag = [230, 1, final_ptr] if nr == 230 else [0]*3
    kept = completed-skipped
    require(clock[:8] == [ns, due, previous, current, origin, tick-span, tick, completed] and
            clock[8+4*kept:] == [0]*(128-4*kept)+[ns]+tag, 'series clock receipt')
    require(total_elapsed >= requested_ns, 'early completion')
    count = len(prior.SLOTS)+sum(durations)
    with patch.object(prior, 'SLOTS', list(prior.SLOTS)+[1]*sum(durations)):
        saved, last = prior.frames(trace, True)
    live = saved[0][1]+int(saved[0][15] in (0x40000180, 0x4000018a))
    expect = list(prior.RUNTIME)
    entries = 3+completed
    expect[4:6] = [entries, entries-1]
    expect[14] = 0
    generation = (10+completed) << 24
    old_generation = generation-(1 << 24)
    if rejected:
        expect[2:4] = [12, 22]
        expect[15] = 1
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x101, live, 0x400001e7, 0x246, nr)
        ready = [generation+0x10100, old_generation+0x200]
        retired = [0, 0]
    else:
        expect[28] = 231
        terminal = old.syscall_frame(0x101, live, 0x4000020c, 0x246, 231, 42)
        ready = [generation+0x180, generation+0x280]
        retired = [generation+0x10100, generation+0x10200]
    if nr == 230:
        terminal[5] = 0x600800
        terminal[11] = final_ptr+16
        if rejected:
            terminal[9] = 1
    else:
        terminal[10:12] = [0x600800, 0x12345678]
        if rejected:
            terminal[9] = final_ptr+16
    require(process == ([0]*4 if rejected else [1, 42, 231, 0]) and request == terminal,
            'series terminal status')
    require(runtime == expect and faults == [0]*32, 'series runtime')
    require(irq == [1, count, 1, 0, count+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'series IRQ record')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if rejected else 0x100529, RSP=0x480f20,
                 R12=0, R13=1, R14=live, R15=0x101).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'series terminal CPU')
    expected = bytearray(2304)
    saved[0] = old.syscall_frame(0x101, live, ip, 0x246, 0)
    if nr == 230:
        saved[0][5] = 0x600800
        saved[0][9:12] = [1, 0, final_ptr]
    else:
        saved[0][9:12] = [final_ptr, 0x600800, 0x12345678]
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<8Q', expected, 832, 16, 2, 0, count-durations[-1], count, count, (ns+999999)//1000000, count)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, completed*2, old_generation+0x10100, old_generation+0x10200,
                     *retired, 0, 0, 0 if rejected else 231)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'series generation and timeout history')
    sample = (dict(retained_waits=kept, retained_elapsed_ns=total_elapsed) if skipped else
              dict(hpet_elapsed_ns=total_elapsed))
    return dict(irq0=count, switched=16+completed*2, yields=0, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if rejected else 42, series_waits=completed, waiting_ticks=sum(durations),
                generation=10+completed, workspace_sha256=digest(actual), **sample)


def snapshot(areas, cpu_text, trace, task, ring=False):
    require(len(areas) == 13 and len(areas[7]) == old.AREAS[7][1], 'scheduler or mapping extent')
    sp, flags = 0x40006ff0, 0x246
    token = REGISTER[task][-1] if task in REGISTER else 0
    if task in GPR:
        token = GPR[task][-1]
    if task in LEAVES:
        token = LEAVES[task][-2]
    if len(areas[7]) == 192:
        shadow = areas[4][:14] if last_site(task)[0] else [0]*14
        require(areas[7][-14:] == shadow, 'saved general-purpose registers')
        areas = list(areas)
        areas[7] = areas[7][:-14]
    if len(areas[7]) == 178:
        require(areas[7][-1] == token, 'preserved R12')
        areas = list(areas)
        areas[7] = areas[7][:-1]
    if len(areas[7]) == 177:
        if task in NESTED:
            _, _, depth, shape = NESTED[task]
            sp -= depth*8
            flags = SLEEP_FLAGS[shape]
        values = [sp, flags] if last_site(task)[0] else [0, 0]
        require(areas[7][-2:] == values, 'return stack and flags')
        areas = list(areas)
        areas[7] = areas[7][:-2]
    if len(areas[7]) == 175:
        require(areas[7][-3:] == list(last_site(task)), 'sleep site binding')
        areas = list(areas)
        areas[7] = areas[7][:-3]
    if task in SEQUENCES or (ring and task in WRAPS) or task in MIX:
        return series_snapshot(areas, cpu_text, trace, task, ring)
    explicit = task in CLOCKS or (task in NESTED and NESTED[task][0] == 230)
    if len(areas[7]) == 172:
        saved = [0, 0, 0]
        if explicit:
            sec, ns, addr, code, which, mode = (CLOCKS[task] if task not in NESTED else
                                                  (0, NESTED[task][1], 0x600003, 0, 1, 0))
            if not code and (sec or ns):
                saved = [230, which, addr]
        require(areas[7][-3:] == saved, 'relative clock binding')
        areas = list(areas)
        areas[7] = areas[7][:-3]
    else:
        require(not explicit and len(areas[7]) == 169, 'clock record missing')
    if task not in CASES and task not in NESTED and not explicit:
        require(areas[7][-1] == 0, 'poll profile set nanoseconds')
        reduced = list(areas)
        reduced[7] = areas[7][:-1]
        return claim.snapshot(reduced, cpu_text, trace, task)
    if task in NESTED:
        seconds, ns, addr, rc = 0, NESTED[task][1], 0x600003, 0
    else:
        seconds, ns, addr, rc = CLOCKS[task][:4] if explicit else CASES[task]
    clock = areas[7][32:]
    runtime, faults, irq = areas[:3]
    pages = areas[3:7]+[areas[7][:32]]
    process, request = areas[8:10]
    total_ns = seconds*1000000000+ns
    delay = (total_ns+999999)//1000000 if not rc else 0
    span, elapsed = 0, 0
    if delay:
        origin, previous, current, tick = clock[8:12]
        due = origin+(total_ns+9)//10
        span = tick-len(prior.SLOTS)
        tick_limit = 16 if total_ns <= 60000000 else (total_ns+9999999)//10000000+16
        require(0 < span <= tick_limit and 0 <= origin <= previous < due <= current and
                (previous == origin) == (span == 1), 'first observed HPET crossing')
        require(clock == [total_ns, due, previous, current, origin, len(prior.SLOTS), tick, 1,
                          origin, previous, current, tick]+[0]*124+[total_ns], 'sleep records')
        require(areas[-3:] == [[0x4d3023], [0x4d4023], [0x80000000fed0007b]], 'active mapping')
        elapsed = (current-origin)*10
        require(total_ns <= elapsed, 'early nanosleep return')
    else:
        require(clock == [0]*137 and areas[-3:] == [[0], [0], [0]], 'unexpected clock claim')
    count = len(prior.SLOTS)+span
    with patch.object(prior, 'SLOTS', list(prior.SLOTS)+[1]*span):
        saved, last = prior.frames(trace, True)
    live = saved[0][1]+int(saved[0][15] in (0x40000180, 0x4000018a))
    expect = list(prior.RUNTIME)
    expected = bytearray(2304)
    expect[4:6] = [4, 3]
    expect[14], expect[28] = rc % (1 << 64), 231
    terminal = old.syscall_frame(0x101, live, 0x4000020c, 0x246, 231, 42)
    terminal[3] = token
    if explicit:
        terminal[5] = 0x600040
        terminal[10:12] = [mode, addr]
    else:
        terminal[10:12] = [0x600040, 0x12345678]
    if span:
        saved[0] = old.syscall_frame(0x101, live, last_site(task)[0], flags, 0)
        if task in GPR or task in LEAVES:
            for at, mask in ((0, 0xabababababababab), (1, 0x1234812348123456),
                             (2, 0xfedcba9876543210), (6, 0x8000000000000001),
                             (7, 0x7777777777777777), (8, 0x5555555555555555),
                             (13, 0x3333333333333333)):
                saved[0][at] = token ^ mask
                if task in LEAVES:
                    terminal[at] = saved[0][at]
        if task in LEAVES:
            terminal[12] = terminal[15] = 0x40000102 + LEAVES[task][-1]
            terminal[18] = sp
        saved[0][3] = token
        saved[0][18] = sp
        if explicit:
            saved[0][5] = 0x600040
            saved[0][9:12] = [which, mode, addr]
        else:
            saved[0][9:12] = [addr, 0x600040, 0x12345678]
        ready = [0x0b000180, 0x0b000280]
        receipts = [2, 0x0a010100, 0x0a010200, 0x0b010100, 0x0b010200, 0, 0, 231]
        struct.pack_into('<5Q', expected, 856, len(prior.SLOTS), count, count, delay, count)
    else:
        ready = [0x0a000180, 0x0a000280]
        receipts = [0, 0, 0, 0x0a010100, 0x0a010200, 0, 0, 231]
    struct.pack_into('<8Q', expected, 2240, *receipts)
    require(process == [1, 42, 231, 0] and request == terminal,
            'process and nanosleep frame')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, count, 1, 0, count+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last, 'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R12=token, R13=terminal[2], R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<3Q', expected, 832, 16, 2, 0)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'timeout, retirement or frame history')
    return dict(irq0=count, switched=18 if span else 16, yields=0, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=42, seconds=seconds, nanoseconds=ns, result=rc, waiting_ticks=span,
                hpet_elapsed_ns=elapsed, workspace_sha256=digest(actual))


def check(capture, name, board, task, disk_hash, ring=False):
    saved = []

    def observe(*args):
        result = snapshot(*args, ring=ring)
        if not saved:
            saved.extend(args)
        return result

    with patch.object(old, 'snapshot', observe):
        result = old.verify(capture, name, board, 'sleep', task, disk_hash)
    rows, cpu, trace, _ = saved
    for i in range(32, len(rows[7])):
        changed = [r.copy() for r in rows]
        changed[7][i] ^= 1 << 63
        try:
            snapshot(changed, cpu, trace, task, ring)
        except ValueError:
            result['mutations_rejected'] += 1
        else:
            raise ValueError(('damaged sleep clock', i, name))
    for page in (10, 11, 12):
        for bit in (0, 1, 2, 12, 63):
            changed = [r.copy() for r in rows]
            changed[page][0] ^= 1 << bit
            try:
                snapshot(changed, cpu, trace, task, ring)
            except ValueError:
                result['mutations_rejected'] += 1
            else:
                raise ValueError('altered page table entry')
    return result


def portable(capture, board, name):
    # Bind the raw launch first. Only the paths of the four local files
    # are changed, including the nested block descriptor.
    command = prior.strict_json(capture['command.json'])
    folder = Path(command[-1]).parent
    image = folder.parent/'build'/'sleep'
    original = prior.qemu_args(command[0], board, image, folder/'ext2.img')
    require(folder.name == name and command[:len(original)] == original and
            command[-2:] == ['-D', str(folder/'interrupts.log')], 'unexpected QEMU file layout')
    target = Path('/observations') / name
    portable_args = prior.qemu_args('/tools/qemu', board, target.parent/'build'/'sleep',
                                    target/'ext2.img')
    args = portable_args + command[len(original):-1] + [str(target/'interrupts.log')]
    return dict(capture, **{'command.json': json_bytes(args).decode()})


def selected_pins(args):
    if args.sleep_exit:
        return EXIT_PINS
    if args.sleep_gpr:
        return GPR_PINS
    if args.sleep_register:
        return REGISTER_PINS
    if args.sleep_stack:
        return STACK_PINS
    if args.sleep_sites:
        return SITES_PINS
    if args.sleep_seconds:
        return SECONDS_PINS
    if args.sleep_ring:
        return RING_PINS
    return SERIES_PINS if args.sleep_series else CLOCK_PINS if args.relative_clocks else PINS


def campaign(args, work, captures):
    disks, bound = build(args, work)
    pins = selected_pins(args)
    extra = CLOCKS if args.relative_clocks else {}
    if args.sleep_series:
        extra = SEQUENCES | extra
    if args.sleep_ring:
        extra = WRAPS | extra
    if args.sleep_sites:
        extra = MIX | extra
    if args.sleep_stack:
        extra = NESTED | extra
    output = args.output.resolve()
    records, kept = [], {}
    standard = prior.qemu_args

    def disabled(*args):
        argv = standard(*args)
        argv[argv.index('-machine')+1] += ',hpet=off'
        return argv

    for board in ('pc', 'q35'):
        for task in (*CASES, *extra, 'absent', 'wait10', 'twice'):
            name = board+'-'+task
            disk = disks['wait10' if task == 'absent' else task]
            folder = output / name
            launch = disabled if task == 'absent' else standard
            with patch.object(old, 'qemu_args', launch), patch.object(prior, 'qemu_args', launch):
                if captures is not None:
                    capture = captures[name]
                else:
                    if not args.replay:
                        info = old.launch(args.qemu.resolve(), work/'sleep', disk, board, folder)
                        info.update(disk_sha256=digest(disk), image_sha256=pins['sleep'], qemu_sha256=QEMU)
                        (folder/'times.json').write_bytes(json_bytes(info))
                    require((folder/'ext2.img').read_bytes() == disk, 'disk drift')
                    capture = portable(read_capture(folder), board, name)
                require(portable(capture, board, name) == capture, 'noncanonical capture')
                result = check(capture, name, board, task, digest(disk), args.sleep_ring)
                print(name, result['irq0'], result['diagnostic'], flush=True)
                records.append(result)
                kept[name] = capture
    require(captures is None or kept == captures, 'observation count')
    summary = dict(host_calls=42, host_refusals=390, linux_comparisons=linux(args.relative_clocks), records=records, boots=len(records), stack_bound=bound,
                   interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records),
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   absent=sum(r['launch'].endswith('-absent') for r in records),
                   compiler_sha256=COMPILER, qemu_sha256=QEMU, image_sha256=pins['sleep'],
                   parent_sha256=claim.PINS['claim'], full_linux_acceptance='HOLD',
                   default_profile_changed=False)
    if args.relative_clocks:
        summary.update(host_calls=74, host_refusals=614, parent_sha256=PINS['sleep'])
    if args.sleep_series:
        summary.update(host_calls=634, host_refusals=3783, parent_sha256=CLOCK_PINS['sleep'],
                       series_waits=sum(r.get('series_waits', 0) for r in records))
    if args.sleep_ring:
        summary.update(host_calls=2385, host_refusals=23584, parent_sha256=SERIES_PINS['sleep'],
                       linux_series_calls=linux_wraps(),
                       overwritten_rows=sum(r.get('series_waits', 0)-r.get('retained_waits', 0)
                                            for r in records if 'retained_waits' in r))
    if args.sleep_seconds:
        summary.update(host_calls=2415, host_refusals=23884, parent_sha256=RING_PINS['sleep'])
    if args.sleep_sites:
        summary.update(host_calls=10091, host_refusals=85324, parent_sha256=SECONDS_PINS['sleep'],
                       mixed_waits=2*sum(n for n, _ in MIX.values()))
    if args.sleep_stack:
        summary.update(host_calls=14187, host_refusals=114060, parent_sha256=SITES_PINS['sleep'],
                       nested_waits=2*len(NESTED))
    if args.sleep_register:
        summary.update(host_calls=14625, host_refusals=115228, parent_sha256=STACK_PINS['sleep'],
                       register_waits=2*len(REGISTER))
    if args.sleep_gpr:
        summary.update(host_calls=14885, host_refusals=122768, parent_sha256=REGISTER_PINS['sleep'],
                       general_register_waits=2*len(GPR))
    if args.sleep_exit:
        summary.update(host_calls=18723, host_refusals=204190, parent_sha256=GPR_PINS['sleep'],
                       leaf_exits=2*len(LEAVES))
    return json_bytes(summary), kept


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--bootcall', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    parser.add_argument('--relative-clocks', action='store_true')
    parser.add_argument('--sleep-series', action='store_true')
    parser.add_argument('--sleep-ring', action='store_true')
    parser.add_argument('--sleep-seconds', action='store_true')
    parser.add_argument('--sleep-sites', action='store_true')
    parser.add_argument('--sleep-stack', action='store_true')
    parser.add_argument('--sleep-register', action='store_true')
    parser.add_argument('--sleep-gpr', action='store_true')
    parser.add_argument('--sleep-exit', action='store_true')
    args = parser.parse_args()
    if args.sleep_exit:
        args.sleep_gpr = True
        NESTED.update({k: v[:4] for k, v in LEAVES.items()})
    if args.sleep_gpr:
        args.sleep_register = True
        NESTED.update({k: v[:4] for k, v in GPR.items()})
    if args.sleep_register:
        args.sleep_stack = True
        NESTED.update({k: v[:4] for k, v in REGISTER.items()})
    args.sleep_sites = args.sleep_sites or args.sleep_stack
    args.sleep_seconds = args.sleep_seconds or args.sleep_sites
    if args.sleep_seconds:
        enable_seconds()
        args.sleep_ring = True
    args.sleep_series = args.sleep_series or args.sleep_ring
    args.relative_clocks = args.relative_clocks or args.sleep_series
    prior.setup(args.root.resolve())
    timer.threads.disk, timer.threads.init_elf = prior.disk, prior.init_elf
    # Include the exact request word beyond the 32 four-word clock receipts.
    old.AREAS = list(old.AREAS)
    require(old.AREAS[7] == (0x4d1f00, 32), 'scheduler capture extent')
    old.AREAS[7] = (0x4d1f00, 192 if args.sleep_gpr else 178 if args.sleep_register else 177 if args.sleep_stack else 175 if args.sleep_sites
                    else 172 if args.relative_clocks else 169)
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.AREAS.extend([(0x420018, 1), (0x4d3fb0, 1), (0x4d4800, 1)])
    old.PINS = dict(old.PINS, sleep=(selected_pins(args))['sleep'])
    output = args.output.resolve()
    if args.replay:
        packed = output/'captures.bin.xz'
        records = unpack(packed.read_bytes()) if packed.exists() else None
        with TemporaryDirectory(prefix='disk-yield-') as tmp:
            report, captures = campaign(args, Path(tmp), records)
        require((output/'summary.json').read_bytes() == report, 'summary drift')
        if args.pack:
            args.pack.mkdir(parents=True, exist_ok=False)
            (args.pack/'captures.bin.xz').write_bytes(compressed_snapshot(captures))
            (args.pack/'summary.json').write_bytes(report)
    else:
        require(not args.pack and args.qemu and digest(args.qemu.read_bytes()) == QEMU, 'fresh arguments')
        output.mkdir(parents=True, exist_ok=False)
        work = output/'build'
        work.mkdir()
        report, _ = campaign(args, work, None)
        (output/'summary.json').write_bytes(report)
    print('disk nanosleep', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
