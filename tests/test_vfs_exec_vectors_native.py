#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent argv/envp stack model against the real native exec owner."""
import hashlib
import gzip
import json
import os
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_guest_open_native import invoke, words, get, put, signed
from test_guest_pio_native import compile_subject
from test_vfs_exec_image_native import graph, compose, protected, request
from guest_file_exec_scenario import elf_image, encode
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

BASE = 0x600000
STACK = 0x601000
ENTRY = 0x4000b0
U64 = (1 << 64) - 1
AUX = (3, 0x400040, 4, 56, 5, 2, 6, 4096, 9, ENTRY, 0, 0)
PARENT_SOURCE = 'tests/fixtures/vfs_exec_image_f847f43.hepta.gz'
PARENT_SHA256 = '17d168477ec935c52c1994d5a69165f3b39fd4abec9223e301f7565aadc9b58a'


def sha(value):
    return hashlib.sha256(value).hexdigest()


def packet(args, env=(), *, skew=0):
    """Construct input independently; None represents a null vector pointer."""
    page = bytearray(4096)
    argv_at, env_at = skew + 16, skew + 16 + (len(args or ()) + 1) * 8
    data_at = env_at + (len(env or ()) + 1) * 8 + 7
    for values, at in ((args, argv_at), (env, env_at)):
        if values is None:
            continue
        for i, value in enumerate(values):
            assert b'\0' not in value
            assert data_at + len(value) + 1 <= 4096
            put(page, at + i * 8, BASE + data_at)
            page[data_at:data_at + len(value) + 1] = value + b'\0'
            data_at += len(value) + 1
    return words(0, 1, BASE + argv_at if args is not None else 0,
                 BASE + env_at if env is not None else 0, BASE, STACK, 0) + page


def stack_model(args, env):
    argv = list(args or [b''])
    envp = list(env or [])
    stack = bytearray(4096)
    if len(argv) == 1 and len(argv[0]) <= 63 and not envp:
        sp, start = 3904, 4032
    else:
        size = sum(len(s) + 1 for s in argv + envp)
        start = 4096 - size
        sp = (start - 8 * (len(argv) + len(envp) + 15)) & ~15
        if sp < 0:
            return -7, None
    strings = []
    for value in argv + envp:
        strings.append(STACK + start)
        stack[start:start + len(value) + 1] = value + b'\0'
        start += len(value) + 1
    layout = [len(argv), *strings[:len(argv)], 0, *strings[len(argv):], 0, *AUX]
    struct.pack_into('<' + 'Q' * len(layout), stack, sp, *layout)
    return STACK + sp, bytes(stack)


def alias_packet(argc, envc=0, value=b''):
    """A small input may require much more output when pointers are repeated."""
    page = bytearray(4096)
    env_at = (argc + 1) * 8
    text_at = 4096 - len(value) - 1
    assert env_at + (envc + 1) * 8 <= text_at
    page[text_at:] = value + b'\0'
    for i in range(argc):
        put(page, i * 8, BASE + text_at)
    for i in range(envc):
        put(page, env_at + i * 8, BASE + text_at)
    return words(0, 1, BASE, BASE + env_at, BASE, STACK, 0) + page


def check(fn, q, state, args=None, env=(), *, error=None):
    code, result, after = invoke(fn, q, bytes(9024), state)
    assert code == 0 and after == state
    wanted, stack = stack_model(args, env) if error is None else (error, None)
    if wanted < 0:
        assert signed(get(result, 8)) == wanted, (signed(get(result, 8)), wanted)
        assert result[24:] == bytes(9000)
    else:
        assert get(result, 8) == 0
        assert get(result, 56) == wanted and result[4928:] == stack
        assert wanted % 16 == 0 and STACK <= wanted < STACK + 4096
        assert result[832:4928] == state[784:4880]
    return code, result


def main(core, kernel_directory):
    os.chdir(ROOT)
    out = ROOT / 'build' / 'exec-vectors-native'
    out.mkdir(parents=True, exist_ok=True)
    identity = validate_compiler(Path(kernel_directory).resolve())
    kernel = str(Path(kernel_directory).resolve() / 'compiler-rebuilt-2')
    source = ROOT / 'src/vfs_exec_image.hepta'
    fn, meta = compile_subject(kernel, source, out / 'owner')
    close, close_meta = compile_subject(core, ROOT / 'src/vfs_fd_exec_close.hepta', out / 'close')
    image = elf_image(b'\x90' * 64 + b'\x0f\x0b')
    state = encode(graph(image, 1))
    cases = []
    selected = [
        ([b'alpha', b'L' * 80, b'', b'alpha'], [b'LANG=C', b'HEPTA=hia']),
        ([], []), (None, None), (None, [b'A=B']), ([], [b'', b'C=D']),
        ([b''], [b'']), ([b'a', b'b'], []), ([b'\xff\x80', b'c'], [b'\x81=\xfe']),
        ([b'X' * 64], []), ([b'X' * 255], []), ([b'X' * 1024], []),
    ]
    # Long single strings exercise exact whole-stack capacity, not a per-arg cap.
    selected.extend(([b'X' * n], []) for n in (3966, 3967, 3968))
    rng = random.Random(2026120642)
    for _ in range(96):
        values = [bytes(rng.randrange(1, 256) for _ in range(rng.randrange(0, 110)))
                  for _ in range(rng.randrange(0, 13))]
        pivot = rng.randrange(len(values) + 1)
        selected.append((values[:pivot], values[pivot:]))
    for i, (args, env) in enumerate(selected):
        q = packet(args, env, skew=i % 4)
        check(fn, q, state, args, env)
        cases.append({'kind': 'independent_stack', 'argc': len(args or [b'']),
                      'envc': len(env or []), 'input_sha256': sha(q)})
    for argc, envc, value in ((440, 0, b''), (441, 0, b''), (442, 0, b''),
                             (0, 440, b''), (0, 441, b''), (1, 1, b'S' * 64),
                             (40, 0, b'Q' * 99), (41, 0, b'Q' * 99), (60, 0, b'Q' * 99)):
        q = alias_packet(argc, envc, value)
        check(fn, q, state, [value] * argc, [value] * envc)
        cases.append({'kind': 'aliased_strings', 'argc': argc, 'envc': envc,
                      'string_bytes': len(value)})
    valid = packet(*selected[0])
    malformed = []
    for at in (16, 24):
        for pointer in (1, BASE - 1, BASE + 4089, BASE + 4096, 1 << 63, U64):
            damaged = bytearray(valid)
            put(damaged, at, pointer)
            malformed.append((damaged, -14))
    for vector in (get(valid, 16), get(valid, 24)):
        for pointer in (1, BASE - 1, BASE + 4096, 1 << 63, U64):
            damaged = bytearray(valid)
            put(damaged, 56 + vector - BASE, pointer)
            malformed.append((damaged, -14))
    # The last byte may terminate a string; otherwise the snapshot ends in EFAULT.
    last = bytearray(packet([b'a', b'b']))
    put(last, 56 + get(last, 16) - BASE + 8, BASE + 4095)
    last[-1] = 0
    check(fn, last, state, [b'a', b''])
    last[-1] = 65
    malformed.append((last, -14))
    # No vector sentinel in the input page is a pointer fault, never truncation.
    no_end = words(0, 1, BASE, 0, BASE, STACK, 0) + words(*([BASE] * 512))
    malformed.append((no_end, -14))
    for q, error in malformed:
        check(fn, q, state, error=error)
        cases.append({'kind': 'refused_pointer_or_string', 'errno': error,
                      'input_sha256': sha(q)})
    # Additional cases found during independent review: vectors can alias each
    # other and a string can be made out of the pointer-vector bytes themselves.
    overlap = bytearray(packet([b'one', b'two'], [b'K=V']))
    put(overlap, 24, get(overlap, 16))
    check(fn, overlap, state, [b'one', b'two'], [b'one', b'two'])
    cases.append({'kind': 'same_argv_envp_vector', 'input_sha256': sha(overlap)})
    edge = bytearray(packet([b'one', b'two'], [b'K=V']))
    put(edge, 56 + get(edge, 24) - BASE, BASE + 4095)
    edge[-1] = 0
    check(fn, edge, state, [b'one', b'two'], [b''])
    cases.append({'kind': 'environment_last_byte_nul', 'input_sha256': sha(edge)})
    edge[-1] = 88
    check(fn, edge, state, error=-14)
    cases.append({'kind': 'environment_missing_last_nul', 'input_sha256': sha(edge)})
    overlap = bytearray(packet([b'one', b'two'], [b'K=V']))
    put(overlap, 56 + get(overlap, 16) - BASE + 8, get(overlap, 16))
    at = 56 + get(overlap, 16) - BASE
    check(fn, overlap, state, [b'one', bytes(overlap[at:overlap.index(0, at)])], [b'K=V'])
    cases.append({'kind': 'string_aliases_pointer_vector', 'input_sha256': sha(overlap)})
    # Finalization recomputes and binds every output-plan byte. A changed
    # captured stack or RSP cannot reach phase 2 with a stale plan; unused input
    # bytes and different pointers to the same strings need not be identical.
    code, final, tx = compose(fn, close, valid, state)
    assert code == 0 and get(final, 8) == 0
    wanted, expected = stack_model(*selected[0])
    assert get(final, 56) == wanted and final[4928:] == expected
    stale_inputs = 0
    for vector in (get(valid, 16), get(valid, 24)):
        candidate = bytearray(tx)
        pointer = get(valid, 56 + vector - BASE)
        candidate[56 + pointer - BASE] ^= 1
        code, result, after = invoke(fn, candidate, bytes(9024), state)
        assert code == 2 and signed(get(result, 8)) == -5 and after == state
        stale_inputs += 1
    equivalent_inputs = []
    unused = bytearray(tx)
    unused[56 + 1] ^= 1
    equivalent_inputs.append(unused)
    alias = bytearray(tx)
    first = get(valid, 56 + get(valid, 16) - BASE)
    put(alias, 56 + get(valid, 16) - BASE + 3 * 8, first)
    equivalent_inputs.append(alias)
    for candidate in equivalent_inputs:
        code, result, after = invoke(fn, candidate, bytes(9024), state)
        assert code == 0 and result == final and after == state
    changed_words = 0
    for at in (4152 + 56, *range(4152 + 4928, 13176, 8)):
        candidate = bytearray(tx)
        candidate[at] ^= 1
        code, result, after = invoke(fn, candidate, bytes(9024), state)
        assert code == 2 and signed(get(result, 8)) == -5 and after == state
        changed_words += 1
    for q, error in ((valid, 0), (tx, 0), (malformed[-1][0], -14)):
        code, result = protected(fn, q, state)
        assert code == 0 and signed(get(result, 8)) == error
    # Compile the actual parent source and compare representative legacy plans,
    # including null argv and read-only empty envp.
    parent = gzip.decompress((ROOT / PARENT_SOURCE).read_bytes())
    assert sha(parent) == PARENT_SHA256
    original_source = out / 'parent-owner.hepta'
    original_source.write_bytes(parent)
    old, old_meta = compile_subject(kernel, original_source, out / 'parent-owner')
    legacy_matches = 0
    for n in (0, 1, 2, 31, 62, 63):
        for env in (None, []):
            q = packet([b'Z' * n], env, skew=n % 4)
            for phase in (0, 1):
                if phase:
                    _, _, q = compose(old, close, q, state)
                assert invoke(old, q, bytes(9024), state) == invoke(fn, q, bytes(9024), state)
                legacy_matches += 1
    for arg, argv in ((b'ignored', 0), (None, 0x600f40)):
        q = request(arg, argv)
        assert invoke(old, q, bytes(9024), state) == invoke(fn, q, bytes(9024), state)
        legacy_matches += 1
    mutations = {
        'omit-environment-copy': (
            '  start_afterenv:u64 = call(start_q,start_r,start_envp,start_envslot,start_afterargv) {"function":"exec_stack_vector_copy"}',
            '  start_afterenv:u64 = int.cast(start_afterargv) {"mode":"wrap"}'),
        'omit-argc': (
            '  start_count:u32 = call(start_r,start_words,start_argc) {"function":"put"}',
            '  start_count:u32 = const() {"value":0}'),
        'align-only-eight': (
            '  layout_align:u64 = const() {"value":18446744073709551600}',
            '  layout_align:u64 = const() {"value":18446744073709551608}'),
    }
    controls = []
    source_text = source.read_text()
    for name, (before, after) in mutations.items():
        assert source_text.count(before) == 1
        changed = out / (name + '.hepta')
        changed.write_text(source_text.replace(before, after))
        mutant, mutation = compile_subject(kernel, changed, out / name)
        assert mutation['native_text_sha256'] != meta['native_text_sha256']
        code, result, state_after = invoke(mutant, valid, bytes(9024), state)
        assert code == 0 and get(result, 8) == 0 and state_after == state
        assert (get(result, 56), result[4928:]) != (wanted, expected)
        controls.append({'control': name, 'rejected_by_independent_stack_model': True, **mutation})
    report = {'status': 'PASS', 'compiler': identity, 'objects': [meta, close_meta, old_meta],
              'parent_source_fixture': PARENT_SOURCE, 'parent_source_sha256': PARENT_SHA256,
              'source_sha256': sha(source.read_bytes()), 'cases': cases,
              'admission_checks': len(cases) + 1, 'captured_stack_mutations_rejected': changed_words,
              'stale_input_strings_rejected': stale_inputs,
              'equivalent_input_plans_accepted': len(equivalent_inputs),
              'readonly_request_and_state_checks': 3, 'legacy_complete_plan_matches': legacy_matches,
              'controls': controls, 'full_linux_acceptance': 'HOLD'}
    (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k not in ('compiler', 'objects', 'cases', 'controls')}))


if __name__ == '__main__':
    main(*sys.argv[1:])
