#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python transport replay and deterministic boot-source checks."""
from __future__ import annotations
import argparse, ast, io, itertools, json, struct, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import directory_workspace327_fd_cpl3_guest_v1_transport as transport

# Exact CRLF wire replies from retained QEMU 10.0.13 r3 startup.
ACTUAL_QEMU10_GREETING = bytes.fromhex('7b22514d50223a207b2276657273696f6e223a207b2271656d75223a207b226d6963726f223a2031332c20226d696e6f72223a20302c20226d616a6f72223a2031307d2c20227061636b616765223a202244656269616e20313a31302e302e31332b64732d302b64656231337531227d2c20226361706162696c6974696573223a205b226f6f62225d7d7d0d0a')
ACTUAL_QEMU10_CAPABILITIES = bytes.fromhex('7b2272657475726e223a207b7d2c20226964223a20317d0d0a')
ACTUAL_QEMU10_STATUS = bytes.fromhex('7b2272657475726e223a207b22737461747573223a20227072656c61756e6368222c202272756e6e696e67223a2066616c73657d2c20226964223a20327d0d0a')

def refused(function):
    try:
        function()
    except (AssertionError, ValueError, IndexError, KeyError):
        return
    raise AssertionError('invalid pure-Python input was accepted')

def fixture(directory):
    run = directory / 'pc'
    run.mkdir()
    symbols = dict(pair=0x1000, images=0x200000, guest_return=0x100100,
        directory_capture_callback=0x100200, directory_callback_return=0x100300,
        directory_cpl3_stopped=0x100400, directory_stack_bottom=0x300000,
        directory_stack_top=0x340000)
    memory = bytearray(transport.MEMORY_BYTES)
    addresses = {}
    for task in (0, 1):
        for role in range(6):
            name = f'{task}-{role}'
            value = 0xc01000 + (task * 6 + role) * 4096
            struct.pack_into('<Q', memory, symbols['pair'] + (33024 if task else 16640) + 128 + role * 8, value)
            addresses[name] = value
    text = bytearray(0x1000)
    text[0x200:0x200+len(transport.CALLBACK_PREFIX)] = transport.CALLBACK_PREFIX
    text[0x300:0x303] = bytes.fromhex('4885c0')
    text[0x400:0x404] = transport.STOP_CODE
    launcher, image = directory / 'run-qemu', directory / 'guest32.elf'
    row = dict(machine='pc', argv=transport.canonical_argv(launcher, image, 'pc', run),
        phase_stop_reply='T05thread:01;', final_stop_reply='T05thread:01;',
        gdb_commands=['Z1,100100,1', 'c', 'z1,100100,1', 'Z1,100400,1', 'c', 'z1,100400,1'])

    def registers(phase):
        final = phase == 'final'
        rip = symbols['directory_cpl3_stopped'] if final else symbols['guest_return']
        frame = symbols['directory_stack_top'] - 160
        rsp = frame - 64 if final else 0x280000
        return ('CPU#0\n'
            f'RAX=0000000000000000 RSP={rsp:016x} R12={frame:016x}\n'
            f'RIP={rip:016x} RFL=00000046 CPL=0 II=0 A20=1 SMM=0 HLT=0\n'
            f'CS ={8 if final else 24:04x} 0000000000000000\nSS =0010 0000000000000000\n'
            f'CR0=80010011 CR2=0000000000620000 CR3={symbols["images"] + 28672:016x} CR4=00000020\n'
            f'EFER={0xd01 if final else 0xd00:016x}\n')

    for phase in ('initial', 'final'):
        path = run / (phase + '-physical.bin')
        path.write_bytes(memory)
        frames = {}
        for name in addresses:
            target = run / (phase + '-frame-' + name + '.bin')
            target.write_bytes(bytes(4096))
            frames[name] = dict(path=str(target), bytes=4096)
        row[phase] = dict(memory=dict(path=str(path), bytes=len(memory)), frames=frames, registers=registers(phase))

    values = []
    def add(kind, raw):
        values.append(dict(seq=len(values), kind=kind, raw_hex=raw.hex()))
    def mark(name):
        add('phase', name.encode())
    def wire(value):
        return (json.dumps(value) + '\n').encode()
    def event(name):
        value = dict(event=name, timestamp=dict(seconds=1, microseconds=2))
        if name == 'SHUTDOWN':
            value['data'] = dict(guest=False, reason='host-qmp-quit')
        return value
    identifier = 0
    def qmp(command, arguments, result, events=()):
        nonlocal identifier
        identifier += 1
        request = dict(execute=command, id=identifier)
        if arguments is not None:
            request['arguments'] = arguments
        add('qmp-tx', wire(request))
        for name in events:
            add('qmp-rx', wire(event(name)))
        response = wire(dict(id=identifier, **{'return': result}))
        if identifier in (1, 2):
            response = ACTUAL_QEMU10_CAPABILITIES if identifier == 1 else ACTUAL_QEMU10_STATUS
            assert transport.decode_json(response) == dict(id=identifier, **{'return': result})
        add('qmp-rx', response)
    def rsp(command, response):
        add('rsp-tx-packet', transport.packet(command))
        add('rsp-rx-ack', b'+')
        add('rsp-rx-packet', transport.packet(response))
        add('rsp-tx-ack', b'+')
    def capture(phase):
        qmp('query-status', None, dict(running=False, status='debug'), ('RESUME', 'STOP'))
        qmp('human-monitor-command', {'command-line': 'info registers'}, row[phase]['registers'])
        qmp('human-monitor-command',
            {'command-line': f'pmemsave 0 0x768000 "{run / (phase + "-physical.bin")}"'}, '')
        for name, address in addresses.items():
            qmp('human-monitor-command',
                {'command-line': f'pmemsave {address:#x} 0x1000 "{run / (phase + "-frame-" + name + ".bin")}"'}, '')

    mark('startup')
    add('qmp-rx', ACTUAL_QEMU10_GREETING)
    qmp('qmp_capabilities', None, {})
    qmp('query-status', None, dict(running=False, status='prelaunch'))
    mark('original-run')
    rsp('Z1,100100,1', 'OK')
    rsp('c', 'T05thread:01;')
    mark('initial-snapshot')
    capture('initial')
    mark('directory-run')
    rsp('z1,100100,1', 'OK')
    rsp('Z1,100400,1', 'OK')
    rsp('c', 'T05thread:01;')
    rsp('z1,100400,1', 'OK')
    mark('final-snapshot')
    capture('final')
    mark('quit')
    qmp('quit', None, {}, ('SHUTDOWN',))
    add('qmp-eof', b'')
    add('rsp-eof', b'')
    context = dict(symbols=symbols, text_address=0x100000, text_bytes=bytes(text),
        launcher=launcher, image=image, output=directory)
    return row, transport.encoded(values), context

def checks(repository_root, support_source):
    results = []
    with tempfile.TemporaryDirectory(prefix='d3-') as name:
        directory = Path(name)
        row, raw, context = fixture(directory)
        proof = transport.validate(row, raw, **context)
        assert proof['qmp_commands'] == 33 and len(proof['gdb_commands']) == 6
        assert proof['registers']['final']['RIP'] == context['symbols']['directory_cpl3_stopped']
        results.append('complete-fixed-protocol')
        obsolete = transport.read_records(raw)
        for item in obsolete:
            if item['kind'] != 'qmp-rx':
                continue
            response = transport.decode_json(bytes.fromhex(item['raw_hex']))
            if response.get('id') == 2:
                response['return']['singlestep'] = False
                item['raw_hex'] = (json.dumps(response) + '\n').encode().hex()
                break
        else:
            raise AssertionError('startup status response absent')
        refused(lambda: transport.validate(row, transport.encoded(obsolete), **context))
        results.append('obsolete-qmp-status-member')
        controls = transport.mutation_controls(row, raw, **context)
        assert len(controls) == 13 and all(r['semantic_replay'] and not r['outer_hash_gate_used'] for r in controls)
        results.extend(r['name'] for r in controls)
        refused(lambda: transport.validate(row, raw + raw.splitlines(keepends=True)[-1], **context))
        refused(lambda: transport.read_records(raw[:-1]))
        changed = dict(context, text_bytes=bytes(len(context['text_bytes'])))
        refused(lambda: transport.validate(row, raw, **changed))
        results.extend(('trailing-record', 'truncated-record', 'linked-assembly-contract'))
        live = directory / 'live.jsonl'
        recorder = transport.Recorder(live)
        greeting = {'QMP': dict(version=dict(qemu=dict(major=10, minor=0, micro=13), package='test'), capabilities=[])}
        reader = io.BytesIO(ACTUAL_QEMU10_GREETING + ACTUAL_QEMU10_CAPABILITIES + ACTUAL_QEMU10_STATUS)
        writer = io.BytesIO()
        client = transport.QMP(reader, writer, recorder)
        assert client.command('qmp_capabilities') == {}
        assert client.command('query-status') == {'status': 'prelaunch', 'running': False}
        assert [json.loads(line) for line in writer.getvalue().splitlines()] == [
            {'execute': 'qmp_capabilities', 'id': 1}, {'execute': 'query-status', 'id': 2}]
        results.append('actual-qemu10-short-status-reply')
        client.finish()
        recorder.close()
        assert [r['kind'] for r in transport.read_records(live)] == ['qmp-rx', 'qmp-tx', 'qmp-rx', 'qmp-tx', 'qmp-rx', 'qmp-eof']
        results.append('actual-qmp-client-in-memory-peer')

        class Peer:
            def __init__(self):
                self.input = io.BytesIO(b'+' + transport.packet('OK'))
                self.sent = []
            def recv(self, count):
                return self.input.read(count)
            def sendall(self, value):
                self.sent.append(value)
        recorder = transport.Recorder(directory / 'rsp.jsonl')
        peer = Peer()
        client = transport.RSP.__new__(transport.RSP)
        client.socket, client.recorder, client.commands = peer, recorder, []
        assert client.command('Z1,100100,1') == 'OK'
        client.finish()
        recorder.close()
        assert peer.sent == [transport.packet('Z1,100100,1'), b'+']
        assert [r['kind'] for r in transport.read_records(directory / 'rsp.jsonl')] == [
            'rsp-tx-packet', 'rsp-rx-ack', 'rsp-rx-packet', 'rsp-tx-ack', 'rsp-eof']
        results.append('actual-rsp-client-in-memory-peer')

        source = ast.parse(Path(support_source).read_text())
        nodes = [node for node in source.body if isinstance(node, ast.FunctionDef) and node.name == 'boot_source']
        assert len(nodes) == 1
        namespace = dict(ROOT=Path(repository_root), json=json)
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(support_source), 'exec'), namespace)
        inputs = {'directory_image': directory/'input.ext2', 'directory_canonical': directory/'canonical.bin',
                  'directory_user0': directory/'user0.bin', 'directory_user1': directory/'user1.bin'}
        expected = namespace['boot_source'](inputs)
        for order in itertools.permutations(inputs):
            changed = {key: inputs[key] for key in order}
            assert namespace['boot_source'](changed) == expected
            saved = json.loads(json.dumps({key: str(path) for key, path in changed.items()}, sort_keys=True))
            assert namespace['boot_source']({key: Path(path) for key, path in saved.items()}) == expected
        refused(lambda: namespace['boot_source'](dict(inputs, unexpected=directory/'extra')))
        refused(lambda: namespace['boot_source']({key: value for key, value in inputs.items() if key != 'directory_user1'}))
        results.extend(('boot-all-24-orders', 'boot-json-roundtrip-all-24-orders', 'boot-extra-key', 'boot-missing-key'))

    driver_source = Path(support_source).with_name('test_directory_workspace327_fd_cpl3_guest_v1.py')
    tree = ast.parse(driver_source.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'same_json']
    assert len(nodes) == 1
    namespace = dict(transport=transport, json=json)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(driver_source), 'exec'), namespace)
    assert not namespace['same_json']({'v': True}, {'v': 1})
    assert not namespace['same_json']({'v': False}, {'v': 0})
    assert not namespace['same_json']({'v': 1}, {'v': 1.0})
    results.extend(('json-bool-int-values-distinct', 'json-int-float-values-distinct'))
    assert transport.json_value({1: (2, 3), 'x': {'a': (4,)}}) == {'1': [2, 3], 'x': {'a': [4]}}
    assert transport.json_value({'u64': (1 << 64) - 1})['u64'] == (1 << 64) - 1
    refused(lambda: transport.json_value({1: 'one', '1': 'other'}))
    refused(lambda: transport.json_value({False: 'boolean-key'}))
    refused(lambda: transport.json_value(float('nan')))
    refused(lambda: transport.decode_json(b'{"id":1,"id":2}\n'))
    results.extend(('json-tuple-and-int-key', 'json-full-u64', 'json-key-collision',
                    'json-bool-key', 'json-nonfinite', 'duplicate-wire-key'))
    return dict(schema='heptakernel.directory327-fd-cpl3-transport-python.v1',
        status='PASS', checks=results, checks_count=len(results), compiler_invocations=0,
        native_subject_calls=0, guest_executions=0, synthetic_protocol_only=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--support-source', type=Path,
        default=Path(__file__).with_name('directory_workspace327_fd_cpl3_guest_v1_support.py'))
    args = parser.parse_args()
    print(json.dumps(checks(args.repository_root, args.support_source), sort_keys=True))

if __name__ == '__main__':
    main()
