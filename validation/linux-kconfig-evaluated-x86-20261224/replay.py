#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline verification of the saved bounded Linux Kconfig result bytes.

This does not rerun Linux or restore external source bytes; the actual
entrypoint is tools/linux_kconfig_evaluated.py with the fixed source checkout.
"""
import hashlib
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import linux_kconfig_evaluated as gate

HERE = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def replay():
    manifest = json.loads((HERE / 'member-sha256.json').read_bytes())
    archive = HERE / 'evidence.tar.xz'
    require(gate.digest(archive.read_bytes()) == manifest['archive_sha256'], 'archive digest')
    with tarfile.open(archive, 'r:xz') as f:
        members = f.getmembers()
        require(all(m.isfile() for m in members), 'nonregular member')
        require(len(members) == len({m.name for m in members}) == len(manifest['members']), 'member count')
        data = {m.name: f.extractfile(m).read() for m in members}
    require(set(data) == set(manifest['members']), 'member set')
    for name, raw in data.items():
        require(gate.digest(raw) == manifest['members'][name], 'member hash ' + name)
    source = json.loads(data['materialized-source.json'])
    require(len(source['rows']) == source['materialized_leaves'] == 4453, 'source materialization count')
    require(source['kconfig_candidates'] == 1942, 'Kconfig path count')
    require(gate.digest(gate.json_bytes(source['rows'])) == source['materialized_sha256'], 'source digest')
    index = {row['path']: row['oid'] for row in source['rows']}
    require(len(index) == len(source['rows']), 'duplicate source rows')
    total = 0
    for arch in gate.ARCHES:
        report = json.loads(data[arch + '/report.json'])
        require(report['linux_commit'] == gate.COMMIT and report['linux_root_tree'] == gate.TREE, 'source pin')
        require(report['source_materialized_sha256'] == source['materialized_sha256'], 'source report binding')
        require(report['status'] == 'PARTIAL_EVALUATED_BOUND_X86_KBUILD_PROFILES', 'scope')
        require(not report['inventory_complete'] and not report['full_rewrite_complete'], 'scope cannot close')
        require(report['requested_arch_profiles'] == [arch], 'arch profile')
        require(report['upstream_testconfig']['passed'] == report['upstream_testconfig']['collected'] == 21, 'original oracle')
        require([r['profile'] for r in report['results']] == list(gate.PROFILES), 'profile roster')
        for r in report['results']:
            base = arch + '/' + r['profile'] + '/'
            dot = data[base + 'initial/config']; auto = data[base + 'initial/auto.conf']
            cmd = data[base + 'initial/auto.conf.cmd.normalized']
            for name, raw, key in [('config', dot, 'config_sha256'), ('auto.conf', auto, 'auto_conf_sha256')]:
                want = gate.digest(raw)
                require(want == r[key], 'initial hash ' + name)
                require(raw == data[base + 'cold/' + name], 'cold raw equality ' + name)
                require(want == r['cold_' + key], 'cold hash ' + name)
            require(cmd == data[base + 'cold/auto.conf.cmd.normalized'], 'cold normalized dep file equality')
            require(b'ifneq "$(srctree)" "<LINUX>"' in cmd.splitlines(), 'srctree redaction marker')
            require(r['dependency_cmd_sha256'] == r['cold_dependency_cmd_sha256'], 'recorded raw dep equality')
            require(gate.digest(cmd) == manifest['members'][base + 'initial/auto.conf.cmd.normalized'], 'normalized dep digest')
            resolved = gate.parse_dotconfig(dot)
            actual = gate.parse_autoconf(auto)
            require({k: v for k, v in resolved.items() if v is not None} == actual, 'symbol map')
            require(gate.digest(gate.json_bytes(resolved)) == r['resolved_map_sha256'], 'resolved map hash')
            deps = gate.parsed_dependencies(cmd)
            bound = [{'path': p, 'oid': index[p]} for p in deps]
            require(gate.digest(gate.json_bytes(bound)) == r['dependencies_sha256'], 'dep path binding')
            require(gate.json_bytes(bound) == data[base + 'evaluated-dependencies.json'], 'dep rows')
            require(gate.json_bytes(resolved) == data[base + 'resolved-map.json'], 'symbol rows')
            require(len(deps) == r['counts']['parsed_include_files'] == 1715, 'dep count')
            require(len(resolved) == r['counts']['serialized_symbols'], 'serialized symbol count')
            require(len(actual) == r['counts']['active_assignments'], 'active assignment count')
            require(sum(v is None for v in resolved.values()) == r['counts']['explicit_unset'], 'unset count')
            require(sum(v == 'y' for v in actual.values()) == r['counts']['y'], 'y count')
            require(sum(v == 'm' for v in actual.values()) == r['counts']['m'], 'm count')
            require((resolved.get('CONFIG_64BIT') == 'y') == (arch == 'x86_64'), '64BIT')
            require(f'ifneq "$(ARCH)" "{arch}"' in cmd.decode().splitlines(), 'arch binding')
            total += 1
    require(total == 6, 'profile count')
    print(json.dumps({'status': 'PASS_OFFLINE_SAVED_BOUNDED_PROFILE_BYTES', 'profiles': total,
                      'members': len(data), 'full_rewrite_complete': False}))


if __name__ == '__main__':
    replay()
