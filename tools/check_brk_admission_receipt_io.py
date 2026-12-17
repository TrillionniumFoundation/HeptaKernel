#!/usr/bin/env python3
"""Exercise only the revised receipt writer on isolated ordinary files.

The model driver, HIA parser, source model and native code are not imported or
executed. Two exact AST definitions are selected from the verified driver.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json

DRIVER_SHA = 'd75c390a538b4097dc546a48bfab6a2e34ca2756eff2ddc26d8161839087001e'


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def require(ok, label):
    if not ok:
        raise ValueError(label)


class FileProxy:
    def __init__(self, raw_file, mode):
        self.raw_file, self.mode = raw_file, mode

    def __enter__(self):
        self.raw_file.__enter__()
        return self

    def write(self, raw):
        if self.mode == 'write-partial':
            self.raw_file.write(raw[:len(raw) // 2])
            raise OSError('injected partial-write failure')
        return self.raw_file.write(raw)

    def __exit__(self, typ, value, traceback):
        result = self.raw_file.__exit__(typ, value, traceback)
        if self.mode == 'close':
            raise OSError('injected close failure')
        return result


class PathProxy:
    def __init__(self, path, mode):
        self.path, self.mode, self.unlinks = path, mode, 0

    def open(self, mode):
        require(mode == 'xb', 'exclusive receipt creation')
        if self.mode == 'open-before-create':
            raise OSError('injected pre-create failure')
        return FileProxy(self.path.open(mode), self.mode)

    def chmod(self, mode):
        self.path.chmod(mode)
        if self.mode == 'chmod':
            raise OSError('injected chmod failure')

    def read_bytes(self):
        if self.mode == 'read':
            raise OSError('injected read failure')
        raw = self.path.read_bytes()
        return raw + b'!' if self.mode == 'compare' else raw

    def unlink(self, missing_ok):
        self.unlinks += 1
        return self.path.unlink(missing_ok=missing_ok)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    own = Path(__file__).read_bytes()
    driver = args.driver.read_bytes()
    require(hashlib.sha256(driver).hexdigest() == DRIVER_SHA, 'exact revised driver')
    tree = ast.parse(driver, filename=str(args.driver))
    names = ('need', 'write_verified_receipt')
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    require(tuple(node.name for node in selected) == names, 'exact two-definition closure')
    subset = ast.Module(body=selected, type_ignores=[])
    selected_dump = ast.dump(subset, include_attributes=False).encode()
    namespace = {'__builtins__': __builtins__}
    exec(compile(subset, str(args.driver) + ':receipt-only', 'exec'), namespace)
    write_receipt = namespace['write_verified_receipt']
    main_node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    containing_tries = [node for node in ast.walk(main_node) if isinstance(node, ast.Try)
                        and any(isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                                and child.func.id == 'write_verified_receipt'
                                for stmt in node.body for child in ast.walk(stmt))]
    require(len(containing_tries) == 1, 'PASS receipt call remains in one guarded body')
    require(any(isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                and child.func.id == 'write_verified_receipt'
                for handler in containing_tries[0].handlers for child in ast.walk(handler)),
            'FAILED receipt also uses protected exact-byte writer')
    args.output.mkdir(parents=True, exist_ok=False)
    cases = []
    modes = ('success', 'open-before-create', 'write-partial', 'close', 'chmod', 'read', 'compare', 'existing')
    for status in ('PASS', 'FAILED'):
        raw = (json.dumps({'status': status, 'u64': (1 << 64) - 1}, sort_keys=True) + '\n').encode()
        for mode in modes:
            path = args.output / (status.lower() + '-' + mode + '.json')
            prior = b'owned-by-someone-else\n'
            if mode == 'existing':
                with path.open('xb') as stream:
                    stream.write(prior)
            proxy = PathProxy(path, mode)
            caught = None
            try:
                write_receipt(proxy, raw)
            except BaseException as error:
                caught = type(error).__name__
            if mode == 'success':
                require(caught is None and path.read_bytes() == raw and proxy.unlinks == 0, 'verified success bytes')
            elif mode == 'existing':
                require(caught == 'FileExistsError' and path.read_bytes() == prior and proxy.unlinks == 0,
                        'pre-existing file is not deleted or replaced')
            elif mode == 'open-before-create':
                require(caught == 'OSError' and not path.exists() and proxy.unlinks == 0, 'no file owned before creation')
            else:
                require(caught == ('ValueError' if mode == 'compare' else 'OSError')
                        and not path.exists() and proxy.unlinks == 1, 'unverified owned receipt removed')
            cases.append({'receipt_status': status, 'fault': mode, 'caught': caught,
                          'unlink_calls': proxy.unlinks, 'exists_after': path.exists(),
                          'retained_identity': identity(path.read_bytes()) if path.exists() else None,
                          'expected_outcome_matched': True})
    require(args.driver.read_bytes() == driver and Path(__file__).read_bytes() == own, 'exact source rereads')
    report = {'schema': 'heptakernel.brk-admission-receipt-io-controls.v1', 'status': 'PASS',
              'driver': identity(driver), 'check_source': identity(own),
              'selected_definition_names': list(names), 'selected_AST_sha256': hashlib.sha256(selected_dump).hexdigest(),
              'same_verified_bytes_selected': True, 'PASS_and_FAILED_writes_guarded': True,
              'cases': cases, 'case_count': len(cases), 'source_rereads': True,
              'HIA_source_model_calls': 0, 'driver_main_calls': 0, 'core_imports': 0,
              'compiler_calls': 0, 'linker_calls': 0, 'subject_calls': 0,
              'scope': 'Isolated ordinary receipt I/O only; no reattribution or rerun of the 739 original source-model calls.'}
    report_raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    write_receipt(args.output / 'report.json', report_raw)
    print(json.dumps({'status': 'PASS', 'case_count': len(cases), 'report': identity(report_raw),
                      'HIA_source_model_calls': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
