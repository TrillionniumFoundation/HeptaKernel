"""Exercise consumer layer selection with synthetic saved-report readers.

The four run() consumers stop at the first owner read after selecting their
target. Synthetic image-binding returns also exercise inventory accounting;
real image qualification and receipt authentication are outside this suite.
"""
from __future__ import annotations

from contextlib import ExitStack
import copy
from dataclasses import dataclass
import importlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime layer traversal tests require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]

LAYERS = {
    101: ('callback_dispatch', 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'),
    100: ('loader_alias_start', 'heptakernel.disk-init-loader-alias-start-runtime-native-build.v1'),
    99: ('timer_activate', 'heptakernel.disk-init-timer-activate-runtime-native-build.v1'),
    98: ('syscall_start', 'heptakernel.disk-init-syscall-start-runtime-native-build.v1'),
    97: ('import_prepare', 'heptakernel.disk-init-import-prepare-runtime-native-build.v1'),
    96: ('device_prepare', 'heptakernel.disk-init-device-prepare-runtime-native-build.v1'),
    95: ('descriptor_start', 'heptakernel.disk-init-descriptor-start-runtime-native-build.v1'),
    94: ('paging_activate', 'heptakernel.disk-init-paging-activate-runtime-native-build.v1'),
    93: ('activation_start', 'heptakernel.disk-init-activation-start-runtime-native-build.v1'),
    92: ('stop_start', 'heptakernel.disk-init-stop-start-runtime-native-build.v1'),
    91: ('callback_finish', 'heptakernel.disk-init-callback-finish-runtime-native-build.v1'),
    90: ('callback_observe', 'heptakernel.disk-init-callback-observe-runtime-native-build.v1'),
    89: ('exit_publish', 'heptakernel.disk-init-exit-publish-runtime-native-build.v1'),
    88: ('fault_publish', 'heptakernel.disk-init-fault-publish-runtime-native-build.v1'),
}
UNKNOWN_SCHEMA = 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v2'


@dataclass(frozen=True)
class Consumer:
    name: str
    target: int
    selector: str | None
    starts: tuple[int, ...]


CONSUMERS = (
    Consumer('activation_start', 93, 'activation_start_layer', (101, 100, 99, 98)),
    Consumer('callback_finish', 91, 'callback_finish_layer', (101, 100, 99, 98)),
    Consumer('callback_observe', 90, 'callback_observe_layer', (101, 100, 99, 98)),
    Consumer('descriptor_start', 95, 'descriptor_start_layer', (101, 100, 99, 98)),
    Consumer('device_prepare', 96, 'device_prepare_layer', (101, 100, 99, 98)),
    Consumer('exit_publish', 89, 'exit_publish_layer', (101, 100, 99, 98)),
    Consumer('fault_publish', 88, 'fault_publish_layer', (101, 100, 99, 98)),
    Consumer('paging_activate', 94, 'paging_activate_layer', (101, 100, 99, 98)),
    Consumer('stop_start', 92, 'stop_start_layer', (101, 100, 99, 98)),
    Consumer('import_prepare', 97, None, (101, 100)),
    Consumer('syscall_start', 98, None, (101, 100)),
    Consumer('timer_activate', 99, None, (101, 100)),
    Consumer('loader_alias_start', 100, None, (101, 100)),
)
REJECTIONS = (
    ('unknown_runtime101_schema', 101, ()),
    ('wrong_runtime101_count', 101, ()),
    ('wrong_preserved_runtime100_count', 101, (101,)),
    ('skipped_runtime100', 101, (101,)),
    ('wrong_legacy_runtime100_count', 100, ()),
)


class ReaderContractError(RuntimeError):
    pass


class LayerSelected(Exception):
    def __init__(self, layer):
        super().__init__('target layer selected before image qualification')
        self.layer = layer


class RuntimeLayerTraversalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owners = {
            count: importlib.import_module(f'disk_init_{name}_runtime_build_support')
            for count, (name, schema) in LAYERS.items()
        }
        cls.consumers = {
            spec.name: importlib.import_module(f'test_disk_init_{spec.name}_runtime_binding')
            for spec in CONSUMERS
        }
        for count, (name, schema) in LAYERS.items():
            if cls.owners[count].SCHEMA != schema:
                raise RuntimeError(('owner schema changed', name, count))
        for spec in CONSUMERS:
            if cls.consumers[spec.name].owner is not cls.owners[spec.target]:
                raise RuntimeError(('consumer owner changed', spec.name, spec.target))

    def setUp(self):
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(mock.patch(
            'subprocess.Popen', side_effect=ReaderContractError('native processes are outside this test')))

    def prepare(self, spec, start, rejection=None):
        self.spec, self.start = spec, start
        self.consumer = self.consumers[spec.name]
        self.reports = {
            count: dict(schema=schema, linked_object_count=count, status='COMPILED')
            for count, (name, schema) in LAYERS.items()
        }
        self.reports[97]['import_prepare'] = {}
        self.saved = {count: self.reports[count - 1] for count in range(101, 88, -1)}
        if rejection == 'unknown_runtime101_schema':
            self.reports[101]['schema'] = UNKNOWN_SCHEMA
        elif rejection == 'wrong_runtime101_count':
            self.reports[101]['linked_object_count'] = 100
        elif rejection == 'wrong_preserved_runtime100_count':
            self.reports[100]['linked_object_count'] = 99
        elif rejection == 'skipped_runtime100':
            self.saved[101] = self.reports[99]
        elif rejection == 'wrong_legacy_runtime100_count':
            self.reports[100]['linked_object_count'] = 99
        elif rejection is not None:
            raise ValueError(rejection)
        self.before = copy.deepcopy(self.reports)
        self.receipt_reads, self.checkpoints = [], []
        self.readers = {
            count: self.patches.enter_context(mock.patch.object(
                owner, 'read_preserved_runtime', autospec=True, side_effect=self.reader(count)))
            for count, owner in self.owners.items()
        }
        self.verifier = self.patches.enter_context(mock.patch.object(
            self.consumer.runtime, 'verify_runtime', autospec=True,
            return_value=dict(native=self.reports[start], native_linked_object_count=start)))

    def reader(self, count):
        def read(current):
            if current is not self.reports[count]:
                raise ReaderContractError(('reader received a copied or incorrect layer', count))
            if (current['schema'], current['linked_object_count']) != (LAYERS[count][1], count):
                raise ReaderContractError(('consumer did not check reader input', count))
            if self.spec.selector is None and count == self.spec.target:
                self.checkpoints.append(current)
                raise LayerSelected(current)
            if count not in range(self.start, self.spec.target, -1):
                raise ReaderContractError(('reader outside requested traversal', count))
            self.receipt_reads.append(count)
            return self.saved[count]
        return read

    def invoke(self):
        if self.spec.selector is not None:
            return getattr(self.consumer, self.spec.selector)(self.reports[self.start])
        with tempfile.TemporaryDirectory(prefix='hepta-layer-traversal-') as directory:
            self.report_path = Path(directory) / 'runtime.json'
            self.report_path.write_text('{}\n')
            try:
                self.consumer.run(self.report_path, Path(directory) / 'controls')
            except LayerSelected as selected:
                return selected.layer
        raise ReaderContractError('run returned without reaching its target layer checkpoint')

    def check_reads(self, expected, *, selected):
        self.assertEqual(self.receipt_reads, list(expected))
        checkpoint = selected and self.spec.selector is None
        self.assertEqual(self.checkpoints, [self.reports[self.spec.target]] if checkpoint else [])
        for count, reader in self.readers.items():
            if count in expected or (checkpoint and count == self.spec.target):
                reader.assert_called_once_with(self.reports[count])
            else:
                reader.assert_not_called()
        if self.spec.selector is None:
            self.verifier.assert_called_once_with(self.report_path.resolve())
        else:
            self.verifier.assert_not_called()
        self.assertEqual(self.reports, self.before)


def accepted_case(spec, start):
    def test(self):
        self.prepare(spec, start)
        selected = self.invoke()
        self.assertIs(selected, self.reports[spec.target])
        self.assertEqual(selected['schema'], LAYERS[spec.target][1])
        self.assertEqual(selected['linked_object_count'], spec.target)
        self.check_reads(tuple(range(start, spec.target, -1)), selected=True)
    return test


def rejected_case(spec, name, start, expected_reads):
    def test(self):
        self.prepare(spec, start, name)
        expected_error = (KeyError if name == 'unknown_runtime101_schema' and spec.selector is None
                          else AssertionError)
        with self.assertRaises(expected_error) as rejected:
            self.invoke()
        self.assertIs(type(rejected.exception), expected_error)
        if expected_error is KeyError:
            self.assertEqual(rejected.exception.args, (UNKNOWN_SCHEMA,))
        self.check_reads(expected_reads, selected=False)
    return test


valid_cases = invalid_cases = 0
for consumer in CONSUMERS:
    for start in consumer.starts:
        setattr(RuntimeLayerTraversalTests, f'test_accept_{consumer.name}_runtime{start}',
                accepted_case(consumer, start))
        valid_cases += 1
    for name, start, expected_reads in REJECTIONS:
        setattr(RuntimeLayerTraversalTests, f'test_reject_{consumer.name}_{name}',
                rejected_case(consumer, name, start, expected_reads))
        invalid_cases += 1
if (len(CONSUMERS), valid_cases, invalid_cases) != (13, 44, 65):
    raise RuntimeError('runtime layer traversal case matrix changed')


class ImportPrepareImageAccountingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.consumer = importlib.import_module('test_disk_init_import_prepare_runtime_binding')

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        directory = Path(self.temporary.name)
        self.paths = [directory / 'guest.elf', directory / 'guest32.elf']
        for path, content in zip(self.paths, (b'synthetic-64', b'synthetic-32'), strict=True):
            path.write_bytes(content)

    def aggregate(self, count):
        return dict(object_inventory_count=count, contributing_objects=3, metadata_bytes=2656,
                    metadata_records=8, external_call_sites=5, metadata_sha256='1' * 64)

    def check_images(self, count, aggregates=None, images=None, bindings=None):
        inputs = dict(object_paths=[f'object-{index}' for index in range(count)])
        original = copy.deepcopy(inputs)
        layer = dict(schema='synthetic-import-prepare-layer')
        images = images if images is not None else [dict(bits=64), dict(bits=32)]
        bindings = bindings if bindings is not None else [dict(relocations=[]), dict(relocations=[])]
        aggregates = aggregates if aggregates is not None else [self.aggregate(count), self.aggregate(count)]
        with ExitStack() as patches:
            patches.enter_context(mock.patch(
                'subprocess.Popen', side_effect=ReaderContractError('native processes are outside this test')))
            decode = patches.enter_context(mock.patch.object(self.consumer.runtime, 'elf', side_effect=images))
            text_binding = patches.enter_context(mock.patch.object(
                self.consumer.owner, 'import_prepare_text_binding', side_effect=bindings))
            bind = patches.enter_context(mock.patch.object(
                self.consumer.bootcall, 'bind_image', side_effect=aggregates))
            patches.enter_context(mock.patch.object(
                self.consumer.owner, 'identity', side_effect=lambda path: dict(path=str(path))))
            result = self.consumer.image_consistency(layer, self.paths, inputs)
        self.assertEqual(inputs, original)
        self.assertEqual(decode.call_args_list, [mock.call(b'synthetic-64'), mock.call(b'synthetic-32')])
        self.assertEqual(text_binding.call_args_list, [mock.call(layer, image) for image in images])
        self.assertEqual(bind.call_args_list, [mock.call(inputs, image) for image in images])
        return result

    def test_legacy_runtime100_inventory_is_accepted(self):
        binding, aggregate, checks = self.check_images(100)
        self.assertEqual(binding, dict(relocations=[]))
        self.assertEqual(aggregate, self.aggregate(100))
        self.assertEqual([row['bits'] for row in checks], [64, 32])
        self.assertTrue(all(row['executed'] is False for row in checks))

    def test_callback_dispatch_runtime101_inventory_is_accepted(self):
        binding, aggregate, checks = self.check_images(101)
        self.assertEqual(binding, dict(relocations=[]))
        self.assertEqual(aggregate, self.aggregate(101))
        self.assertEqual([row['bits'] for row in checks], [64, 32])
        self.assertTrue(all(row['complete_added_text_bound'] and row['complete_metadata_bound']
                            for row in checks))

    def test_stale_aggregate_inventory_is_rejected(self):
        for runtime_count, aggregate_count in ((101, 100), (100, 101)):
            with self.subTest(runtime_count=runtime_count, aggregate_count=aggregate_count):
                with self.assertRaises(AssertionError):
                    self.check_images(runtime_count, aggregates=[self.aggregate(aggregate_count)] * 2)

    def test_unchanged_bootcall_dimensions_are_required(self):
        for field, value in (('contributing_objects', 4), ('metadata_bytes', 2976),
                             ('metadata_records', 9), ('external_call_sites', 6)):
            with self.subTest(field=field):
                changed = self.aggregate(101)
                changed[field] = value
                with self.assertRaises(AssertionError):
                    self.check_images(101, aggregates=[changed, changed])

    def test_complete_aggregate_must_agree_across_images(self):
        changed = self.aggregate(101)
        changed['metadata_sha256'] = '2' * 64
        with self.assertRaises(AssertionError):
            self.check_images(101, aggregates=[self.aggregate(101), changed])

    def test_complete_native_text_must_agree_across_images(self):
        with self.assertRaises(AssertionError):
            self.check_images(101, bindings=[dict(relocations=[], sha256='1' * 64),
                                            dict(relocations=[], sha256='2' * 64)])

    def test_unexpected_native_relocations_are_rejected(self):
        with self.assertRaises(AssertionError):
            self.check_images(101, bindings=[dict(relocations=[dict(offset=8)]), dict(relocations=[])])

    def test_both_elf_classes_in_order_are_required(self):
        for bitness in ((64, 64), (32, 64), (32, 32)):
            with self.subTest(bitness=bitness):
                with self.assertRaises(AssertionError):
                    self.check_images(101, images=[dict(bits=value) for value in bitness])


if __name__ == '__main__':
    unittest.main()
