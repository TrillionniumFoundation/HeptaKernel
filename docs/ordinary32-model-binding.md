# Binding the preserved ordinary32 Python models

`tools/bind_ordinary32_models.py` is the source implementation of the eight-role
model interface consumed by the unchanged preserved-case emitter. It uses the
frozen 22-source closure in
`validation/ordinary32-model-source-closure-8180/dependency-plan.json`.

**This source packet does not record a Python binding or model run.** A later
successful binding would establish `MODELS_BOUND_DATA_ONLY`; model expectations
would still need their own finite, once-only controller and complete stream
receipt. Native gate, bridge, guest and Linux acceptance remain open.

## Public interface

The owner should retain the manager before entering it so that an entry or
exit failure can still be recorded:

```python
owner = bind_models(repo)
with owner as binding:
    models = binding.models
    # The separate owner decides whether and how to emit model data.
    before_exit = binding.verify_inputs()
final_binding_receipt = owner.receipt
```

Calling `bind_models(repo)` constructs the context manager without reading a
project source. Importing the binder imports standard-library modules and
defines its interface; it does not read project files, register a model
namespace or invoke models.

The context manager accepts one entry. It requires Linux CPython 3.11, 3.12 or
3.13, isolated mode, no site initialization, no bytecode writing, and assertions
enabled: `-I -S -B`, without optimization. The finite controller must also pin
the actual interpreter and retain its terminal result and complete stderr.
These source requirements are not evidence that any interpreter version has
executed this new binder successfully.

`binding.models` returns a fresh ordinary `dict`, matching the existing
emitter's exact-type requirement. `host`, `raw` and `model_api` provide only
their listed attributes. `sequence` and the four qualifier roles are the
original selected function objects. The property is available only while the
context is active.

`binding.receipt` returns a JSON deep copy and remains available after context
exit, including failure and cleanup details. Its schema is
`heptakernel.ordinary32-model-binding.v1`. Successful binding has status
`MODELS_BOUND_DATA_ONLY`; the lifecycle separately progresses through
`NEW`, `BINDING`, `ACTIVE` and `CLOSED`.

`binding.verify_inputs()` rereads all 24 complete input files: the plan, the
binder itself and the 22 model sources. It verifies bytes, hashes, modes and
file custody, and checks that the registered private modules still have their
original identities. The return schema is
`heptakernel.ordinary32-model-input-readback.v1`, with status
`INPUTS_UNCHANGED` only after those reads succeed. Its complete input rows and
aggregate digest are available to the controller; the binding receipt retains
a compact summary of each readback.

## Fixed full sources before extraction

The plan is fixed by all of its identities: 44,032 bytes, Git blob
`33c31f571b0441bc07d076f86946f44c9e68e240`, SHA256
`f2c382700ce62c9b4a754cc8bfb90231e145cadf978796f0b8570eae1f66b58c`.
It fixes 22 complete original files totaling 349,033 bytes, 63 top-level
functions, nine classes, 43 complete assignment groups, 42 dependency edges
and 76 referenced dependency attributes.

Every original source must match its complete byte count, SHA256 and Git blob
identity before any selected declaration is executed. Reads require canonical
regular single-link mode-0644 files, no symlinks, bounded whole reads, stable
descriptor/path metadata and EOF. All 22 files are checked first. The binder
does not select whatever similarly named functions happen to be present in a
checkout.

The binder itself is also read and included in custody checks. Its initial
identity is recorded rather than self-referentially embedded; the owning
controller must pin that complete source before importing it. The public
source packet supplies the identity for this purpose.

The plan's original snapshot is provenance. A later checkout may have a
different commit as long as every fixed input file retains its specified
complete identity. No old project module is imported to obtain a symbol.

## Original declarations, independent namespaces

The binder parses each complete source and selects only direct top-level
`FunctionDef`, `ClassDef` and `Assign` nodes named in the plan. Each selector
must match exactly once. Assignment target tuples stay intact, including
siblings that a particular consumer may not use. Source order, bodies,
annotations, defaults, class decorators and superclass names are retained.

The selected AST nodes are passed unchanged to the compiler. Source-segment
identities and AST digests are recorded for every selected declaration.
Imports, global/nonlocal declarations, asynchronous contexts and forbidden
reflective or native capabilities are rejected in selected nodes. Definition
headers and class bodies receive separate checks so that extracting a function
does not quietly evaluate an unreviewed decorator or default expression.

All ordinary definition-time expressions are constrained to data. The one
`DIRTY` generator assignment is matched to its exact original expression and
its original 4,096-byte `PAGE` bound. `SEEDS` retains its complete original
keyword dictionary. The original `Case` keeps exactly
`@dataclass(frozen=True)`.

The original presence or absence of future annotations is checked in the
complete source. That semantic is supplied explicitly through the compiler
flag, without executing a future import in the selected unit.
`compile(..., dont_inherit=True, optimize=0)` prevents the binder's own future
flags and optimization from changing a model. A separate symbol-table pass
checks every referenced global against selected declarations, explicit
dependencies and the limited standard-library and builtin surface.
`ast.unparse` is used only to construct that symbol-table analysis input; the
compiled model unit uses the original AST nodes.

These choices follow Python's documented
[AST compilation interface](https://docs.python.org/3.12/library/ast.html),
[compiler flags](https://docs.python.org/3.12/library/functions.html#compile)
and [symbol-table scope analysis](https://docs.python.org/3.12/library/symtable.html).
They describe the implementation contract, not a completed runtime check.

Each source role receives a fresh private `ModuleType` with an actual entry in
`sys.modules`. None uses an original project module name. The original
`__file__` is its verified canonical complete source path. This preserves the
module context used by the original
[CPython dataclass implementation](https://github.com/python/cpython/blob/3.12/Lib/dataclasses.py),
while keeping model namespaces distinct. The complete fetched implementation
identity is retained in primary-source-bindings.json; no implementation text
is copied into the binder.

Dependencies are injected in the plan's topological order. Attribute bindings
refer to already constructed original declarations; module-like bindings are
restricted attribute facades. In particular, `host.Model` is the seek model,
whereas the dispatcher model inherits the otrunc model. They are not merged
into one convenient class.

After declaration evaluation, the binder checks function/module ownership,
class base identities, the class cells used by zero-argument `super()`, and
the frozen dataclass's exact field order and string annotations. It inspects
these structures without constructing a model instance or invoking a model
method, case generator, qualifier or expectation function.

## Two explicit adapters

The closure's only ctypes use is `C.c_int64(x).value` in the original
`signed` function. The binder supplies a plain scalar holder: obtain the
integer index, mask to 64 bits, and subtract 2**64 when the sign bit is
set. It imports no ctypes and exposes no pointer, library or native-call
facility. This closure needs no `c_uint64` adapter. The function containing
the original expression remains unchanged.

The original `_oracle_binding` function also remains unchanged. Its
`Path(component.__file__).resolve().read_bytes()` expression is connected to
one capability that accepts only the canonical path of the complete pinned
`tests/test_x86_vfs_newfstatat.py`. It returns the immutable full source
snapshot already verified by the binder.

That snapshot is the original 41,429-byte source with SHA256
`93bcc78bf639634df974cfcab967278a5d09c95c98371f9e5cf7c42290d9a545`.
A selected declaration fragment or generated module file cannot substitute for
it. The original hash assertion therefore still binds to the full component
source. Actual disk inputs are reread after binding, on explicit verification,
and before context cleanup.

## Custody, failures and limits

All selected AST and global-closure checks finish before the first model
declaration is evaluated. After binding, all complete files are reread before
the eight roles become available. A normal context exit rereads them again.

Cleanup removes only this binding's exact owned `sys.modules` entries. If an
entry was replaced or removed, custody fails; the binder does not delete
someone else's replacement. It records the first failure and preserves an
existing owner exception if verification or cleanup also fails. Its successful
cleanup status is `PRIVATE_MODULES_REMOVED`.

Cleanup cannot revoke Python function objects that a caller retained
elsewhere. The owner must not use escaped models after context exit. The
restricted capabilities here are a way to make the fixed source closure
explicit; this is not a sandbox for arbitrary hostile Python.

The qualifier functions accept caller-supplied callbacks. A model-only run
requires an owner that supplies the reviewed expectation recorder and pure
capture logic. Binding these functions alone neither establishes callback
side effects nor provides process, case-count, output-size or native-worker
limits. The separate stream controller owns those boundaries, including the
total wall clock and resource limits. This binder writes no output file and
never starts another process.

The unchanged emitter keeps its historical `MODELS_NOT_BOUND` source-draft
field. A later actual binder receipt is separate evidence; editing that old
field would not establish binding. A complete future result must retain the
binding receipt after cleanup, full input readback evidence, the stream
controller's result and successful terminal process evidence.

## Evidence in this source packet

The accompanying 131 source relations and 13 numeric adapter vectors were
evaluated as pure JavaScript data. They check complete source identities, the frozen
interface and selected source-level implementation relationships. They do not
parse or execute Python, instantiate the selected classes, run models or
qualify native results.

The dependency-plan packet separately records its source-text closure review.
The independent peer packet separately reviews this binder implementation.
All of these source records remain distinct from an eventual actual binding
and expected-stream run.
