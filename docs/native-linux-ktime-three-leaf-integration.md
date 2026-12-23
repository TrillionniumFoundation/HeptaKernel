# Three supplied-value ktime leaves: ordinary integration

This increment adds ktime_set, ktime_add_safe and ktime_delta to the shared
ordinary native registry and corpus selection. It changes no HIA source, ABI,
compiler lock, instruction decoder, gate, link policy, stack policy, Make target
or workflow. It supplies an implementation candidate and pure source controls;
it does not claim compilation, static admission or native execution of these
three components.

## Exact ancestry

The native parent is order integration blob
26a58af95cad7a023decd2f4ce6b56df8dc6f148. Root's pair candidate
aabd6da5abd05410bdef1daca0632a52924ff2fa adds set and add_safe in five literal
edits. The delta layer adds five more. Removing delta first restores the
complete pair candidate; removing pair restores the complete order file.
All pre-existing native functions are byte-identical except source_paths,
whose only changes are the two explicit data-reader calls before its AST walk.

The static helper remains the entire original blob
8ee2dcae191015a71a8301a4559e853da09a16a6. Its existing ordinary u64 branch is
sufficient. No bool-signature exception, effect policy, capacity, relocation
rule, static load boundary or stack limit is changed.

| Component | Parameter codes | Result | Effects | Exports / records | Metadata bytes |
| --- | --- | --- | --- | --- | --- |
| ktime_set | 1, 1 | 1 / raw u64 | 0 | 1 | 352 |
| ktime_add_safe | 1, 1 | 1 / raw u64 | 0 | 1 | 352 |
| ktime_delta | 1, 1 | 1 / raw u64 | 8 / trap | 2 | 672 |

Each future graph has one ordinary object and zero imports or relocations.
These are source-level contract expectations, not observed compiled records.
The original stack condition remains
3 * (complete_body_bound + 8) + 4096 <= 65536.

## Source data and corpus selection

Set uses the published linux_ktime_set_native_cases adapter. Add-safe already
has the ordinary entry/args/output_index interface in its original cases
module. Delta uses the published linux_ktime_delta_native_cases adapter.
Every argument and return remains a complete u64 word; output_index is None.
Negative signed ktime results remain data and are never interpreted as errno.
The loaded_exports implementation and its ctypes.c_uint64 return type remain
byte-identical to order integration.

The pair data reader binds four complete non-Linux author files for either set
or add-safe: the Disjoint lock, the original order HIA, and the complete signed
type and HIA generator data fixtures. Delta binds six: the Disjoint lock, the
original units HIA and ABI, and its three full data fixtures. The readers check
canonical relative locations, regular non-symlink files, bytes, SHA-256, Git
identity and mode. Their nonselected branches return an empty set before
opening files. No .py.txt ancestor is imported or executed.

The existing Linux-lock reader binds each full selected upstream file.
Set has twelve locked Linux files, add-safe eleven, and delta twelve.
Their union and the author inputs are explicitly included in the source-control
inventory. The controls parse author.PINS as literal JSON data, without running
the authors. Later native staging must measure the full compiler/helper/import
closure separately; the source-control input count is not that closure.

Delta's complete 3,314 original rows retain every identifier, category and raw
argument pair, including the 290 intentionally repeated stimuli. Each export
retains 1,657 rows. The adapter compares against the original independent
wrapped-subtraction/truncation-toward-zero model. Set and add-safe also use
their original independent models and exact original selected corpora.

## Controls and their limits

The 45 methods from control blob
bb6ecf302bc917815e31ea3e57bf1eded29bf360 remain byte-identical in
StaticAdmissionControls. Its setup first binds and reverses the current
combined native source to the exact order ancestor so the historical
assertions retain their original meaning. A complete copy of that parent is
retained only as read-only .py.txt data.

The separate ThreeLeafIntegrationControls class has eleven methods. It reads
the actual current native source and uses an explicit whitelist of complete
data-only functions from it. It checks the current registry/corpus dispatch,
all three current HIA and ABI bindings, their ordinary metadata expectations,
complete author/Linux pins, data-reader refusal boundaries, source-discovery
insertion, and the original model corpora through the unchanged scalar
observer. Models produce synthetic observations with zero calls or loads.
Wrong full-width returns, bool/float coercion, high-bit truncation, altered
arguments, nonexistent output roots and malformed scalar cases are rejected.
These checks do not execute the HIA text interpreter.

The source runner imports only the static helper, ordinary ELF header parser
and independent Python model/corpus modules. The shared native module and its
imports remain unexecuted. The original individual leaf and adapter suites
are not rerun. No C/HIA compiler, decoder, gate, subject, guest or privileged
operation is permitted. An outer barrier records actual attempts, read paths,
loaded project modules, exact command, complete streams and before/after
source identities. Full control outputs and model JSONL remain exact Python
integer data.

The first request for this combined control run requires root's review.
Source preparation and AST/function comparisons are separate from that run.
Ordinary compilation and three real native campaigns require a later,
independent authorization and evidence cohort.
