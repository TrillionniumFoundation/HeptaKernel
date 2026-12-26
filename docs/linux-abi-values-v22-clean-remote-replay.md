# Fixed remote clean v22 incremental reproducibility

Fresh independent Git directory initialized with no checkout or local
object alternates. Actual GitHub origin fetched exact commit
852589c548b82a4908e9ce97d62c8664c38d1be2, tree
b7faa70b692672e915548a5d35475b96d911dcfd, shallow depth1 filter blob:none.
A non-cone sparse checkout selects all 279 exact transitive source,
test, lock and receipt files (2756995 bytes), not the rest of the
large repository. Clean git status before and after execution;
every file's SHA256 and Git blob independently compared to path lock
and actual commit tree. Earlier 14 plugin-staged files and one
partial transfer are not part of this Git tree or its verdict.

The exact checked-out v22 original test executes in a fresh unrelated
build directory using the already qualified compiler, target C
tools, original Linux source locks and emulators. The full actual
incremental receipt is byte-for-byte identical to the fixed remote
receipt: cf46889479d910444ff287f0433b375a762ed072b8c27e15696bb711452f7322.
45×2 cold actual objects, 144 corrected active symbols, exact prior135
physical reconstruction, historical retired names remain excluded,
two last original suites 356+1264 per provider. All 53 generated archive
members independently reread plus actual object/ELF symbol/dependency
tables, fresh provider, direct suite receipts. Deliberate wrong path
SHA lock rejected. Historical full79 unchanged; old43 suites not
dynamically rerun, full current144 remains HOLD; no physical non-x64
HIA or actual system operations.

Reproduce from an empty directory:

    git init
    git remote add origin https://github.com/TrillionniumFoundation/HeptaKernel.git
    git config remote.origin.promisor true
    git config remote.origin.partialclonefilter blob:none
    git -c protocol.version=2 fetch --depth=1 --filter=blob:none origin       852589c548b82a4908e9ce97d62c8664c38d1be2
    git sparse-checkout init --no-cone
    python -c 'import json,sys;print("\n".join("/"+p for p in json.load(open(sys.argv[1]))["paths"]))'       /path/to/linux-abi-values-v22-clean-remote-path-lock.json |       git sparse-checkout set --no-cone --stdin
    git checkout --detach 852589c548b82a4908e9ce97d62c8664c38d1be2

Run the checked-out `tests/test_linux_abi_values_linked_v22_light_native.py --help`
with the exact tools and original Linux roots already specified by its
source locks, an empty separate build path, and the original artifact
and resource guards. No test path copies original local workspace
source implementation. Run `tools/verify_linux_abi_values_v22_clean_remote_tree.py`
from the later audit commit with the original clean checkout, output
build, and exact path lock provided there; it verifies all of the
observed physical evidence without changing the checkout.
