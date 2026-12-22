# Interrupted independent wait4 image readback

The persistent pipeline journal records a completed image build (exit 0, 1,177.532 seconds) followed by an independent image readback killed with exit -9 after 1,258.587 seconds. Its configured timeout was 10,800 seconds; the journal contains no timeout result. The later host and guest stages did not run. No complete image readback, native campaign or guest acceptance is claimed.

The cloud temporary filesystem was subsequently rebuilt. The unpublished image, raw command directory and the additional callback-finish/stop-start transport archive were lost before publication. The image build and those transport results had been observed, but their lost payloads must be rebuilt or rerun for a deliverable execution package. Only the unchanged persistent pipeline journal is delivered here. Earlier ten published increments and the Library/GitHub runtime101 checkpoints remain available.

The shared host OOM counter increased during this period, but no per-process OOM record was available. The evidence therefore records SIGKILL and resource pressure without assigning a proven cause. Proposed hardlink deduplication was never executed before the reset. No original failure receipt is replaced with a success.

Recovery restores fixed source and artifact bytes and their original paths. The next wait4 compile and image output use independent new directories, and each completed stage must be archived to durable storage before continuing. Full Linux acceptance and default runtime promotion remain HOLD.
