# VFS stack reduction advisory

The actual thirteen-root analysis remains FAIL. The saved VM frame incoming bound is 36,640 bytes; the original policy requires `3 * incoming + 4096 <= 65536`, so the incoming bound must be at most 20,480 bytes.

This pure JavaScript data calculation combines the complete saved 924-function native call graph with reachable HIA source call graphs. With all four original sources, it reproduces all four relevant public export bounds and all thirteen policy roots exactly. This baseline match checks the advisory calculation; it does not establish that newly authored source compiles.

With bridge d0c0019 and dispatcher b2fc66e, the conditional VM incoming bound is 29,360 bytes and the required capacity is 92,176 bytes. The longest source-predicted route changes to exit cleanup through the dispatcher, preadv2 commit and open-owner planner. The remaining incoming reduction is at least 8,880 bytes. The other twelve source-predicted roots retain their saved bounds.

The advisory does not invoke the original Analyzer, compile HIA, run native code or boot a guest. New measured identities remain absent, and Boot101 remains on hold. Each component must use its original compilation profile: dispatcher subviews, preadv2 and bridge disjoint, and owner v8. The find-bit views compiler is a separate validation route.
