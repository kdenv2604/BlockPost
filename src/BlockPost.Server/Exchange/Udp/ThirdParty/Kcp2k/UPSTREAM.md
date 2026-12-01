# KCP implementation provenance

This directory vendors the five managed low-level sources `AckItem.cs`, `Kcp.cs`, `Pool.cs`, `Segment.cs` and `Utils.cs` from MirrorNetworking/kcp2k commit `66efda6686f649838d42f078fbaabf56ac449de4`, under `kcp2k/kcp2k/kcp`. The local change in `Kcp.cs` allows paced PUSH output to account for transmission only after socket handoff. The other sources and both MIT notices are unchanged. [Pinned upstream commit](https://github.com/MirrorNetworking/kcp2k/commit/66efda6686f649838d42f078fbaabf56ac449de4).

The managed implementation translates KCP v1.7. The original MIT notice is included in `LICENSE-KCP-ORIGINAL`. The original C implementation, upstream client and server, Unity integration, tests and assembly attributes are outside the vendored source set. [Original KCP v1.7 notice](https://github.com/skywind3000/kcp/blob/1.7/LICENSE).

The BlockPost UDP transport is implemented outside this directory. It supplies its own socket lifecycle, authenticated packet framing, replay window, path validation, queue bounds and pacing.

The local compatibility change keeps the original public two-argument constructor. Paced output is enabled by a separate three-argument overload. [Compatible contribution](https://github.com/kdenv2604/kcp2k/commit/9b2612dd6cc87489f22f1107cf770eab6207cf9a).
