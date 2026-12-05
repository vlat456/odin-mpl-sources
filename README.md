# odin-mpl-sources

Source Code Form of the Mozilla Public License 2.0 files that ODIN's client and node binaries contain (MPL-2.0 §3.2).

`xrayreality/` — a modified copy of parts of [Xray-core](https://github.com/XTLS/Xray-core) v1.260327.0
(`transport/internet/reality/reality.go`, `transport/internet/tls/tls.go`), © Project X (XTLS) and the Xray-core contributors.
Each file's header names its source and every change. Licence: MPL-2.0 (`LICENSE`).

`yamux/` — [go-yamux](https://github.com/libp2p/go-yamux) v5.1.0, MPL-2.0, modified: the node's served byte budget
(`patches/yamux-held.patch` is the whole change against upstream).

`reality/` — [REALITY](https://github.com/XTLS/REALITY), MPL-2.0, modified: the auth verdict seam (`patches/reality-authseam.patch`).

This repository is updated with every release that changes these files.
