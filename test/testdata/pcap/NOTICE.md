# Provenance and licensing of the packet captures in this directory

**The captures in this directory are third-party test data and are NOT covered
by the MIT license at the repository root.** The detector code under
`internal/` is MIT and is unaffected by what follows; this directory carries its
own license files.

| File set | Count | Origin | License |
|---|---:|---|---|
| `false-positive/` (all but `zattoo.pcap`) | 599 | `ntop/nDPI`, `tests/cfgs/default/pcap/` | **LGPL-3.0** |
| `false-positive/zattoo.pcap` | 1 | `ntop/nDPI`, same path — **deleted upstream** 2026-04-21 (commit "Recoded some legaci nDPI code", #3170). Byte-verified against nDPI commit `7714507f`. | **LGPL-3.0** |
| `true-positive/bittorrent.pcap`, `bittorrent_tcp_miss.pcapng`, `bittorrent_utp.pcap`, `bt-dns.pcap`, `bt-http.pcapng`, `bt_search.pcap`, `tls_torrent.pcapng` | 7 | `ntop/nDPI`, same path | **LGPL-3.0** |
| `true-positive/bittorrent_knqyf263.pcap` | 1 | **Byte-identical duplicate of `bittorrent.pcap`** above (MD5 `cfe91b1441a5`) — same nDPI capture under a second name | **LGPL-3.0** |
| `true-positive/suricata-dht.pcap` | 1 | `OISF/suricata-verify`, `tests/bittorrent-dht/input.pcap` (renamed on import) | **MIT** |
| `true-positive/tracker.pcap`, `zeek_tracker.pcap` | 2 | `zeek/zeek`, `testing/btest/Traces/bittorrent/tracker.pcap`. **The two files are byte-identical to each other and to upstream** (MD5 `6944d30816f6`). | **BSD-3-Clause** (Copyright © 1995-now The Regents of the University of California / LBNL / ICSI) |
| Everything else — see "Unresolved" below | 7 | not established | **unresolved** |

Verified 2026-10-22 by name-matching against the upstream `ntop/nDPI` `dev`
tree, the `zeek/zeek` `master` tree and the `OISF/suricata-verify` `master`
tree; by cross-hashing all 616 local captures against each other; and by
byte-comparing against upstream where a candidate was found. Spot checks
`bittorrent.pcap`, `bittorrent_utp.pcap` and `443-chrome.pcap` are MD5-identical
to their nDPI originals.

## Licenses

- [`LICENSE.LGPL-3.0`](LICENSE.LGPL-3.0) — the nDPI-derived captures.
- [`LICENSE.GPL-3.0`](LICENSE.GPL-3.0) — LGPL-3.0 is a set of additional
  permissions layered on top of GPL-3.0, so the GPL-3.0 text is required to read
  the LGPL-3.0 grant. It does **not** mean anything here is GPL-3.0-only.
- `true-positive/suricata-dht.pcap` is MIT; `tracker.pcap` and
  `zeek_tracker.pcap` are BSD-3-Clause. Both are permissive and compatible.

LGPL-3.0 is weak copyleft and these files are inert test data consumed only by
the test suite — they are not linked into, compiled with, or distributed as part
of `btblocker`. The MIT licensing of the detectors therefore stands. This notice
exists so that nobody has to reconstruct that reasoning later, and so the
upstream authors get the attribution their licenses require.

## Redundant duplicates

Cross-hashing found exactly two duplicate pairs among the 616 captures, and both
are wired into `true_positive_test.go` as *separate* test cases that exercise
byte-identical input:

| Test case | File | Duplicate of |
|---|---|---|
| "Standard TCP Handshake (knqyf263)" | `bittorrent_knqyf263.pcap` | `bittorrent.pcap` ("Existing: Standard TCP") |
| "Tracker Communication" | `tracker.pcap` | `zeek_tracker.pcap` ("Zeek Tracker") |

Two of the sixteen true-positive cases therefore add no coverage. Dropping one
file from each pair costs nothing.

## ⚠️ Unresolved provenance — blockers for public release

These 7 captures match no upstream tree checked above, and nothing in this
repository records where they came from. Each is referenced by
`true_positive_test.go`, except `targusdataspeed_dht.pcap`, which no test uses
at all.

What inspection of the packets establishes — note that **none of them are our
own captures**; no address from our infrastructure appears in any of them:

| File | Packets | Observed content |
|---|---:|---|
| `bt_6k.pcap` | 7 359 | Oct–Nov 2016. One capture set with the three below: same client peer-ID `BT7990`, capture hosts `192.168.0.102` and `194.210.230.86` (residential, Portugal), `academictorrents.com` tracker. Carries unrelated background traffic from the same real desktop: Skype, Avast, Microsoft Update. |
| `bt_middle.pcap` | 22 349 | as above |
| `two_torrents.pcap` | 10 728 | as above |
| `small_torrent_mse.pcap` | 939 | as above, plus MSE-encrypted peers and `*.bt.bench.utorrent.com` |
| `ustc_bittorrent.pcap` | 15 000 | Chinese IP ranges, a uniform 6 packets per host — the signature of a *sampled or anonymised research dataset* rather than a live capture. The name points at USTC (University of Science and Technology of China). |
| `mippo.pcap` | 95 | 2009, `10.0.0.0/24` lab network, peer-IDs `DE1190` (Deluge 1.1.9) and `lt0C20` (libtorrent) |
| `torrent-dht.pcap` | 78 | 2009, capture host `192.168.1.10`, Chinese DHT peers |
| `targusdataspeed_dht.pcap` | 4 | capture host `10.0.2.15` — the default VirtualBox NAT guest address, so generated in a VM. The name is the IANA service name for port 5200, i.e. a tool named the file from the resolved port. **Unused by any test.** |

Two distinct problems here, and the second is the one that actually matters:

1. **Licensing is unknown.** `ustc_bittorrent.pcap` is the sharpest case: if it
   does come from an academic corpus, those are routinely published under
   research-use-only terms, which is incompatible with redistributing it in
   either an MIT or a GPL repository. Absent an identified grant there is no
   redistribution right for any of the seven.
2. **They contain other people's traffic.** The 2016 set is one real person's
   home machine, with their residential addresses and their Skype/Avast/Windows
   Update traffic alongside the torrent flows. That is a privacy exposure
   independent of any license, and re-publishing it is not something a license
   would fix.

The 2016 set plus `ustc_bittorrent.pcap` is also roughly 50 MB of the
repository's 95 MB.

**Recommended resolution:** delete all seven and regenerate equivalent coverage
from captures we make ourselves — encrypted/MSE transfer, mid-transfer, DHT, and
tracker cases are all straightforward to produce with a local client against a
public domain torrent. That removes the licensing question, the privacy problem
and most of the repository weight in one step, and self-generated fixtures can
be documented as ours with no ambiguity.

## Rule for adding captures

Every new capture needs a row in a table above giving its origin and license in
the same commit that adds it. A capture with no recorded provenance is a
liability, not a test asset — if you generated it yourself, say so explicitly,
because "ours" is also provenance.
