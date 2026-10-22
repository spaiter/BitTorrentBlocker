# Provenance and licensing of the packet captures in this directory

**The captures in this directory are third-party test data and are NOT covered
by the MIT license at the repository root.** The detector code under
`internal/` is MIT and is unaffected by what follows; this directory carries its
own license files.

| File set | Count | Origin | License |
|---|---:|---|---|
| `false-positive/` (all but `zattoo.pcap`) | 653 | `ntop/nDPI`, `tests/cfgs/default/pcap/`. 599 imported earlier; **54 added 2026-10-22 from nDPI commit `2b8c2989`** (dev HEAD, dated 2026-10-20). | **LGPL-3.0** |
| `false-positive/zattoo.pcap` | 1 | `ntop/nDPI`, same path — **deleted upstream** 2026-04-21 (commit "Recoded some legaci nDPI code", #3170). Byte-verified against nDPI commit `7714507f`. | **LGPL-3.0** |
| `true-positive/bittorrent.pcap`, `bittorrent_tcp_miss.pcapng`, `bittorrent_utp.pcap`, `bt-dns.pcap`, `bt-http.pcapng`, `bt_search.pcap`, `tls_torrent.pcapng` | 7 | `ntop/nDPI`, same path | **LGPL-3.0** |
| `true-positive/suricata-dht.pcap` | 1 | `OISF/suricata-verify`, `tests/bittorrent-dht/input.pcap` (renamed on import) | **MIT** |
| `true-positive/zeek_tracker.pcap` | 1 | `zeek/zeek`, `testing/btest/Traces/bittorrent/tracker.pcap` (renamed on import). Byte-verified, MD5 `6944d30816f6`. | **BSD-3-Clause** (Copyright © 1995-now The Regents of the University of California / LBNL / ICSI) |
| `true-positive/targusdataspeed_dht.pcap` | 1 | **Byte-identical to nDPI's `targusdataspeed_false_positives.pcap`** (MD5 `112a7f4c5ba8`), found when importing the 2026-10-22 batch. See "Upstream folder semantics" below — despite its upstream name the packets really are BitTorrent DHT. | **LGPL-3.0** |
| Everything else — see "Unresolved" below | 6 | not established | **unresolved** |

Verified 2026-10-22 by name-matching against the upstream `ntop/nDPI` `dev`
tree, the `zeek/zeek` `master` tree and the `OISF/suricata-verify` `master`
tree; by cross-hashing all local captures against each other; and by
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

## Redundant duplicates — removed 2026-10-22

Cross-hashing the corpus found exactly two duplicate pairs, and both were wired
into `true_positive_test.go` as *separate* test cases over byte-identical input
with byte-identical assertions, so each pair asserted the same thing twice:

| Removed file | Removed test case | Kept instead |
|---|---|---|
| `bittorrent_knqyf263.pcap` | "Standard TCP Handshake (knqyf263)" (50.0% / 200 pkts) | `bittorrent.pcap`, "Existing: Standard TCP" (50.0% / 200 pkts) |
| `tracker.pcap` | "Tracker Communication" (40.0% / 100 pkts) | `zeek_tracker.pcap`, "Zeek Tracker" (40.0% / 100 pkts) |

The surviving names were chosen to carry provenance: `bittorrent.pcap` is
nDPI's own filename, and `zeek_tracker.pcap` records that the capture is Zeek's.
True-positive cases went from 15 to 13 with no loss of coverage; the full suite
still passes.

The corpus now contains no duplicate content.

## Upstream folder semantics do not match ours — do not bulk-import by name

`nDPI`'s `false_positives` naming refers to **its own classifier**, not to ours.
`targusdataspeed_false_positives.pcap` means "traffic nDPI wrongly labelled as
the TargusDataspeed protocol" — `targusdataspeed` is the IANA service name for
port 5200, which is where this flow happened to run. It does *not* mean "this is
not BitTorrent".

The packets in that file are plainly BitTorrent DHT: bencoded dicts with
`1:q9:find_node` queries and `5:nodes208:` compact node lists, i.e. textbook
BEP-5. When the 2026-10-22 batch was first imported wholesale into
`false-positive/`, this file was the only one of 55 that failed, and the
detector was right to flag all 4 of its packets — the imported expectation was
wrong, not the detector.

It was therefore dropped from `false-positive/`; the same bytes remain correctly
filed as `true-positive/targusdataspeed_dht.pcap`, whose provenance this
incident incidentally resolved. The lesson generalises: when importing an
upstream corpus, a directory name encodes *that project's* question, and the
expectation it implies has to be re-derived for ours.

That capture had been in the repository unused by any test. It is now wired in
as the true-positive case "DHT on a non-standard port", which measures 100%
detection (4 of 4 UDP packets) against a required 80%. It is the only case in
the suite that specifically pins down detection of DHT on a port no heuristic
would associate with BitTorrent — port 5200 — so it guards against any future
change that quietly reintroduces a port dependency.

## ⚠️ Unresolved provenance — blockers for public release

These 6 captures match no upstream tree checked above, and nothing in this
repository records where they came from. Each is referenced by
`true_positive_test.go`.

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

Two distinct problems here, and the second is the one that actually matters:

1. **Licensing is unknown.** `ustc_bittorrent.pcap` is the sharpest case: if it
   does come from an academic corpus, those are routinely published under
   research-use-only terms, which is incompatible with redistributing it in
   either an MIT or a GPL repository. Absent an identified grant there is no
   redistribution right for any of the six.
2. **They contain other people's traffic.** The 2016 set is one real person's
   home machine, with their residential addresses and their Skype/Avast/Windows
   Update traffic alongside the torrent flows. That is a privacy exposure
   independent of any license, and re-publishing it is not something a license
   would fix.

The 2016 set plus `ustc_bittorrent.pcap` is also roughly 50 MB of the
repository's 95 MB.

**Recommended resolution:** delete all six and regenerate equivalent coverage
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
