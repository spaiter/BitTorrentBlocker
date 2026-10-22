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
| `true-positive/torrent-dht.pcap` | 1 | `camp0/incc`, `test/pcapfiles/torrent-dht.pcap`. Byte-verified, MD5 `10f2f8dfa269`. | **LGPL-2.0-or-later** (Copyright © 2013 Luis Campo Giralte) |
| `true-positive/mippo.pcap` | 1 | `tcoppi/BittorrentReconstituter`, `sample_pcaps/mippo.pcap`. Byte-verified, MD5 `3e96729587ff`. | **GPL-3.0** |
| `true-positive/ustc_bittorrent.pcap` | 1 | USTC-TFC2016 `Benign/BitTorrent.pcap`, via `davidyslu/USTC-TFC2016`, originating from `echowei/DeepTraffic` (Wei Wang, USTC). Byte-verified, MD5 `87601973859f`. | **MPL-2.0** |
| `true-positive/own_mse_handshake.pcap`, `own_mid_transfer.pcap` | 2 | **Ours.** Generated 2026-10-22 by `test/tools/gen-own-captures.sh` in an isolated two-namespace lab; content is locally generated random bytes. See "Our own captures" below. | **MIT**, same as the repository |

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
- `true-positive/suricata-dht.pcap` is MIT and `zeek_tracker.pcap` is
  BSD-3-Clause — both permissive.
- `true-positive/torrent-dht.pcap` is LGPL-2.0-or-later, `mippo.pcap` is
  GPL-3.0, and `ustc_bittorrent.pcap` is MPL-2.0. All three are genuine
  open-source grants that permit redistribution with notice, which is what this
  file provides. MPL-2.0 in particular is **not** the research-use-only
  restriction an academic dataset might have suggested — it was checked at the
  authoritative source (`echowei/DeepTraffic`) rather than assumed.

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

## How the remaining provenance was established

The earlier version of this file said that "nothing in this repository records
where they came from". That was wrong, and the mistake is worth recording: the
sources had been written down in the **commit messages that added the files**
all along. `git log --diff-filter=A -- <path>` named them directly.

Before that was noticed, three were independently re-identified by hunting
upstream trees and byte-comparing, which then matched the commit messages
exactly — so both routes agree:

| Capture | Upstream file | Verified |
|---|---|---|
| `torrent-dht.pcap` | `camp0/incc` `test/pcapfiles/torrent-dht.pcap` | MD5 `10f2f8dfa269` |
| `mippo.pcap` | `tcoppi/BittorrentReconstituter` `sample_pcaps/mippo.pcap` | MD5 `3e96729587ff` |
| `ustc_bittorrent.pcap` | USTC-TFC2016 `Benign/BitTorrent.pcap` | MD5 `87601973859f` |
| `bt_6k.pcap` | 360BitScoping `pcaps/6.93k.pcap` | MD5 `a3f2ab2627ca` |
| `bt_middle.pcap` | 360BitScoping `pcaps/in_the_middle.pcap` | MD5 `399c6c18da6f` |
| `two_torrents.pcap` | 360BitScoping `pcaps/2_torrents-11.3k_each.pcap` | MD5 `1edb167e2732` |
| `small_torrent_mse.pcap` | 360BitScoping `pcaps/small_torrent.pcap` | MD5 `924d07dd487b` |

Note how all four 360BitScoping files were renamed on import, which is why
searching upstream by our filenames found nothing: `6.93k.pcap` became
`bt_6k.pcap`, `in_the_middle.pcap` became `bt_middle.pcap`, and so on. Searching
by **content hash** is the reliable method; searching by filename is not.

## Our own captures — `own_mse_handshake`, `own_mid_transfer`

Generated by [`test/tools/gen-own-captures.sh`](../../tools/gen-own-captures.sh)
on 2026-10-22, replacing the four unlicensed 360BitScoping fixtures described
below. These are MIT like the rest of the repository, and the generator is
committed so anyone can reproduce them.

The lab is two network namespaces joined by one veth pair. **Neither namespace
is given a default route**, so nothing can leave the pair — a stray tracker
announce or DHT bootstrap has nowhere to go. That is structural, not a config
flag, and the script refuses to run if it finds a default route or if an
off-link address turns out to be reachable. DHT, PEX, LSD, UPnP and NAT-PMP are
also disabled in both clients. Peer discovery uses `minitracker.py` inside the
seeder namespace.

Consequences that matter for a published corpus: no third party's traffic is
involved, so there is nothing to anonymise; the content is locally generated
random bytes, so no copyrighted material is involved either — not even an
Ubuntu ISO; and the whole thing is reproducible from the script.

Two deliberate fidelity choices:

- **Different implementations at each end** — Transmission seeds with
  `encryption = 2` (required), aria2 leeches with `--bt-require-crypto=true` —
  so the handshake is a real cross-client MSE negotiation rather than one
  implementation talking to itself. Verified: both captures contain **zero**
  plaintext `BitTorrent protocol` strings.
- **Segmentation offload disabled** on both veth ends. The first run recorded
  pre-segmentation superframes up to 64 KiB — sizes that never occur on a real
  NIC, and which flatter a per-packet detector because one superframe carries
  many BitTorrent messages. With offload off the captures are MTU-bounded
  (max 1514 B). `tc netem` adds 12 ms delay and 0.3% loss so the traffic is not
  a sterile loopback benchmark.

The honest limitation: this is still lab traffic. There are no NAT traversal
quirks and only two client implementations, so thresholds derived from it are
more optimistic than the open internet would be.

### What these fixtures immediately exposed

Both measure **0% detection**, and that is a real defect rather than a property
of the captures. `CheckMSEEncryption` requires Shannon entropy above 6.5 over a
96-byte window, which needs at least 92 of those 96 bytes to be distinct.
Sampling 96 bytes from 256 possible values yields about 80 distinct
(expected 80.2); across 20 000 random windows the best observed were 91
distinct and 6.481 entropy. The threshold is therefore **unreachable by
construction on cryptographically random data** — which is exactly what an MSE
Diffie-Hellman public key is.

This had been invisible because the only previous MSE fixture
(`small_torrent_mse.pcap`) also carried plaintext DHT and tracker traffic; its
apparent 60% detection rate came from other detectors matching those parts, not
from MSE detection working. A clean fixture was all it took to show the
difference.

The two cases are pinned at `minDetectionRate: 0.0` with that reasoning written
into the test, so the number documents a known gap instead of silently
legitimising it.

## ⚠️ No licence grant — `bt_6k`, `bt_middle`, `two_torrents`, `small_torrent_mse` (removed 2026-10-22)

These four come from [`goncalo-rodrigues/360BitScoping`](https://github.com/goncalo-rodrigues/360BitScoping),
a university coursework project (its own report is committed as
`g24-a-360bitscoping-report.pdf`, "g24" being the student group number). The
repository contains **no LICENSE, LICENSE.md, LICENSE.txt or COPYING file**, and
no licence statement anywhere in its sources.

No licence means all rights reserved: there is no grant to redistribute these
captures, and attribution does not create one. Unlike every other entry in this
file, this cannot be fixed by adding a notice — the files have to go.

A second, independent reason points the same way: they are the students' own
captures from a real home machine. Alongside the torrent flows they carry that
machine's unrelated Skype, Avast and Windows Update traffic and its residential
addresses (`192.168.0.102` and `194.210.230.86`, Portugal, Oct–Nov 2016, client
peer-ID `BT7990`). Republishing someone's personal traffic is not something a
licence would have fixed either.

They are also about 42 MB of this repository.

They were removed on 2026-10-22. Nothing in nDPI, suricata-verify or Zeek
replaces them — neither upstream has MSE or mid-transfer BitTorrent material —
so the MSE and mid-transfer coverage was regenerated in-house instead (see
above). These four cases went away with the files:

| Test case | Required rate | What is lost |
|---|---|---|
| "MSE Obfuscation" | 60.0% | the only Message Stream Encryption coverage |
| "BT Mid-Transfer" | 95.0% | the only sustained active-transfer coverage |
| "BT 6K Transfer (Encrypted)" | 0.5% | heavily encrypted stream |
| "Two Torrents (Encrypted)" | 0.5% | two concurrent encrypted torrents |

The MSE and mid-transfer cases were regenerated. The two 0.5%-threshold cases
were not: a threshold that low asserts almost nothing, and reproducing it would
add bulk without adding a check.

## Rule for adding captures

Every new capture needs a row in a table above giving its origin and license in
the same commit that adds it. A capture with no recorded provenance is a
liability, not a test asset — if you generated it yourself, say so explicitly,
because "ours" is also provenance.
