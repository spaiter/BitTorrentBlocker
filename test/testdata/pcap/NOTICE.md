# Provenance and licensing of the packet captures in this directory

**The captures in this directory are third-party test data and are NOT covered
by the MIT license at the repository root.** The detector code under
`internal/` is MIT and is unaffected by what follows; this directory carries its
own license files.

| File set | Count | Origin | License |
|---|---:|---|---|
| `false-positive/` (all but `zattoo.pcap`) | 599 | `ntop/nDPI`, `tests/cfgs/default/pcap/` | **LGPL-3.0** |
| `true-positive/bittorrent.pcap`, `bittorrent_tcp_miss.pcapng`, `bittorrent_utp.pcap`, `bt-dns.pcap`, `bt-http.pcapng`, `bt_search.pcap`, `tls_torrent.pcapng` | 7 | `ntop/nDPI`, same directory | **LGPL-3.0** |
| `true-positive/suricata-dht.pcap` | 1 | `OISF/suricata-verify`, `tests/bittorrent-dht/input.pcap` (renamed on import) | **MIT** |
| Everything else — see "Unverified" below | 13 | unknown | **unresolved** |

Verified on 2026-10-22 by matching file names against the upstream `ntop/nDPI`
`dev` tree (660 captures) and the `OISF/suricata-verify` `master` tree, then
byte-comparing a sample: `bittorrent.pcap`, `bittorrent_utp.pcap` and
`443-chrome.pcap` are MD5-identical to their nDPI originals, and
`suricata-dht.pcap` is MD5-identical to the suricata-verify original
(`a974784859482d19b5fd053eab5ece26`, 2180 bytes).

## Licenses

- [`LICENSE.LGPL-3.0`](LICENSE.LGPL-3.0) — applies to the nDPI-derived captures.
- [`LICENSE.GPL-3.0`](LICENSE.GPL-3.0) — LGPL-3.0 is a set of additional
  permissions layered on top of GPL-3.0, so the GPL-3.0 text is required to read
  the LGPL-3.0 grant. It does **not** mean anything here is GPL-3.0-only.

LGPL-3.0 is weak copyleft and these files are inert test data consumed only by
the test suite — they are not linked into, compiled with, or distributed as part
of `btblocker`. The MIT licensing of the detectors therefore stands. This notice
exists so that nobody has to reconstruct that reasoning later, and so the nDPI
authors get the attribution their license requires.

## ⚠️ Unverified provenance — resolve before any public release

These 13 captures match **neither** the nDPI tree nor suricata-verify, and their
origin is not recorded anywhere in this repository:

```
false-positive/zattoo.pcap
true-positive/bittorrent_knqyf263.pcap
true-positive/bt_6k.pcap
true-positive/bt_middle.pcap
true-positive/mippo.pcap
true-positive/small_torrent_mse.pcap
true-positive/targusdataspeed_dht.pcap
true-positive/torrent-dht.pcap
true-positive/tracker.pcap
true-positive/two_torrents.pcap
true-positive/ustc_bittorrent.pcap
true-positive/zeek_tracker.pcap
```

Some names hint at their source (`zeek_tracker` → the Zeek project,
`bittorrent_knqyf263` → a GitHub handle), but a hint is not a license. For each
one, either establish the upstream and license and add it to the table above, or
drop it, or replace it with a capture we generate ourselves.

Captures of real traffic can also carry a second problem independent of
licensing: they may contain real endpoint addresses and payloads from whoever
recorded them. That is already true of the nDPI corpus and is accepted upstream,
but it is worth a deliberate look before adding anything new.

## Rule for adding captures

Every new capture needs a row in the table above giving its origin and license
in the same commit that adds it. A capture with no recorded provenance is a
liability, not a test asset — if you generated it yourself, say so explicitly,
because "ours" is also provenance.
