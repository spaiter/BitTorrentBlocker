package blocker

import (
	"encoding/binary"
	"testing"
)

// The nDPI model needs flow state, which this project does not have:
// AnalyzePacket takes a bare payload and cannot tell a flow's first packet
// from its thousandth. Adding that costs a table lookup on EVERY packet, and
// that per-packet tax is the real performance question -- not the cost of the
// heuristic itself, which the model makes rare.
//
// These benchmarks measure the tax for the two plausible implementations.

type flowKey struct {
	srcIP, dstIP uint32
	srcPort      uint16
	dstPort      uint16
}

type flowState struct {
	packets uint32
	checked bool
}

// benchFlowKeys builds a working set of distinct flows. 4096 is chosen to be
// larger than CPU cache can trivially hold the map in, so the numbers are not
// flattered by a two-entry table.
func benchFlowKeys(n int) []flowKey {
	keys := make([]flowKey, n)
	for i := range keys {
		keys[i] = flowKey{
			srcIP:   0x0A000000 | uint32(i),
			dstIP:   0xC0A80001,
			srcPort: uint16(1024 + i%60000),
			dstPort: 51413,
		}
	}
	return keys
}

// BenchmarkFlowTable_MapLookup is the straightforward implementation: a Go map
// keyed by the 4-tuple, consulted once per packet.
func BenchmarkFlowTable_MapLookup(b *testing.B) {
	keys := benchFlowKeys(4096)
	table := make(map[flowKey]*flowState, len(keys))
	for _, k := range keys {
		table[k] = &flowState{}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, ok := table[keys[i%len(keys)]]
		if ok {
			st.packets++
		}
	}
}

// BenchmarkFlowTable_MapLookupWithMiss mixes in flows not yet in the table, so
// the insert path is measured too -- a server sees new flows constantly.
func BenchmarkFlowTable_MapLookupWithMiss(b *testing.B) {
	keys := benchFlowKeys(4096)
	table := make(map[flowKey]*flowState, len(keys))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := keys[i%len(keys)]
		st, ok := table[k]
		if !ok {
			st = &flowState{}
			table[k] = st
			if len(table) > 4096 {
				clear(table) // crude eviction, enough to bound the benchmark
			}
		}
		st.packets++
	}
}

// BenchmarkFlowTable_KeyBuildOnly isolates the cost of parsing the 4-tuple out
// of a packet, which is unavoidable even with a smarter table.
func BenchmarkFlowTable_KeyBuildOnly(b *testing.B) {
	// A minimal IPv4+TCP header.
	hdr := make([]byte, 40)
	hdr[0] = 0x45
	hdr[9] = 6
	binary.BigEndian.PutUint32(hdr[12:16], 0x0A000001)
	binary.BigEndian.PutUint32(hdr[16:20], 0xC0A80001)
	binary.BigEndian.PutUint16(hdr[20:22], 51500)
	binary.BigEndian.PutUint16(hdr[22:24], 51413)

	var sink flowKey
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ihl := int(hdr[0]&0x0F) * 4
		sink = flowKey{
			srcIP:   binary.BigEndian.Uint32(hdr[12:16]),
			dstIP:   binary.BigEndian.Uint32(hdr[16:20]),
			srcPort: binary.BigEndian.Uint16(hdr[ihl : ihl+2]),
			dstPort: binary.BigEndian.Uint16(hdr[ihl+2 : ihl+4]),
		}
	}
	_ = sink
}
