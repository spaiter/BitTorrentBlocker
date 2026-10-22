package blocker

import (
	"math/bits"
	"os"
	"path/filepath"
	"testing"
)

// Benchmarks comparing the shipped MSE gate against nDPI's fully-encrypted
// heuristic (Algorithm 1 of the GFW fully-encrypted-traffic paper), to answer
// whether adopting that model would cost throughput.
//
// Both are measured on real payloads from our own MSE fixture rather than on
// synthetic buffers, because the shipped gate's cost depends entirely on how
// early it bails: its distinct-byte pre-check rejects cryptographically random
// data immediately, so a benchmark fed hand-written zeros would flatter it.
//
// MEASURED 2026-10-22 (4-core amd64, -benchtime=2s):
//
//	CheckMSEEncryption (shipped)        101 ns/op
//	algo1FullyEncrypted (nDPI model)   1098 ns/op     11x more per call
//	flow-table lookup, hit               23 ns/op     see flowstate_bench_test.go
//	flow-table lookup with inserts       40 ns/op
//	4-tuple key build                   0.9 ns/op     negligible
//
// Note the shipped figure: the comment in analyzer.go claims 899 ns/op, but on
// real random payloads it is 101, because the pre-check exits almost at once.
//
// Per-call cost is the wrong unit, though. Today CheckMSEEncryption runs on
// EVERY TCP packet that falls through the earlier checks; in the nDPI model it
// runs once per flow. Converting with the 569 packets/flow measured in
// own_mid_transfer.pcap:
//
//	today:        101 ns per packet
//	nDPI model:    23..40 (flow table) + 1098/569 = ~2 ns  ->  ~25..42 ns
//
// So the nDPI model is roughly 2.4-4x FASTER per packet on transfer-shaped
// traffic, despite the heuristic itself being 11x dearer, purely because it
// stops running per-packet.
//
// The break-even is around 14 packets per flow. Below that the model loses,
// and at one packet per flow it is ~11x worse (23 + 1098 vs 101) -- which
// matters, because short-lived connections and port scans are exactly what an
// exposed server sees in volume.
//
// And the cheapest option of all is neither: today's 101 ns per TCP packet
// buys nothing, since the function provably never fires. Deleting it is a
// straight saving; making it opt-in and default-off costs a single bool test.

// algo1FullyEncrypted mirrors nDPI's fully_enc_heuristic():
//
//	Ex1  popcount ratio in (3.4, 4.6)
//	Ex2  first min(6, len) bytes all printable        -> reject
//	Ex3  more than 50% printable                      -> reject
//	Ex4  20 or more consecutive printable             -> reject
//
// The two scans are fused into one pass, which is what a real implementation
// would do; nDPI keeps them separate for readability.
func algo1FullyEncrypted(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}

	popcount := 0
	printableCount := 0
	consecutive := 0
	for _, b := range payload {
		popcount += bits.OnesCount8(b)
		if isPrintableByte(b) {
			printableCount++
			consecutive++
			if consecutive >= 20 { // Ex4
				return false
			}
		} else {
			consecutive = 0
		}
	}

	ratio := float64(popcount) / float64(len(payload)) // Ex1
	if ratio <= 3.4 || ratio >= 4.6 {
		return false
	}

	n := 6 // Ex2
	if len(payload) < n {
		n = len(payload)
	}
	allPrintable := true
	for i := 0; i < n; i++ {
		if !isPrintableByte(payload[i]) {
			allPrintable = false
			break
		}
	}
	if allPrintable {
		return false
	}

	return float64(printableCount)/float64(len(payload)) <= 0.5 // Ex3
}

func isPrintableByte(b byte) bool {
	return (b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\n' || b == '\r'
}

// realMSEPayloads returns TCP payloads from the owned MSE fixture, so both
// benchmarks see the data the detector would actually meet in production.
func realMSEPayloads(tb testing.TB) [][]byte {
	tb.Helper()
	path := filepath.Join("..", "..", "test", "testdata", "pcap", "true-positive",
		"own_mse_many_flows.pcap")
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Skipf("fixture unavailable: %v", err)
	}

	var out [][]byte
	// Classic pcap written little-endian by our lab.
	off := 24
	for off+16 <= len(data) {
		incl := int(uint32(data[off+8]) | uint32(data[off+9])<<8 |
			uint32(data[off+10])<<16 | uint32(data[off+11])<<24)
		if incl <= 0 || incl > 262144 || off+16+incl > len(data) {
			break
		}
		frame := data[off+16 : off+16+incl]
		off += 16 + incl

		if len(frame) < 14 || frame[12] != 0x08 || frame[13] != 0x00 {
			continue
		}
		ip := frame[14:]
		if len(ip) < 20 || ip[9] != 6 {
			continue
		}
		tcp := ip[(ip[0]&0x0F)*4:]
		if len(tcp) < 20 {
			continue
		}
		payload := tcp[(tcp[12]>>4)*4:]
		if len(payload) > 0 {
			out = append(out, payload)
		}
	}
	if len(out) == 0 {
		tb.Skip("no payloads parsed from fixture")
	}
	return out
}

func BenchmarkMSE_Shipped_RealPayloads(b *testing.B) {
	payloads := realMSEPayloads(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		CheckMSEEncryption(payloads[i%len(payloads)])
	}
}

func BenchmarkMSE_NdpiAlgo1_RealPayloads(b *testing.B) {
	payloads := realMSEPayloads(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		algo1FullyEncrypted(payloads[i%len(payloads)])
	}
}

// TestNdpiAlgo1MatchesMeasurement pins the behaviour the benchmark compares
// against, so a future edit to algo1FullyEncrypted cannot quietly turn it into
// something cheaper that no longer detects anything.
func TestNdpiAlgo1MatchesMeasurement(t *testing.T) {
	payloads := realMSEPayloads(t)
	hits := 0
	for _, p := range payloads {
		if algo1FullyEncrypted(p) {
			hits++
		}
	}
	// The fixture is 309 packets: 126 MSE flow openings plus 25 plaintext
	// handshakes and the rest encrypted continuation traffic. Algorithm 1
	// flags the encrypted ones and rejects the plaintext ones.
	if hits < 150 {
		t.Errorf("Algorithm 1 flagged only %d of %d payloads; expected the "+
			"encrypted majority", hits, len(payloads))
	}
	if hits == len(payloads) {
		t.Errorf("Algorithm 1 flagged every payload including the 25 plaintext " +
			"handshakes, so its printable-byte exemptions are not working")
	}
	t.Logf("Algorithm 1 flagged %d/%d payloads", hits, len(payloads))
}
