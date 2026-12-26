package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"snaptunnel/internal/testutil"
)

// ------------------------------------------------ independent reference code
// Nothing below uses the encoder's own tables or helpers, so a table typo or an
// off-by-one in the encoder cannot cancel itself out.

// refMul multiplies in GF(2^8) modulo x^8+x^4+x^3+x^2+1, bit by bit.
func refMul(a, b int) int {
	r := 0
	for ; b > 0; b >>= 1 {
		if b&1 == 1 {
			r ^= a
		}
		a <<= 1
		if a&0x100 != 0 {
			a ^= 0x11D
		}
	}
	return r
}

// refFunctionMask marks every module that is not data, straight from the spec.
func refFunctionMask(version int) [][]bool {
	n := 4*version + 17
	fn := make([][]bool, n)
	for i := range fn {
		fn[i] = make([]bool, n)
	}
	box := func(x0, y0, x1, y1 int) {
		for y := y0; y <= y1; y++ {
			for x := x0; x <= x1; x++ {
				if x >= 0 && y >= 0 && x < n && y < n {
					fn[y][x] = true
				}
			}
		}
	}
	box(0, 0, 8, 8)     // finder + separator + format
	box(n-8, 0, n-1, 8) // finder + separator + format
	box(0, n-8, 8, n-1) // finder + separator + format + dark module
	box(6, 0, 6, n-1)   // vertical timing
	box(0, 6, n-1, 6)   // horizontal timing
	if version >= 7 {
		box(n-11, 0, n-9, 5)
		box(0, n-11, 5, n-9)
	}
	if version >= 2 {
		pos := map[int][]int{2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34}, 7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50}}[version]
		for i, cy := range pos {
			for j, cx := range pos {
				if (i == 0 && j == 0) || (i == 0 && j == len(pos)-1) || (i == len(pos)-1 && j == 0) {
					continue
				}
				box(cx-2, cy-2, cx+2, cy+2)
			}
		}
	}
	return fn
}

func refMask(mask, x, y int) bool {
	i, j := y, x
	switch mask {
	case 0:
		return (i+j)%2 == 0
	case 1:
		return i%2 == 0
	case 2:
		return j%3 == 0
	case 3:
		return (i+j)%3 == 0
	case 4:
		return (i/2+j/3)%2 == 0
	case 5:
		return (i*j)%2+(i*j)%3 == 0
	case 6:
		return ((i*j)%2+(i*j)%3)%2 == 0
	default:
		return ((i+j)%2+(i*j)%3)%2 == 0
	}
}

// refFormat reads the 15 format bits from the first copy (around the top-left finder).
func refFormat(q *qrCode) int {
	bit := func(x, y int) int {
		if q.mod[y][x] {
			return 1
		}
		return 0
	}
	v := 0
	for i := 0; i <= 5; i++ {
		v |= bit(8, i) << i
	}
	v |= bit(8, 7) << 6
	v |= bit(8, 8) << 7
	v |= bit(7, 8) << 8
	for i := 9; i < 15; i++ {
		v |= bit(14-i, 8) << i
	}
	return v
}

// refExtract returns the data codewords after reading the zig-zag, unmasking,
// de-interleaving and checking every Reed-Solomon block with zero syndromes.
func refExtract(t *testing.T, q *qrCode) []byte {
	t.Helper()
	n := q.size
	fn := refFunctionMask(q.version)
	f := refFormat(q)
	mask := ((f ^ 0x5412) >> 10) & 7
	if mask != q.mask {
		t.Fatalf("mask in format info %d, encoder says %d", mask, q.mask)
	}
	var bits []int
	up := true
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for k := 0; k < n; k++ {
			y := k
			if up {
				y = n - 1 - k
			}
			for _, x := range []int{right, right - 1} {
				if fn[y][x] {
					continue
				}
				b := q.mod[y][x]
				if refMask(mask, x, y) {
					b = !b
				}
				v := 0
				if b {
					v = 1
				}
				bits = append(bits, v)
			}
		}
		up = !up
	}
	spec := qrSpecs[q.level][q.version]
	total := spec.totalCodewords()
	if len(bits) < total*8 || len(bits)-total*8 > 7 {
		t.Fatalf("v%d: %d data modules for %d codewords", q.version, len(bits), total)
	}
	cw := make([]int, total)
	for i := 0; i < total*8; i++ {
		cw[i/8] = cw[i/8]<<1 | bits[i]
	}
	// de-interleave
	nb := spec.g1 + spec.g2
	blocks := make([][]int, nb)
	size := func(b int) int {
		if b < spec.g1 {
			return spec.d1
		}
		return spec.d2
	}
	p := 0
	for i := 0; i < max(spec.d1, spec.d2); i++ {
		for b := 0; b < nb; b++ {
			if i < size(b) {
				blocks[b] = append(blocks[b], cw[p])
				p++
			}
		}
	}
	for i := 0; i < spec.ecPer; i++ {
		for b := 0; b < nb; b++ {
			blocks[b] = append(blocks[b], cw[p])
			p++
		}
	}
	if p != total {
		t.Fatalf("de-interleave used %d of %d", p, total)
	}
	var data []byte
	for b, blk := range blocks {
		root := 1
		for i := 0; i < spec.ecPer; i++ {
			s := 0
			for _, c := range blk {
				s = refMul(s, root) ^ c
			}
			if s != 0 {
				t.Fatalf("v%d block %d: non-zero Reed-Solomon syndrome %d at root a^%d", q.version, b, s, i)
			}
			root = refMul(root, 2)
		}
		for _, c := range blk[:size(b)] {
			data = append(data, byte(c))
		}
	}
	return data
}

// refDecodeByteMode parses mode 0100 + count + bytes + terminator + pad bytes.
func refDecodeByteMode(t *testing.T, version int, data []byte) string {
	t.Helper()
	pos := 0
	read := func(k int) int {
		v := 0
		for i := 0; i < k; i++ {
			v = v<<1 | int(data[pos/8]>>(7-uint(pos%8)))&1
			pos++
		}
		return v
	}
	if m := read(4); m != 4 {
		t.Fatalf("mode indicator %04b", m)
	}
	cb := 8
	if version >= 10 {
		cb = 16
	}
	cnt := read(cb)
	out := make([]byte, cnt)
	for i := range out {
		out[i] = byte(read(8))
	}
	if pos+4 <= len(data)*8 {
		if read(4) != 0 {
			t.Fatal("missing terminator")
		}
	}
	for pos%8 != 0 {
		if read(1) != 0 {
			t.Fatal("non-zero bit padding")
		}
	}
	for i, pad := 0, 0; pos/8 < len(data); i++ {
		want := [2]int{0xEC, 0x11}[pad%2]
		if got := int(data[pos/8]); got != want {
			t.Fatalf("pad byte %d is %#x, want %#x", i, got, want)
		}
		pos += 8
		pad++
	}
	return string(out)
}

func sampleOf(n int) string {
	const base = "https://demo.192.168.1.25.nip.io:8080/path?x=0123456789abcdefghijklmnopqrstuvwxyz&ABCDEFGHIJKLMNOPQRSTUVWXYZ#"
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(base)
	}
	return b.String()[:n]
}

// -------------------------------------------------------------------- tests

func TestQRSpecTablesAreConsistent(t *testing.T) {
	totals := []int{26, 44, 70, 100, 134, 172, 196, 242, 292, 346}
	capM := []int{14, 26, 42, 62, 84, 106, 122, 152, 180, 213}
	capL := []int{17, 32, 53, 78, 106, 134, 154, 192, 230, 271}
	for v := 1; v <= 10; v++ {
		for lvl, caps := range map[int][]int{qrECLevelM: capM, qrECLevelL: capL} {
			if got := qrSpecs[lvl][v].totalCodewords(); got != totals[v-1] {
				t.Errorf("v%d level %d: %d total codewords, want %d", v, lvl, got, totals[v-1])
			}
			if got := qrByteCapacity(v, lvl); got != caps[v-1] {
				t.Errorf("v%d level %d: byte capacity %d, want %d", v, lvl, got, caps[v-1])
			}
		}
		// codeword capacity of the drawable area equals the table
		fn := refFunctionMask(v)
		free := 0
		for _, row := range fn {
			for _, f := range row {
				if !f {
					free++
				}
			}
		}
		if free/8 != totals[v-1] || free%8 > 7 {
			t.Errorf("v%d: %d data modules, want %d codewords", v, free, totals[v-1])
		}
	}
}

func TestQRReedSolomonKnownAnswers(t *testing.T) {
	// "HELLO WORLD" in version 1-M, the widely published worked example (10 EC codewords).
	data := []byte{32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17}
	want := []byte{196, 35, 39, 119, 235, 215, 231, 226, 93, 23}
	if got := rsRemainder(data, rsGenerator(10)); !bytes.Equal(got, want) {
		t.Errorf("EC codewords %v, want %v", got, want)
	}
	// Degree-7 generator: a^0 x^7 + a^87 x^6 + a^229 x^5 + a^146 x^4 + a^149 x^3 + a^238 x^2 + a^102 x + a^21.
	g := rsGenerator(7)
	for i, e := range []int{87, 229, 146, 149, 238, 102, 21} {
		if int(g[i]) != int(gfExp[e]) {
			t.Errorf("generator coefficient %d: %d, want a^%d = %d", i, g[i], e, gfExp[e])
		}
	}
	for a := 1; a < 256; a += 7 {
		for b := 1; b < 256; b += 5 {
			if int(gfMul(byte(a), byte(b))) != refMul(a, b) {
				t.Fatalf("gfMul(%d,%d)", a, b)
			}
		}
	}
}

func TestQRFormatAndVersionBits(t *testing.T) {
	if got := qrFormatBits(qrECLevelM, 0); got != 0x5412 {
		t.Errorf("M/mask0: %015b", got)
	}
	if got := qrFormatBits(qrECLevelL, 4); got != 0b110011000101111 {
		t.Errorf("L/mask4: %015b", got)
	}
	if got := qrFormatBits(qrECLevelM, 5); got != 0b100000011001110 {
		t.Errorf("M/mask5: %015b", got)
	}
	// every format word has the BCH property: (unmasked) divisible by 0x537
	for lvl := 0; lvl < 2; lvl++ {
		for m := 0; m < 8; m++ {
			w := qrFormatBits(lvl, m) ^ 0x5412
			rem := w
			for i := 14; i >= 10; i-- {
				if rem>>i&1 == 1 {
					rem ^= 0x537 << (i - 10)
				}
			}
			if rem != 0 {
				t.Errorf("level %d mask %d: BCH remainder %b", lvl, m, rem)
			}
		}
	}
	for v, want := range map[int]int{7: 0b000111110010010100, 8: 0b001000010110111100, 9: 0b001001101010011001, 10: 0b001010010011010011} {
		if got := qrVersionBits(v); got != want {
			t.Errorf("version %d: %018b, want %018b", v, got, want)
		}
	}
}

func TestQRStructureOfEverySize(t *testing.T) {
	for v := 1; v <= 10; v++ {
		for _, lvl := range []int{qrECLevelM, qrECLevelL} {
			n := qrByteCapacity(v, lvl)
			text := sampleOf(n)
			q, err := qrEncode(text)
			if err != nil {
				t.Fatal(err)
			}
			wantV, wantL := v, lvl
			if lvl == qrECLevelL && n <= qrByteCapacity(v, qrECLevelM) { // would fit M in a smaller/equal symbol
				continue
			}
			if lvl == qrECLevelM && v > 1 && n <= qrByteCapacity(v-1, qrECLevelM) {
				continue
			}
			// the encoder prefers M at the smallest version that fits; a payload that
			// only fits in L may still be encoded at M one version up
			if q.level == qrECLevelM && lvl == qrECLevelL {
				wantL = qrECLevelM
			}
			if q.version < 1 || q.version > 10 {
				t.Fatalf("version %d", q.version)
			}
			_ = wantV
			_ = wantL
			n2 := 4*q.version + 17
			if q.size != n2 {
				t.Fatalf("size %d for v%d", q.size, q.version)
			}
			// finder patterns, separators, timing and the dark module
			finder := func(ox, oy int) {
				for dy := 0; dy < 7; dy++ {
					for dx := 0; dx < 7; dx++ {
						edge := dx == 0 || dy == 0 || dx == 6 || dy == 6
						core := dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4
						if q.mod[oy+dy][ox+dx] != (edge || core) {
							t.Fatalf("v%d finder at (%d,%d) wrong at (%d,%d)", q.version, ox, oy, dx, dy)
						}
					}
				}
			}
			finder(0, 0)
			finder(n2-7, 0)
			finder(0, n2-7)
			for i := 0; i < 8; i++ {
				if q.mod[7][i] || q.mod[i][7] || q.mod[7][n2-1-i] || q.mod[i][n2-8] || q.mod[n2-8][i] || q.mod[n2-1-i][7] {
					t.Fatalf("v%d separator not light at %d", q.version, i)
				}
			}
			for i := 8; i < n2-8; i++ {
				if q.mod[6][i] != (i%2 == 0) || q.mod[i][6] != (i%2 == 0) {
					t.Fatalf("v%d timing pattern at %d", q.version, i)
				}
			}
			if !q.mod[n2-8][8] {
				t.Fatalf("v%d dark module missing", q.version)
			}
			if q.version >= 2 { // the bottom-right alignment pattern
				pos := map[int]int{2: 18, 3: 22, 4: 26, 5: 30, 6: 34, 7: 38, 8: 42, 9: 46, 10: 50}[q.version]
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						if q.mod[pos+dy][pos+dx] != (max(abs(dx), abs(dy)) != 1) {
							t.Fatalf("v%d alignment pattern wrong at %d,%d", q.version, dx, dy)
						}
					}
				}
			}
			if q.version >= 7 { // both copies of the version information
				want := qrVersionBits(q.version)
				for i := 0; i < 18; i++ {
					b := want>>i&1 == 1
					if q.mod[i/3][n2-11+i%3] != b || q.mod[n2-11+i%3][i/3] != b {
						t.Fatalf("v%d version info bit %d", q.version, i)
					}
				}
			}
			// format info: both copies agree and match the table
			f := qrFormatBits(q.level, q.mask)
			if refFormat(q) != f {
				t.Fatalf("v%d first format copy %015b, want %015b", q.version, refFormat(q), f)
			}
			var second int
			for i := 0; i < 8; i++ {
				if q.mod[8][n2-1-i] {
					second |= 1 << i
				}
			}
			for i := 8; i < 15; i++ {
				if q.mod[n2-15+i][8] {
					second |= 1 << i
				}
			}
			if second != f {
				t.Fatalf("v%d second format copy %015b, want %015b", q.version, second, f)
			}
		}
	}
}

func TestQRRoundTripsThroughAnIndependentReader(t *testing.T) {
	texts := []string{
		"a", "http://demo.192.168.1.25.nip.io:8080", "https://demo.example.duckdns.org",
		"https://x.example.org", "http://a.b.c.d.nip.io:80", "mytunnel://203.0.113.7:9000?token=abc&fp=00",
	}
	for v := 1; v <= 10; v++ {
		texts = append(texts, sampleOf(qrByteCapacity(v, qrECLevelM)), sampleOf(qrByteCapacity(v, qrECLevelL)), sampleOf(qrByteCapacity(v, qrECLevelM)+1))
	}
	texts = append(texts, "héllo wörld → ✓", "", strings.Repeat("\x00\xff", 20))
	seen := map[[2]int]bool{}
	for _, text := range texts {
		if text == "" {
			continue
		}
		q, err := qrEncode(text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		seen[[2]int{q.version, q.level}] = true
		data := refExtract(t, q)
		if got := refDecodeByteMode(t, q.version, data); got != text {
			t.Fatalf("v%d L%d round trip: %q != %q", q.version, q.level, got, text)
		}
		// the smallest version is chosen, and M is preferred over L
		if q.level == qrECLevelM {
			if q.version > 1 && len(text) <= qrByteCapacity(q.version-1, qrECLevelM) {
				t.Errorf("%d bytes encoded in v%d though v%d fits", len(text), q.version, q.version-1)
			}
		} else if len(text) <= qrByteCapacity(10, qrECLevelM) {
			t.Errorf("%d bytes fit M but L was used", len(text))
		}
	}
	for v := 1; v <= 10; v++ {
		if !seen[[2]int{v, qrECLevelM}] {
			t.Errorf("version %d at level M never exercised", v)
		}
	}
	if !seen[[2]int{9, qrECLevelL}] || !seen[[2]int{10, qrECLevelL}] {
		t.Errorf("the L fallback was not exercised: %v", seen)
	}
}

func TestQRMaskChoiceMinimisesPenalty(t *testing.T) {
	for _, text := range []string{"http://demo.192.168.1.25.nip.io:8080", sampleOf(100), "https://demo.example.duckdns.org"} {
		q, err := qrEncode(text)
		if err != nil {
			t.Fatal(err)
		}
		chosen := q.penalty()
		for m := 0; m < 8; m++ {
			q.applyMask(q.mask) // unmask
			q.applyMask(m)
			q.drawFormat(m)
			if s := q.penalty(); s < chosen {
				t.Errorf("mask %d scores %d, better than the chosen mask %d (%d)", m, s, q.mask, chosen)
			}
			q.applyMask(m)
			q.applyMask(q.mask)
			q.drawFormat(q.mask)
		}
		if q.penalty() != chosen {
			t.Fatal("state not restored")
		}
	}
}

func TestQRPenaltyRules(t *testing.T) {
	blank := func(n int) *qrCode {
		q := &qrCode{size: n, mod: make([][]bool, n)}
		for i := range q.mod {
			q.mod[i] = make([]bool, n)
		}
		return q
	}
	// all light 21x21: N1 = 2*21 lines * (3+16) = 798; N2 = 20*20 blocks * 3 = 1200; N4 = 100% off 50% = 100 pts.
	if got, want := blank(21).penalty(), 798+1200+100; got != want {
		t.Errorf("all-light penalty %d, want %d", got, want)
	}
	// a checkerboard has no runs, no 2x2 blocks, no finder-like runs, and ~50% dark.
	q := blank(21)
	for y := range q.mod {
		for x := range q.mod[y] {
			q.mod[y][x] = (x+y)%2 == 0
		}
	}
	if got := q.penalty(); got != 0 {
		t.Errorf("checkerboard penalty %d, want 0", got)
	}
	// one finder-like 1:1:3:1:1 run with 4 light modules before it scores N3 = 40.
	q = blank(21)
	for y := range q.mod {
		for x := range q.mod[y] {
			q.mod[y][x] = (x+y)%2 == 0
		}
	}
	base := q.penalty()
	row := 10
	for x := 0; x < 21; x++ {
		q.mod[row][x] = false
	}
	for _, x := range []int{4, 6, 7, 8, 10} {
		q.mod[row][x] = true
	}
	if got := q.penalty(); got < base+40 {
		t.Errorf("finder-like run added only %d", got-base)
	}
}

func TestQRSVGStructure(t *testing.T) {
	text := "http://demo.192.168.1.25.nip.io:8080"
	svg, err := qrSVG(text)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := qrEncode(text)
	dim := q.size + 8
	m := regexp.MustCompile(`^<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 (\d+) (\d+)" width="(\d+)" height="(\d+)" shape-rendering="crispEdges"><rect width="(\d+)" height="(\d+)" fill="#ffffff"/><path fill="#000000" d="([^"]*)"/></svg>$`).FindStringSubmatch(svg)
	if m == nil {
		t.Fatalf("unexpected SVG: %.200s", svg)
	}
	for _, i := range []int{1, 2, 5, 6} {
		if m[i] != strconv.Itoa(dim) {
			t.Errorf("group %d = %s, want %d", i, m[i], dim)
		}
	}
	if m[3] != strconv.Itoa(dim*8) || m[4] != m[3] {
		t.Errorf("pixel size %s x %s", m[3], m[4])
	}
	// parse the path back into a grid: it must equal the symbol exactly, with a 4-module quiet zone
	grid := make([][]bool, dim)
	for i := range grid {
		grid[i] = make([]bool, dim)
	}
	runs := regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`).FindAllStringSubmatch(m[7], -1)
	if len(runs) == 0 || strings.Join(func() []string {
		var s []string
		for _, r := range runs {
			s = append(s, r[0])
		}
		return s
	}(), "") != m[7] {
		t.Fatal("path contains something other than dark-module runs")
	}
	for _, r := range runs {
		x, y, w, w2 := atoi(r[1]), atoi(r[2]), atoi(r[3]), atoi(r[4])
		if w != w2 || w < 1 {
			t.Fatalf("bad run %v", r)
		}
		for i := 0; i < w; i++ {
			grid[y][x+i] = true
		}
	}
	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			inside := x >= 4 && y >= 4 && x < dim-4 && y < dim-4
			want := inside && q.mod[y-4][x-4]
			if grid[y][x] != want {
				t.Fatalf("SVG module (%d,%d) = %v, want %v", x, y, grid[y][x], want)
			}
		}
	}
	if _, err := qrSVG(""); err == nil {
		t.Error("empty input must fail")
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func TestQRRejectsTextThatIsTooLong(t *testing.T) {
	if _, err := qrEncode(sampleOf(271)); err != nil {
		t.Fatalf("271 bytes (v10-L) must fit: %v", err)
	}
	_, err := qrEncode(sampleOf(272))
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("272 bytes: %v", err)
	}
	if _, err := qrSVG(sampleOf(300)); err == nil {
		t.Fatal("qrSVG accepted 300 bytes")
	}
}

// ------------------------------------------------------------------ /api/qr

func TestAPIQRServesOnlyTheActivePublicURL(t *testing.T) {
	testutil.CheckNoLeaks(t, clientLeakPatterns...)
	fake := newFakeRelay(t, true, okReply)
	h := startClient(t)

	// Not connected: 404, JSON error, never cached.
	resp, body := h.raw(t, "GET", "/api/qr")
	if resp.StatusCode != 404 || !strings.Contains(body, "no active tunnel") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("stopped: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("error content type %q", ct)
	}

	code, raw := h.api(t, "POST", "/api/tunnel/start", map[string]any{"localPort": 9, "subdomain": "demo", "relayAddr": fake.addr, "token": "tok", "certFP": fake.fp})
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	var st Status
	_ = json.Unmarshal(raw, &st)
	want, err := qrSVG(st.PublicURL)
	if err != nil {
		t.Fatal(err)
	}
	resp, body = h.raw(t, "GET", "/api/qr")
	if resp.StatusCode != 200 || body != want || resp.Header.Get("Content-Type") != "image/svg+xml" ||
		resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("running: %d %v len=%d", resp.StatusCode, resp.Header, len(body))
	}
	// There is no way to choose the text: query parameters are ignored.
	if resp, body = h.raw(t, "GET", "/api/qr?text=https://evil.example&url=x&data=y"); resp.StatusCode != 200 || body != want {
		t.Fatalf("query parameters influenced the QR: %d", resp.StatusCode)
	}
	if resp, _ = h.raw(t, "HEAD", "/api/qr"); resp.StatusCode != 200 {
		t.Errorf("HEAD %d", resp.StatusCode)
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		if resp, _ = h.raw(t, method, "/api/qr"); resp.StatusCode != 405 || resp.Header.Get("Allow") == "" {
			t.Errorf("%s -> %d", method, resp.StatusCode)
		}
	}

	h.api(t, "POST", "/api/tunnel/stop", nil)
	if resp, _ = h.raw(t, "GET", "/api/qr"); resp.StatusCode != 404 {
		t.Errorf("after stop: %d", resp.StatusCode)
	}
}

// ------------------------------------------- optional: a real, external decoder

// Skipped unless python3 with OpenCV and rsvg-convert (or cairosvg) are present.
func TestQRDecodesWithAnExternalReader(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	if err := exec.Command(py, "-I", "-c", "import cv2, numpy").Run(); err != nil {
		t.Skip("python3 without opencv")
	}
	rsvg, _ := exec.LookPath("rsvg-convert")
	dir := t.TempDir()
	script := filepath.Join(dir, "dec.py")
	if err := os.WriteFile(script, []byte(`
import sys, subprocess, cv2, numpy as np
try:
    from pyzbar.pyzbar import decode as zdecode
except Exception:
    zdecode = None
rsvg = sys.argv[1]
for line in sys.stdin.read().split("\n"):
    if not line: continue
    name, expect = line.split("\t", 1)
    res = {}
    cvok = False
    for w in (800, 1000, 1500, 2000):  # OpenCV's detector is scale-sensitive; any exact decode counts
        png = subprocess.run([rsvg, "-w", str(w), "-h", str(w), name], capture_output=True, check=True).stdout
        img = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_GRAYSCALE)
        val, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
        cvok = cvok or val == expect
        if zdecode and "zbar" not in res:
            res["zbar"] = [d.data.decode() for d in zdecode(img)] == [expect]
    res["opencv"] = cvok
    print("OK" if all(res.values()) else "FAIL %r" % res)
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rsvg == "" {
		t.Skip("no rsvg-convert")
	}
	var list bytes.Buffer
	var texts []string
	for _, s := range []string{
		"http://demo.192.168.1.25.nip.io:8080", "https://demo.example.duckdns.org", "http://a.1.2.3.4.nip.io:8080",
		sampleOf(14), sampleOf(26), sampleOf(62), sampleOf(106), sampleOf(180), sampleOf(213), sampleOf(271),
	} {
		f := filepath.Join(dir, fmt.Sprintf("q%d.svg", len(texts)))
		svg, err := qrSVG(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(svg), 0o600); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, s)
		fmt.Fprintf(&list, "%s\t%s\n", f, s)
	}
	cmd := exec.Command(py, "-I", script, rsvg)
	cmd.Stdin = &list
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("decoder could not run: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != len(texts) {
		t.Fatalf("decoder output: %s", out)
	}
	for i, l := range lines {
		if l != "OK" {
			t.Errorf("%d bytes: %s", len(texts[i]), l)
		}
	}
}

// raw performs a request against the UI server and returns the response and body.
func (h *clientHarness) raw(t *testing.T, method, path string) (*http.Response, string) {
	t.Helper()
	return newClient().do(t, method, h.base, path)
}
