package main

// A small, dependency-free ISO/IEC 18004 QR Code encoder that renders SVG.
//
// Scope (enough for tunnel URLs): Byte mode, error-correction level M (L as a
// fallback when the text does not fit M), versions 1-10. It implements
// GF(256) Reed-Solomon coding, block interleaving, finder / timing /
// alignment / dark-module placement, the eight masks with the four penalty
// rules, BCH-protected format and version information, and renders a crisp
// black-on-white symbol with the mandatory 4-module quiet zone, so it scans
// reliably even when the dashboard around it is dark.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	qrECLevelL = 0
	qrECLevelM = 1

	qrMaxVersion = 10
	qrQuietZone  = 4
)

// qrBlockSpec describes the codeword layout of one (version, level): ecPer EC
// codewords for each of g1 blocks of d1 data codewords plus g2 blocks of d2.
type qrBlockSpec struct{ ecPer, g1, d1, g2, d2 int }

func (s qrBlockSpec) dataCodewords() int  { return s.g1*s.d1 + s.g2*s.d2 }
func (s qrBlockSpec) totalCodewords() int { return s.dataCodewords() + (s.g1+s.g2)*s.ecPer }

// qrSpecs[level][version] (index 0 unused), ISO/IEC 18004 table 9.
var qrSpecs = [2][qrMaxVersion + 1]qrBlockSpec{
	qrECLevelL: {
		{}, {7, 1, 19, 0, 0}, {10, 1, 34, 0, 0}, {15, 1, 55, 0, 0}, {20, 1, 80, 0, 0}, {26, 1, 108, 0, 0},
		{18, 2, 68, 0, 0}, {20, 2, 78, 0, 0}, {24, 2, 97, 0, 0}, {30, 2, 116, 0, 0}, {18, 2, 68, 2, 69},
	},
	qrECLevelM: {
		{}, {10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0}, {24, 2, 43, 0, 0},
		{16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37}, {26, 4, 43, 1, 44},
	},
}

// qrAlign[version] are the alignment-pattern centre coordinates.
var qrAlign = [qrMaxVersion + 1][]int{
	nil, nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
}

// qrFormatECBits are the two level bits in the format information (L=01, M=00).
var qrFormatECBits = [2]int{qrECLevelL: 1, qrECLevelM: 0}

// ---------------------------------------------------------------- GF(256)

var (
	gfExp [512]byte
	gfLog [256]int
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = i
		if x <<= 1; x&0x100 != 0 {
			x ^= 0x11D // x^8 + x^4 + x^3 + x^2 + 1
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[gfLog[a]+gfLog[b]]
}

// rsGenerator returns the monic generator polynomial of degree n,
// prod_{i<n}(x - a^i), highest-degree coefficient first (the leading 1 omitted).
func rsGenerator(n int) []byte {
	g := make([]byte, n)
	g[n-1] = 1
	root := byte(1)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			g[j] = gfMul(g[j], root)
			if j+1 < n {
				g[j] ^= g[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return g
}

// rsRemainder returns the n EC codewords of data.
func rsRemainder(data []byte, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		f := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, c := range gen {
			rem[i] ^= gfMul(c, f)
		}
	}
	return rem
}

// ---------------------------------------------------------------- the symbol

// qrCode is a finished symbol.
type qrCode struct {
	version int
	level   int
	mask    int
	size    int
	mod     [][]bool // mod[y][x] true = dark
	fn      [][]bool // fn[y][x] true = function module (not data)
}

// qrEncode encodes text in Byte mode with level M, falling back to L for
// payloads that need more room, using the smallest version that fits.
func qrEncode(text string) (*qrCode, error) {
	data := []byte(text)
	for _, level := range []int{qrECLevelM, qrECLevelL} {
		for v := 1; v <= qrMaxVersion; v++ {
			if len(data) <= qrByteCapacity(v, level) {
				return qrBuild(data, v, level), nil
			}
		}
	}
	return nil, fmt.Errorf("text of %d bytes is too long for a version-%d QR code (max %d bytes)",
		len(data), qrMaxVersion, qrByteCapacity(qrMaxVersion, qrECLevelL))
}

func qrCountBits(version int) int {
	if version <= 9 {
		return 8
	}
	return 16
}

// qrByteCapacity is how many bytes of Byte-mode data fit.
func qrByteCapacity(version, level int) int {
	bits := qrSpecs[level][version].dataCodewords()*8 - 4 - qrCountBits(version)
	return bits / 8
}

type bitBuf struct {
	b []byte
	n int // bits used
}

func (w *bitBuf) put(val, count int) {
	for i := count - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.b = append(w.b, 0)
		}
		if (val>>i)&1 == 1 {
			w.b[w.n/8] |= 0x80 >> (w.n % 8)
		}
		w.n++
	}
}

func qrBuild(data []byte, version, level int) *qrCode {
	spec := qrSpecs[level][version]

	// 1. data bit stream: mode 0100, character count, bytes, terminator, padding.
	var w bitBuf
	w.put(0x4, 4)
	w.put(len(data), qrCountBits(version))
	for _, c := range data {
		w.put(int(c), 8)
	}
	capBits := spec.dataCodewords() * 8
	if t := capBits - w.n; t > 4 {
		w.put(0, 4)
	} else {
		w.put(0, t)
	}
	for w.n%8 != 0 {
		w.put(0, 1)
	}
	for pad := 0; len(w.b) < spec.dataCodewords(); pad++ {
		w.b = append(w.b, [2]byte{0xEC, 0x11}[pad%2])
	}

	// 2. split into blocks, add Reed-Solomon EC to each, interleave.
	gen := rsGenerator(spec.ecPer)
	var dataBlocks, ecBlocks [][]byte
	off := 0
	for i := 0; i < spec.g1+spec.g2; i++ {
		n := spec.d1
		if i >= spec.g1 {
			n = spec.d2
		}
		blk := w.b[off : off+n]
		off += n
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}
	var stream []byte
	for i := 0; i < spec.d2 || i < spec.d1; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				stream = append(stream, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPer; i++ {
		for _, blk := range ecBlocks {
			stream = append(stream, blk[i])
		}
	}

	// 3. draw.
	q := newQR(version, level)
	q.drawFunctionPatterns()
	q.drawCodewords(stream)
	best, bestScore := 0, -1
	for m := 0; m < 8; m++ {
		q.applyMask(m)
		q.drawFormat(m)
		if s := q.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = m, s
		}
		q.applyMask(m) // XOR again: undo
	}
	q.applyMask(best)
	q.drawFormat(best)
	q.mask = best
	return q
}

func newQR(version, level int) *qrCode {
	size := 4*version + 17
	q := &qrCode{version: version, level: level, size: size}
	q.mod = make([][]bool, size)
	q.fn = make([][]bool, size)
	for i := range q.mod {
		q.mod[i] = make([]bool, size)
		q.fn[i] = make([]bool, size)
	}
	return q
}

func (q *qrCode) set(x, y int, dark bool) {
	q.mod[y][x] = dark
	q.fn[y][x] = true
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

func (q *qrCode) drawFunctionPatterns() {
	n := q.size
	// timing patterns
	for i := 0; i < n; i++ {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	// finder patterns with their white separators
	for _, c := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				d := max(abs(dx), abs(dy))
				q.set(x, y, d != 2 && d != 4)
			}
		}
	}
	// alignment patterns (not where they would hit a finder)
	pos := qrAlign[q.version]
	for i, cy := range pos {
		for j, cx := range pos {
			last := len(pos) - 1
			if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	// reserve the format areas and the version areas (real bits drawn later)
	q.drawFormat(0)
	q.drawVersion()
}

// bchRemainder returns the remainder of val*x^degree-of(poly) modulo poly.
func bchRemainder(val, poly, polyDeg int) int {
	rem := val << polyDeg
	for i := 14 + 4; i >= polyDeg; i-- { // generous upper bound for our 5/6-bit inputs
		if (rem>>i)&1 == 1 {
			rem ^= poly << (i - polyDeg)
		}
	}
	return rem
}

// qrFormatBits returns the 15-bit masked format information for (level, mask).
func qrFormatBits(level, mask int) int {
	data := qrFormatECBits[level]<<3 | mask
	return (data<<10 | bchRemainder(data, 0x537, 10)) ^ 0x5412
}

// qrVersionBits returns the 18-bit version information (versions >= 7).
func qrVersionBits(version int) int {
	return version<<12 | bchRemainder(version, 0x1F25, 12)
}

func (q *qrCode) drawFormat(mask int) {
	bits := qrFormatBits(q.level, mask)
	bit := func(i int) bool { return (bits>>i)&1 == 1 }
	n := q.size
	// first copy, around the top-left finder
	for i := 0; i <= 5; i++ {
		q.set(8, i, bit(i))
	}
	q.set(8, 7, bit(6))
	q.set(8, 8, bit(7))
	q.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, bit(i))
	}
	// second copy, split between the other two finders
	for i := 0; i < 8; i++ {
		q.set(n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, n-15+i, bit(i))
	}
	q.set(8, n-8, true) // the always-dark module
}

func (q *qrCode) drawVersion() {
	if q.version < 7 {
		return
	}
	bits := qrVersionBits(q.version)
	for i := 0; i < 18; i++ {
		b := (bits>>i)&1 == 1
		a, c := q.size-11+i%3, i/3
		q.set(a, c, b)
		q.set(c, a, b)
	}
}

// drawCodewords places the interleaved codeword stream in the zig-zag order
// (two-module-wide columns, right to left, alternating up and down, skipping
// the vertical timing column). Remainder bits stay light.
func (q *qrCode) drawCodewords(stream []byte) {
	i := 0
	for right := q.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < q.size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 { // upward column
					y = q.size - 1 - vert
				}
				if !q.fn[y][x] && i < len(stream)*8 {
					q.mod[y][x] = (stream[i>>3]>>(7-uint(i&7)))&1 == 1
					i++
				}
			}
		}
	}
}

func qrMaskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// applyMask XORs the mask over the data modules (applying it twice undoes it).
func (q *qrCode) applyMask(mask int) {
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; x++ {
			if !q.fn[y][x] && qrMaskBit(mask, x, y) {
				q.mod[y][x] = !q.mod[y][x]
			}
		}
	}
}

// penalty scores the symbol with the four ISO/IEC 18004 rules (lower is better).
func (q *qrCode) penalty() int {
	n := q.size
	at := func(x, y int, vertical bool) bool {
		if vertical {
			return q.mod[x][y]
		}
		return q.mod[y][x]
	}
	score := 0

	// N1: five or more same-colour modules in a row/column: 3 + (run-5).
	// N3: the finder-like pattern 1:1:3:1:1 with four light modules on a side: 40.
	pat1 := []bool{true, false, true, true, true, false, true, false, false, false, false}
	pat2 := []bool{false, false, false, false, true, false, true, true, true, false, true}
	for _, vertical := range []bool{false, true} {
		for a := 0; a < n; a++ {
			run := 1
			for b := 1; b <= n; b++ {
				if b < n && at(b, a, vertical) == at(b-1, a, vertical) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			for b := 0; b+11 <= n; b++ {
				m1, m2 := true, true
				for k := 0; k < 11; k++ {
					v := at(b+k, a, vertical)
					m1 = m1 && v == pat1[k]
					m2 = m2 && v == pat2[k]
				}
				if m1 {
					score += 40
				}
				if m2 {
					score += 40
				}
			}
		}
	}

	// N2: each 2x2 block of one colour: 3.
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if q.mod[y][x] {
				dark++
			}
			if x+1 < n && y+1 < n {
				c := q.mod[y][x]
				if c == q.mod[y][x+1] && c == q.mod[y+1][x] && c == q.mod[y+1][x+1] {
					score += 3
				}
			}
		}
	}

	// N4: deviation of the dark proportion from 50%, 10 points per full 5%.
	total := n * n
	score += abs(dark*20-total*10) / total * 10
	return score
}

// ---------------------------------------------------------------- rendering

// svg renders the symbol with a 4-module white quiet zone. Runs of dark
// modules in a row become one path segment each, which keeps the file small.
func (q *qrCode) svg() string {
	dim := q.size + 2*qrQuietZone
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %[1]d %[1]d" width="%[2]d" height="%[2]d" shape-rendering="crispEdges">`, dim, dim*8)
	fmt.Fprintf(&b, `<rect width="%[1]d" height="%[1]d" fill="#ffffff"/><path fill="#000000" d="`, dim)
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; {
			if !q.mod[y][x] {
				x++
				continue
			}
			start := x
			for x < q.size && q.mod[y][x] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", start+qrQuietZone, y+qrQuietZone, x-start, x-start)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// qrSVG encodes text and returns the SVG document.
func qrSVG(text string) (string, error) {
	if text == "" {
		return "", errors.New("nothing to encode")
	}
	q, err := qrEncode(text)
	if err != nil {
		return "", err
	}
	return q.svg(), nil
}

// handleQR serves GET /api/qr: the QR code of the ACTIVE tunnel's current
// public URL and nothing else. There is deliberately no parameter that selects
// the text, so the endpoint cannot be used to render arbitrary content.
func (m *Manager) handleQR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		jsonError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	st := m.Status()
	if !st.Connected || st.PublicURL == "" {
		w.Header().Set("Cache-Control", "no-store")
		jsonError(w, http.StatusNotFound, "no active tunnel: start one to get a QR code")
		return
	}
	svg, err := qrSVG(st.PublicURL)
	if err != nil {
		jsonError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/svg+xml")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(svg))
}
