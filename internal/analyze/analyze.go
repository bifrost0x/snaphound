// Package analyze derives content properties from a byte stream without
// keeping the stream: digest, entropy profile, file type and sensitive-data hits.
package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"math"
)

const (
	blockSize = 64 << 10
	headSize  = 1 << 20

	// HighEntropy is the per-block threshold above which data is
	// indistinguishable from ciphertext or well-compressed data.
	HighEntropy = 7.9
)

// Result describes one file's content.
type Result struct {
	SHA256  string
	Size    int64
	Entropy float64 // Shannon entropy of the whole file, bits per byte
	// HighFraction is the share of 64 KiB blocks at or above HighEntropy.
	// It catches intermittent encryption that whole-file entropy dilutes.
	HighFraction float64
	Type         Type
	Sensitive    map[string]int
	// Excerpts shows, per category in Sensitive, where the first hit stands.
	// The hit and what could be one are masked.
	Excerpts map[string]string
}

// Analyzer is an io.Writer that accumulates a Result.
type Analyzer struct {
	h         hash.Hash
	size      int64
	total     [256]uint64
	block     [256]uint32
	blockFill int
	blocks    int
	highBlk   int
	head      []byte
	sensitive bool
	// doc keeps a document whole, so that its text can be taken out.
	doc     []byte
	keepDoc bool
}

// Named tells the Analyzer which file it reads, before the first Write. An
// office document or a PDF is then read for sensitive data too.
func (a *Analyzer) Named(name string) {
	a.keepDoc = a.sensitive && IsDocument(name)
}

// New returns an Analyzer. When sensitive is true the first mebibyte of
// text-like files is inspected for sensitive data patterns.
func New(sensitive bool) *Analyzer {
	return &Analyzer{h: sha256.New(), sensitive: sensitive}
}

func (a *Analyzer) Write(p []byte) (int, error) {
	n := len(p)
	a.h.Write(p)
	a.size += int64(n)

	if a.keepDoc {
		if len(a.doc)+n > docLimit {
			a.keepDoc, a.doc = false, nil
		} else {
			a.doc = append(a.doc, p...)
		}
	}
	if want := a.headLimit() - len(a.head); want > 0 {
		if want > n {
			want = n
		}
		a.head = append(a.head, p[:want]...)
	}

	for len(p) > 0 {
		take := blockSize - a.blockFill
		if take > len(p) {
			take = len(p)
		}
		for _, b := range p[:take] {
			a.block[b]++
		}
		a.blockFill += take
		p = p[take:]
		if a.blockFill == blockSize {
			a.flushBlock()
		}
	}
	return n, nil
}

func (a *Analyzer) headLimit() int {
	if !a.sensitive {
		return sniffLen
	}
	if len(a.head) >= sniffLen && !looksTextual(a.head[:sniffLen]) {
		return sniffLen
	}
	return headSize
}

func (a *Analyzer) flushBlock() {
	if a.blockFill == 0 {
		return
	}
	// Short tails cannot reach high entropy on their own merits; a block
	// needs enough samples for the estimate to be meaningful.
	if a.blockFill >= 4096 {
		a.blocks++
		if entropy32(&a.block, a.blockFill) >= HighEntropy {
			a.highBlk++
		}
	}
	for i, c := range a.block {
		a.total[i] += uint64(c)
		a.block[i] = 0
	}
	a.blockFill = 0
}

// Finish returns the accumulated result. The Analyzer must not be reused.
func (a *Analyzer) Finish(name string) Result {
	a.flushBlock()
	r := Result{
		SHA256: hex.EncodeToString(a.h.Sum(nil)),
		Size:   a.size,
		Type:   Detect(a.head),
	}
	if a.size > 0 {
		r.Entropy = entropy64(&a.total, a.size)
	}
	if a.blocks > 0 {
		r.HighFraction = float64(a.highBlk) / float64(a.blocks)
	}
	text := a.head
	if a.keepDoc {
		text = DocumentText(name, a.doc)
	}
	if secrets, numbers := SensitiveIn(name); a.sensitive && secrets && (a.keepDoc || r.Type.Class == ClassText) {
		r.Sensitive = FindSensitive(text)
		if !numbers {
			delete(r.Sensitive, SensIBAN)
			delete(r.Sensitive, SensCard)
		}
		for category := range r.Sensitive {
			if r.Excerpts == nil {
				r.Excerpts = map[string]string{}
			}
			r.Excerpts[category] = Excerpt(text, category)
		}
	}
	return r
}

func entropy32(hist *[256]uint32, n int) float64 {
	var e float64
	fn := float64(n)
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) / fn
		e -= p * math.Log2(p)
	}
	return e
}

func entropy64(hist *[256]uint64, n int64) float64 {
	var e float64
	fn := float64(n)
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) / fn
		e -= p * math.Log2(p)
	}
	return e
}
