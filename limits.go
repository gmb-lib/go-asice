package asice

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"math"
)

// Errors reported by the decompression limits.
// Wrap-aware: use errors.Is against these sentinels.
var (
	// ErrTooLarge: an entry's decompressed content, or the decompressed total
	// across all entries read, or the XML of an operation in bytes or elements,
	// exceeds the configured limit. Raised while
	// reading, so memory use stays bounded regardless of what the ZIP headers
	// claim.
	ErrTooLarge = errors.New("asice: decompressed content exceeds limit")
	// ErrTooManyEntries: the archive holds more entries than the configured
	// limit allows.
	ErrTooManyEntries = errors.New("asice: too many archive entries")
	// ErrTooManySignatures: the signature files hold more ds:Signature elements
	// than the configured limit allows.
	ErrTooManySignatures = errors.New("asice: too many signatures")
)

// Limits bounds the decompression work done while reading a container, so a
// crafted archive (a "zip bomb") cannot exhaust memory. Enforcement wraps the
// entry readers themselves — the ZIP headers' declared sizes are never trusted.
type Limits struct {
	// MaxEntryBytes caps the decompressed size of any single entry read.
	MaxEntryBytes int64
	// MaxTotalBytes caps the decompressed size summed across all entries read
	// in one operation.
	MaxTotalBytes int64
	// MaxEntries caps the number of entries the archive may hold, and with that
	// the rows of its manifest: one for each, and one for the container itself.
	MaxEntries int
	// MaxSignatures caps the ds:Signature elements read in one operation, over
	// all its signature files.
	MaxSignatures int
	// MaxXMLBytes caps the bytes of the signature files and the manifest, summed
	// across all that one operation reads as XML. A signature may carry large
	// revocation lists: one of 34 MB is known. Lower it where anybody may send a
	// file and such a signature need not be read.
	MaxXMLBytes int64
	// MaxXMLElements caps the XML elements and attributes in those files, the
	// two added up and summed the same way. They are counted from the bytes,
	// before a file is decoded.
	MaxXMLElements int
}

// DefaultLimits is applied when no Option overrides it: generous for real
// containers, fatal for decompression bombs.
var DefaultLimits = Limits{
	MaxEntryBytes:  64 << 20,  // 64 MiB
	MaxTotalBytes:  128 << 20, // 128 MiB
	MaxEntries:     512,
	MaxSignatures:  1000,
	MaxXMLBytes:    48 << 20, // 48 MiB
	MaxXMLElements: 100_000,
}

// Option tunes how a container is read. The container-reading entry points
// (Inspect, DataObjects, ExtractSignatures, AddSignature, CoSign, AddDocuments,
// Sniff) accept options; with none given they read under DefaultLimits.
type Option func(*Limits)

// WithLimits overrides the default read limits. A non-positive field keeps its
// default, so a caller raising one limit does not silently disable the others.
func WithLimits(l Limits) Option {
	return func(eff *Limits) {
		if l.MaxEntryBytes > 0 {
			eff.MaxEntryBytes = l.MaxEntryBytes
		}
		if l.MaxTotalBytes > 0 {
			eff.MaxTotalBytes = l.MaxTotalBytes
		}
		if l.MaxEntries > 0 {
			eff.MaxEntries = l.MaxEntries
		}
		if l.MaxSignatures > 0 {
			eff.MaxSignatures = l.MaxSignatures
		}
		if l.MaxXMLBytes > 0 {
			eff.MaxXMLBytes = l.MaxXMLBytes
		}
		if l.MaxXMLElements > 0 {
			eff.MaxXMLElements = l.MaxXMLElements
		}
	}
}

// effectiveLimits resolves the options against the defaults.
func effectiveLimits(opts []Option) Limits {
	eff := DefaultLimits
	for _, o := range opts {
		o(&eff)
	}
	return eff
}

// signatureCount counts what one operation reads as XML: the ds:Signature
// elements, all elements and attributes, and the bytes.
type signatureCount struct {
	limit, n               int
	mostElements, elements int
	mostBytes, bytesLeft   int64
}

func newSignatureCount(lim Limits) signatureCount {
	return signatureCount{
		limit:        lim.MaxSignatures,
		mostElements: lim.MaxXMLElements,
		mostBytes:    lim.MaxXMLBytes,
		bytesLeft:    lim.MaxXMLBytes,
	}
}

// markup counts the elements and attributes of data, which is to be read as
// XML, before it is decoded.
func (c *signatureCount) markup(data []byte) error {
	if c.mostElements <= 0 {
		return nil
	}
	left := c.mostElements - c.elements
	n := countMarkup(data, left)
	if n > left {
		return fmt.Errorf("%w: more than %d XML elements and attributes", ErrTooLarge, c.mostElements)
	}
	c.elements += n

	return nil
}

// bytes counts n more bytes that are to be read as XML.
func (c *signatureCount) bytes(n int) error {
	if c.mostBytes <= 0 {
		return nil
	}
	if int64(n) > c.bytesLeft {
		return c.tooManyBytes()
	}
	c.bytesLeft -= int64(n)

	return nil
}

func (c *signatureCount) tooManyBytes() error {
	return fmt.Errorf("%w: more than %d bytes of XML", ErrTooLarge, c.mostBytes)
}

// take counts one more, before anything of it is kept.
func (c *signatureCount) take() error {
	c.n++
	if c.limit > 0 && c.n > c.limit {
		return fmt.Errorf("%w: more than %d", ErrTooManySignatures, c.limit)
	}

	return nil
}

// budget tracks what is left of the limits across the entries read in one
// operation.
type budget struct {
	limits     Limits
	remaining  int64
	signatures signatureCount
}

func newBudget(lim Limits) *budget {
	return &budget{limits: lim, remaining: lim.MaxTotalBytes, signatures: newSignatureCount(lim)}
}

// manifestRows is how many rows a manifest may have: one for every entry the
// archive may hold and one for the container itself. Zero is no bound.
func (b *budget) manifestRows() int {
	if b.limits.MaxEntries <= 0 {
		return 0
	}

	return b.limits.MaxEntries + 1
}

// checkArchive validates whole-archive properties (entry count) up front.
func (b *budget) checkArchive(zr *zip.Reader) error {
	if b.limits.MaxEntries > 0 && len(zr.File) > b.limits.MaxEntries {
		return fmt.Errorf("%w: %d entries (limit %d)", ErrTooManyEntries, len(zr.File), b.limits.MaxEntries)
	}
	return nil
}

// readXML is readEntry for an entry that is read as XML: it counts in the bytes
// of XML too, and no more of it is unpacked than they leave room for.
func (b *budget) readXML(f *zip.File) ([]byte, error) {
	if b.signatures.mostBytes <= 0 {
		return b.readEntry(f)
	}
	data, err := b.readUpTo(f, b.signatures.bytesLeft)
	if err != nil {
		return nil, err
	}

	return data, b.signatures.bytes(len(data))
}

// readEntry decompresses one entry under the per-entry cap and the shared
// total budget, rejecting unsafe paths. It reads at most one byte past the
// applicable limit, so memory stays bounded even when headers lie.
func (b *budget) readEntry(f *zip.File) ([]byte, error) {
	return b.readUpTo(f, -1)
}

// readUpTo is readEntry with one more cap on the entry; -1 is none.
func (b *budget) readUpTo(f *zip.File, most int64) ([]byte, error) {
	if !safePath(f.Name) {
		return nil, fmt.Errorf("%w: unsafe entry path %q", ErrInvalidContainer, f.Name)
	}
	limit := int64(-1) // -1 = unlimited
	if b.limits.MaxEntryBytes > 0 {
		limit = b.limits.MaxEntryBytes
	}
	if b.limits.MaxTotalBytes > 0 && (limit < 0 || b.remaining < limit) {
		limit = b.remaining
	}
	xmlBound := most >= 0 && (limit < 0 || most < limit)
	if xmlBound {
		limit = most
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: open %q: %w", ErrInvalidContainer, f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	var r io.Reader = rc
	// One byte past the limit tells that there is more; past the highest limit
	// there is no such byte.
	if limit >= 0 && limit < math.MaxInt64 {
		r = io.LimitReader(rc, limit+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %w", ErrInvalidContainer, f.Name, err)
	}
	if limit >= 0 && int64(len(data)) > limit {
		if xmlBound {
			return nil, fmt.Errorf("entry %q: %w", f.Name, b.signatures.tooManyBytes())
		}
		return nil, fmt.Errorf("%w: entry %q", ErrTooLarge, f.Name)
	}
	if b.limits.MaxTotalBytes > 0 {
		b.remaining -= int64(len(data))
	}
	return data, nil
}
