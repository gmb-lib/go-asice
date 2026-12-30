package asice

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

// Reference is a single ds:Reference to an external data object, extracted from
// a XAdES signature's SignedInfo. Same-document references (URIs beginning with
// "#", e.g. the SignedProperties or KeyInfo references) are not data objects and
// are excluded.
type Reference struct {
	URI         string // decoded data-object filename (container-relative)
	Algorithm   string // ds:DigestMethod Algorithm URI
	DigestValue string // ds:DigestValue, base64 as recorded in the signature
}

// parsedSignature is a top-level ds:Signature found in a signature file. refs
// are the data-object references it covers, and transformed says for each of
// them whether it carries ds:Transforms. raw is set only when the signature is
// read to be merged: the verbatim, namespace-complete
// <ds:Signature>...</ds:Signature>, ready to embed unchanged inside a
// XAdESSignatures wrapper — preserving the signed bytes exactly.
type parsedSignature struct {
	raw         []byte
	refs        []Reference
	transformed []bool
}

// maxDepth bounds how deep the elements of a signature file may nest; signatures
// as they are written stay far below it.
const maxDepth = 256

// errNoSignatureElement is the fault of XML that holds no ds:Signature.
var errNoSignatureElement = fmt.Errorf("%w: no ds:Signature element found", ErrMalformedXAdES)

// mergeRoom is what the Limits leave for the signature files a merge writes.
type mergeRoom struct {
	limits Limits
	bytes  int64
	files  int
}

// newMergeRoom is the room beside the entries a container already has.
func newMergeRoom(limits Limits, entries int) *mergeRoom {
	// What a merge writes is read as XML again.
	bytes := min(limits.MaxTotalBytes, limits.MaxXMLBytes)

	return &mergeRoom{limits: limits, bytes: bytes, files: limits.MaxEntries - entries}
}

// file takes the place of one more signature file.
func (r *mergeRoom) file() error {
	if r.limits.MaxEntries <= 0 {
		return nil
	}
	if r.files <= 0 {
		return fmt.Errorf("%w: more signatures than %d entries leave room for", ErrTooManyEntries, r.limits.MaxEntries)
	}
	r.files--

	return nil
}

// fits reports whether a signature file of n bytes is within the limits.
func (r *mergeRoom) fits(n int64) error {
	if r.limits.MaxEntryBytes > 0 && n > r.limits.MaxEntryBytes || r.limits.MaxTotalBytes > 0 && n > r.bytes {
		return fmt.Errorf("%w: a merged signature", ErrTooLarge)
	}

	return nil
}

// parseSignatures reads a XAdES signature file and returns the references of
// every top-level ds:Signature in it. A "top-level" signature is one not nested
// inside another ds:Signature (which would be a countersignature — out of
// scope). The input may be a bare ds:Signature, a XAdESSignatures wrapper, or any
// tree that contains them.
func parseSignatures(data []byte) ([]parsedSignature, error) {
	count := newSignatureCount(DefaultLimits)

	return scanSignatures(data, nil, &count)
}

// scanSignatures is parseSignatures; with room given, every signature also gets
// its own bytes, made complete with the namespaces it stood under.
//
// count is of the whole operation: the elements and attributes of data are taken
// of it before data is decoded, and every ds:Signature, one inside another too,
// takes one of the signatures. The bytes of data are counted by the caller.
//
// It uses a streaming decoder, so the signature bytes themselves are never
// re-serialised and the canonicalised SignedInfo the signature covers is
// preserved exactly.
func scanSignatures(data []byte, room *mergeRoom, count *signatureCount) ([]parsedSignature, error) {
	if err := count.markup(data); err != nil {
		return nil, err
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	// Tolerate declared non-UTF-8 charsets by passing bytes through unchanged;
	// XAdES is UTF-8 in practice and the data we read (URIs, base64 digests) is
	// ASCII regardless.
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }

	var (
		out         []parsedSignature
		scope       = namespaceScope{}
		depth       int
		startOfNext int64

		reader    *signatureReader // of the signature the walk is inside of
		sigDepth  int
		sigStart  int64
		inherited map[string]string
		sigOwn    map[string]string
	)

	for {
		tokStart := startOfNext
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformedXAdES, err)
		}
		tokEnd := dec.InputOffset()
		startOfNext = tokEnd

		switch t := tok.(type) {
		case xml.StartElement:
			if depth == maxDepth {
				return nil, malformed("elements nested too deep")
			}
			var decls map[string]string
			if room != nil {
				decls = collectDecls(t)
			}
			isSignature := t.Name.Local == "Signature" && t.Name.Space == nsDSig
			if isSignature {
				if err := count.take(); err != nil {
					return nil, err
				}
			}
			if reader == nil && isSignature {
				reader, sigDepth, sigStart = &signatureReader{}, depth, tokStart
				if room != nil {
					// Before the scope is copied: this bounds how often it is.
					if err := room.file(); err != nil {
						return nil, err
					}
					sigOwn, inherited = decls, scope.current()
				}
			}
			if reader != nil {
				if err := reader.start(t); err != nil {
					return nil, err
				}
			}
			if room != nil {
				scope.push(decls)
			}
			depth++

		case xml.CharData:
			if reader != nil {
				reader.text(t)
			}

		case xml.EndElement:
			depth--
			if room != nil {
				scope.pop()
			}
			if reader == nil {
				continue
			}
			if err := reader.end(); err != nil {
				return nil, err
			}
			if depth != sigDepth {
				continue
			}
			sig := parsedSignature{refs: reader.refs, transformed: reader.transformed}
			if room != nil {
				raw := data[sigStart:tokEnd]
				if k := bytes.IndexByte(raw, '<'); k > 0 {
					raw = raw[k:] // drop any whitespace before the start tag
				}
				if sig.raw, err = room.complete(raw, inherited, sigOwn); err != nil {
					return nil, err
				}
			}
			out = append(out, sig)
			reader = nil
		}
	}

	if len(out) == 0 {
		return nil, errNoSignatureElement
	}

	return out, nil
}

// complete makes a signature's bytes namespace-complete, within the room left.
func (r *mergeRoom) complete(raw []byte, inherited, own map[string]string) ([]byte, error) {
	// What it will at least come to, before anything is built.
	least := int64(len(raw))
	for p, u := range inherited {
		if _, redeclared := own[p]; !redeclared {
			least += int64(len(p) + len(u))
		}
	}
	if err := r.fits(least); err != nil {
		return nil, err
	}

	out := injectNamespaces(raw, inherited, own)
	if err := r.fits(int64(len(out))); err != nil {
		return nil, err
	}
	r.bytes -= int64(len(out))

	return out, nil
}

// namespaceScope holds the namespace declarations in force while a document is
// walked: for each prefix ("" is the default namespace) what the elements the
// walk is inside of declared, the nearest last.
type namespaceScope struct {
	values map[string][]string
	open   []map[string]string // the declarations of each open element
}

func (s *namespaceScope) push(decls map[string]string) {
	s.open = append(s.open, decls)
	for p, u := range decls {
		if s.values == nil {
			s.values = make(map[string][]string)
		}
		s.values[p] = append(s.values[p], u)
	}
}

func (s *namespaceScope) pop() {
	top := len(s.open) - 1
	for p := range s.open[top] {
		if n := len(s.values[p]); n > 1 {
			s.values[p] = s.values[p][:n-1]
		} else {
			delete(s.values, p)
		}
	}
	s.open = s.open[:top]
}

// current is the prefix->URI map in force, nearer declarations overriding.
func (s *namespaceScope) current() map[string]string {
	out := make(map[string]string, len(s.values))
	for p, u := range s.values {
		out[p] = u[len(u)-1]
	}

	return out
}

// collectDecls returns the namespace declarations (xmlns / xmlns:*) on a start
// element.
func collectDecls(t xml.StartElement) map[string]string {
	var m map[string]string
	for _, a := range t.Attr {
		var prefix string
		switch {
		case a.Name.Space == "xmlns":
			prefix = a.Name.Local // xmlns:prefix
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			prefix = "" // default namespace
		default:
			continue
		}
		if m == nil {
			m = make(map[string]string)
		}
		m[prefix] = a.Value
	}
	return m
}

// injectNamespaces adds the namespace declarations a signature relied on in its
// original document but that its new XAdESSignatures wrapper does not provide,
// so its namespace context survives being re-wrapped. The signature bytes are
// otherwise untouched. (For exclusive-C14N signatures — the XAdES norm —
// unused declarations are invisible to the canonical form anyway; this handles
// the inclusive case and keeps the element well-formed.)
func injectNamespaces(raw []byte, inherited, own map[string]string) []byte {
	provided := map[string]string{"asic": nsXAdESSignatures} // our wrapper declares this

	var add []string
	for p, u := range inherited {
		if _, redeclared := own[p]; redeclared {
			continue
		}
		if provided[p] == u {
			continue
		}
		add = append(add, p)
	}
	if len(add) == 0 {
		return raw
	}
	sort.Strings(add)

	var ins bytes.Buffer
	for _, p := range add {
		ins.WriteByte(' ')
		if p == "" {
			ins.WriteString(`xmlns="`)
		} else {
			ins.WriteString("xmlns:")
			ins.WriteString(p)
			ins.WriteString(`="`)
		}
		_ = xml.EscapeText(&ins, []byte(inherited[p]))
		ins.WriteByte('"')
	}

	// Insert right after the start-tag element name.
	i := 1 // raw[0] == '<'
	for i < len(raw) {
		switch raw[i] {
		case ' ', '\t', '\n', '\r', '>', '/':
			out := make([]byte, 0, len(raw)+ins.Len())
			out = append(out, raw[:i]...)
			out = append(out, ins.Bytes()...)
			return append(out, raw[i:]...)
		}
		i++
	}
	return raw
}

// What an element of a signature is by its place, which decides how its
// children are read.
type sigPlace int

const (
	elsewhere      sigPlace = iota // nothing in it is read, a signature excepted
	inSignature                    // a ds:Signature
	inSignedInfo                   // the ds:SignedInfo of a signature
	inReference                    // a ds:Reference of it
	inDigestMethod                 // the ds:DigestMethod of a reference
	inDigestValue                  // the ds:DigestValue of a reference
	inTransforms                   // the ds:Transforms of a reference
)

// openElement is one element the walk is inside of.
type openElement struct {
	place sigPlace
	infos int // of a signature: its SignedInfo elements
	files int // of a signature: its references to files
}

// openRefElement is the reference the walk is inside of.
type openRefElement struct {
	uri, algorithm             string
	value                      strings.Builder
	methods, values, transform int
}

func malformed(why string) error {
	return fmt.Errorf("%w: %s", ErrMalformedXAdES, why)
}

// plainAttr returns the value of the attribute that has this name and no
// namespace, empty when there is none. A name written twice has no one value.
func plainAttr(e xml.StartElement, local string) (string, error) {
	var value string
	found := false
	for _, a := range e.Attr {
		if a.Name.Space != "" || a.Name.Local != local {
			continue
		}
		if found {
			return "", malformed("an attribute stands twice")
		}
		value, found = a.Value, true
	}

	return value, nil
}

// signatureReader reads the external data-object references of a single
// ds:Signature (those in its SignedInfo whose URI is not a same-document
// fragment) from the tokens of the signature.
//
// Only what a signature verifier takes for signed is read: the references of the
// one ds:SignedInfo that is a direct child, in the XML-DSIG namespace all the
// way. What it would read in another way, or not at all, is refused with
// ErrMalformedXAdES or left out. A signature inside this one, such as a
// countersignature, is held to the same and may name no file: one that did would
// be a signature of its own to some readers and none to others.
type signatureReader struct {
	open        []openElement
	ref         openRefElement
	refs        []Reference
	transformed []bool // for each of refs, whether it carries ds:Transforms
}

// start takes the start of the signature itself or of an element inside it.
func (r *signatureReader) start(t xml.StartElement) (err error) {
	name := ""
	if t.Name.Space == nsDSig {
		name = t.Name.Local
	}
	parent := elsewhere
	if len(r.open) > 0 {
		parent = r.open[len(r.open)-1].place
	}

	place := elsewhere
	switch {
	case parent == inSignedInfo:
		switch name {
		case "CanonicalizationMethod", "SignatureMethod":
		case "Reference":
			place, r.ref = inReference, openRefElement{}
			if r.ref.uri, err = plainAttr(t, "URI"); err != nil {
				return err
			}
		default:
			return malformed("SignedInfo holds an element that is not part of it")
		}
	case parent == inReference:
		switch name {
		case "DigestMethod":
			place = inDigestMethod
			r.ref.methods++
			if r.ref.algorithm, err = plainAttr(t, "Algorithm"); err != nil {
				return err
			}
		case "DigestValue":
			place = inDigestValue
			r.ref.values++
		case "Transforms":
			place = inTransforms
			r.ref.transform++
		default:
			return malformed("a Reference holds an element that is not part of it")
		}
	case parent == inDigestValue:
		return malformed("a DigestValue holds an element")
	case name == "Signature":
		place = inSignature
	case name == "SignedInfo" && parent == inSignature:
		place = inSignedInfo
		r.open[len(r.open)-1].infos++
	}
	r.open = append(r.open, openElement{place: place})

	return nil
}

// text takes character data.
func (r *signatureReader) text(t xml.CharData) {
	if len(r.open) > 0 && r.open[len(r.open)-1].place == inDigestValue {
		r.ref.value.Write(t)
	}
}

// end takes the end of the element started last.
func (r *signatureReader) end() error {
	closed := r.open[len(r.open)-1]
	r.open = r.open[:len(r.open)-1]

	switch closed.place {
	case inSignature:
		if closed.infos != 1 {
			return malformed("a signature has not exactly one SignedInfo")
		}
		if len(r.open) > 0 && closed.files > 0 {
			return malformed("a signature inside another names a file")
		}
	case inReference:
		if r.ref.methods != 1 || r.ref.values != 1 || r.ref.transform > 1 {
			return malformed("a Reference is not in its form")
		}
		// Same-document references (SignedProperties, KeyInfo, ...) start with
		// "#" or are empty; they are not data objects.
		if r.ref.uri == "" || strings.HasPrefix(r.ref.uri, "#") {
			break
		}
		// The reference stands in a SignedInfo, that in its signature.
		r.open[len(r.open)-2].files++
		if len(r.open) == 2 {
			r.refs = append(r.refs, Reference{
				URI:         decodeURI(r.ref.uri),
				Algorithm:   r.ref.algorithm,
				DigestValue: strings.TrimSpace(r.ref.value.String()),
			})
			r.transformed = append(r.transformed, r.ref.transform == 1)
		}
	}

	return nil
}

// decodeURI turns a ds:Reference URI into a container-relative filename:
// percent-decoded, with any leading "./" stripped.
func decodeURI(uri string) string {
	if dec, err := url.PathUnescape(uri); err == nil {
		uri = dec
	}
	return strings.TrimPrefix(uri, "./")
}

// CheckReferences verifies that every supplied signature references exactly the
// supplied documents: same count, same filenames, and a matching SHA-2 digest
// for each document (pillar 6.1). It performs no cryptographic signature
// verification — only hashing and XML reading.
//
// On mismatch it returns an error wrapping one of ErrFileCountMismatch,
// ErrFilenameMismatch, or ErrDigestMismatch (or ErrMalformedXAdES /
// ErrUnsupportedDigest while parsing). A signature that names a document with a
// SHA-1 digest is refused with ErrSHA1Digest, which errors.Is also takes for
// ErrUnsupportedDigest, whether or not the digest fits. Two documents of one
// name ("a.pdf" and "./a.pdf" are one) return an error wrapping
// ErrBadDocumentName.
func CheckReferences(docs, signatures []File) error {
	if len(docs) == 0 {
		return ErrNoDocuments
	}
	if len(signatures) == 0 {
		return ErrNoSignatures
	}

	byName := make(map[string]File, len(docs))
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		if seen[entryName(d.Name)] {
			return fmt.Errorf("%w: duplicate %q", ErrBadDocumentName, d.Name)
		}
		seen[entryName(d.Name)] = true
		byName[d.Name] = d
	}

	digests := fileDigests{}
	count := newSignatureCount(DefaultLimits)
	for _, sf := range signatures {
		if err := count.bytes(len(sf.Data)); err != nil {
			return fmt.Errorf("signature %q: %w", sf.Name, err)
		}
		parsed, err := scanSignatures(sf.Data, nil, &count)
		if err != nil {
			return fmt.Errorf("signature %q: %w", sf.Name, err)
		}
		for _, ps := range parsed {
			if err := checkSignatureRefs(sf.Name, ps.refs, byName, digests); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkSignatureRefs compares one signature's data-object references against the
// provided documents.
func checkSignatureRefs(sigName string, refs []Reference, byName map[string]File, digests fileDigests) error {
	// Count: distinct referenced names vs distinct provided names.
	refNames := distinctNames(refs)
	if len(refNames) != len(byName) {
		return fmt.Errorf("%w: signature %q references %d data object(s), %d document(s) provided",
			ErrFileCountMismatch, sigName, len(refNames), len(byName))
	}

	// Filenames: every reference must name a provided document, and vice versa.
	for name := range refNames {
		if _, ok := byName[name]; !ok {
			return fmt.Errorf("%w: signature %q references %q, which was not provided",
				ErrFilenameMismatch, sigName, name)
		}
	}
	for name := range byName {
		if !refNames[name] {
			return fmt.Errorf("%w: document %q is not referenced by signature %q",
				ErrFilenameMismatch, name, sigName)
		}
	}

	// Digests: each reference's recorded digest must match the document bytes.
	for _, ref := range refs {
		doc := byName[ref.URI]
		if ref.Algorithm == digestSHA1 {
			return fmt.Errorf("signature %q, reference %q: %w", sigName, ref.URI, ErrSHA1Digest)
		}
		got, err := digests.of(ref.Algorithm, doc)
		if err != nil {
			return fmt.Errorf("signature %q, reference %q: %w", sigName, ref.URI, err)
		}
		if !digestEqual(got, ref.DigestValue) {
			return fmt.Errorf("%w: document %q does not match the digest in signature %q",
				ErrDigestMismatch, ref.URI, sigName)
		}
	}
	return nil
}

// hashFile is digestBase64; a test counts the calls.
var hashFile = digestBase64

// fileDigests keeps the digests taken of files, by algorithm and name, so that
// many references to one file hash it once.
type fileDigests map[[2]string]string

func (d fileDigests) of(algorithm string, f File) (string, error) {
	key := [2]string{algorithm, f.Name}
	if got, ok := d[key]; ok {
		return got, nil
	}
	got, err := hashFile(algorithm, f.Data)
	if err == nil {
		d[key] = got
	}

	return got, err
}

// distinctNames returns the set of referenced data-object names.
func distinctNames(refs []Reference) map[string]bool {
	set := make(map[string]bool, len(refs))
	for _, r := range refs {
		set[r.URI] = true
	}
	return set
}

// digestEqual compares two base64 digest strings, tolerating differences in
// internal whitespace (some signers wrap DigestValue across lines).
func digestEqual(a, b string) bool {
	return stripSpace(a) == stripSpace(b)
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
}

// sortedNames returns the keys of a name set, sorted — used for deterministic
// output and error messages.
func sortedNames(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
