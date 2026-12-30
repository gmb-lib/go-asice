package asice

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// usualSignatureRE matches the names signature files are given as a rule,
// META-INF/*signatures*.xml: a file of such a name has to hold a signature.
var usualSignatureRE = regexp.MustCompile(`^META-INF/[^/]*signatures[^/]*\.xml$`)

// signatureIndexRE captures the numeric index of a signature file named as this
// package names them. A bare "signatures.xml" (no digits) is treated as index 0.
var signatureIndexRE = regexp.MustCompile(`^META-INF/signatures(\d*)\.xml$`)

// signatureFileName returns the in-container path for the signature file at the
// given index, e.g. index 0 -> "META-INF/signatures0.xml".
func signatureFileName(index int) string {
	return fmt.Sprintf("%ssignatures%d.xml", metaInfDir, index)
}

// IsSignatureFile reports whether the European validator (DSS) takes an entry of
// this name for a signature file, in the XAdES form (.xml), which this library
// reads, or the CAdES form (.p7s), which it does not: under META-INF/, at any
// depth, with "signature" in the name and without "Manifest".
func IsSignatureFile(name string) bool {
	return isSignatureFile(name) || isUnreadSignatureFile(name)
}

// isSignatureFile reports whether an entry is a signature file of the XAdES form.
func isSignatureFile(name string) bool {
	return hasSignatureName(name, ".xml")
}

// isUnreadSignatureFile reports whether an entry is a signature file of a form
// this library does not read.
func isUnreadSignatureFile(name string) bool {
	return hasSignatureName(name, ".p7s")
}

func hasSignatureName(name, extension string) bool {
	return strings.HasPrefix(name, metaInfDir) && strings.HasSuffix(name, extension) &&
		strings.Contains(name, "signature") && !strings.Contains(name, "Manifest")
}

// readSignatures reads an entry that isSignatureFile takes. isSignature is false
// for XML without any ds:Signature under a name signature files are not usually
// given: such an entry is something else and is left alone.
func readSignatures(name string, data []byte, count *signatureCount) (parsed []parsedSignature, isSignature bool, err error) {
	parsed, err = scanSignatures(data, nil, count)
	if errors.Is(err, errNoSignatureElement) && !usualSignatureRE.MatchString(name) {
		return nil, false, nil
	}

	return parsed, true, err
}

// heldXML counts the XML that stands in a container already, so that what is
// added to it can be held to the bounds together with it.
func heldXML(zr *zip.Reader, limits Limits) (*signatureCount, error) {
	b := newBudget(limits)
	for _, f := range zr.File {
		if f.Name != manifestPath && !isSignatureFile(f.Name) {
			continue
		}
		data, err := b.readXML(f)
		if err != nil {
			return nil, err
		}
		if err := b.signatures.markup(data); err != nil {
			return nil, err
		}
	}

	return &b.signatures, nil
}

// written counts one more XML file of a container that is being written: a
// reader of it counts the same.
func (c *signatureCount) written(data []byte) error {
	if err := c.bytes(len(data)); err != nil {
		return err
	}

	return c.markup(data)
}

// nextSignatureIndex derives the next free signature-file index by scanning the
// existing entry names: it returns one past the highest index in use, or
// 0 if there are no signature files yet. Files named in another way leave the
// numbers free. The caller never supplies the index.
func nextSignatureIndex(names []string) int {
	next := 0
	for _, n := range names {
		m := signatureIndexRE.FindStringSubmatch(n)
		if m == nil {
			continue
		}
		idx := 0
		if m[1] != "" {
			idx, _ = strconv.Atoi(m[1])
		}
		if idx+1 > next {
			next = idx + 1
		}
	}
	return next
}

// wrapSignature serialises a single ds:Signature as a standalone
// META-INF/signatures*.xml: a XAdESSignatures root (ASiC namespace) wrapping the
// signature's verbatim bytes. The signature bytes are embedded unchanged —
// scanSignatures already made them namespace-complete — so the signed content
// is preserved exactly.
func wrapSignature(ps parsedSignature) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(xml.Header) // <?xml version="1.0" encoding="UTF-8"?>\n
	b.WriteString(`<asic:XAdESSignatures xmlns:asic="`)
	b.WriteString(nsXAdESSignatures)
	b.WriteString(`">`)
	b.Write(ps.raw)
	b.WriteString(`</asic:XAdESSignatures>`)
	return b.Bytes(), nil
}

// collectSignatures parses every supplied signature file and flattens them into
// one parsedSignature per top-level ds:Signature, in input order. A single file
// holding multiple signatures yields multiple entries (each gets its own
// signatures*.xml on assembly).
func collectSignatures(signatures []File, room *mergeRoom) ([]parsedSignature, error) {
	var all []parsedSignature
	count := newSignatureCount(room.limits)
	for _, sf := range signatures {
		if err := count.bytes(len(sf.Data)); err != nil {
			return nil, fmt.Errorf("signature %q: %w", sf.Name, err)
		}
		parsed, err := scanSignatures(sf.Data, room, &count)
		if err != nil {
			return nil, fmt.Errorf("signature %q: %w", sf.Name, err)
		}
		all = append(all, parsed...)
	}
	if len(all) == 0 {
		return nil, ErrNoSignatures
	}
	return all, nil
}
