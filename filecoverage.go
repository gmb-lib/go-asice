package asice

import (
	"archive/zip"
	"encoding/base64"
	"fmt"
	"hash"
	"io"
	"slices"
	"sort"
	"strings"
)

// ContainerCoverage says which of a container's files its signatures cover.
type ContainerCoverage struct {
	Signatures int            // signatures in the container; one file may hold several
	Files      []FileCoverage // the data objects, in container order
	Missing    []string       // names a signature has and the container has not, sorted
	// Unread counts the signature files of a form this library does not read
	// (CAdES, .p7s). Nothing is known of what they cover: they are not among
	// Signatures and change nothing in Files.
	Unread int
}

// NotCoveredByAll returns the names, in container order, of the files that at
// least one signature does not cover: it does not name the file, or names it
// with a digest that does not fit (a Changed file; see Altered). A signature that
// names a file with a digest that cannot be computed names it all the same.
// Without a signature no file is listed. Nil when there are none.
func (c ContainerCoverage) NotCoveredByAll() []string {
	var names []string
	for _, f := range c.Files {
		if f.Changed || f.Covered+f.Unchecked < c.Signatures {
			names = append(names, f.Name)
		}
	}

	return names
}

// Altered reports that the container is not what was signed: a file does not fit
// a signature that names it, or a name a signature has is not there.
func (c ContainerCoverage) Altered() bool {
	return len(c.Missing) > 0 || slices.ContainsFunc(c.Files, func(f FileCoverage) bool { return f.Changed })
}

// FileCoverage says how the signatures of a container stand to one of its files.
type FileCoverage struct {
	Name      string
	Covered   int  // signatures that name the file and whose digest fits
	Changed   bool // a signature names the file and its digest does not fit
	Unchecked int  // signatures that name the file with a digest that cannot be computed
}

// Coverage tells, for every file of a container, how many of its signatures
// cover it, and which names a signature has that no entry of the archive has.
// Only data objects are held against their digests: a reference to another entry,
// such as the mimetype or the manifest, is neither compared nor missing. A file is
// covered by a signature when the signature names it and the recorded digest
// fits its bytes. A digest of an unknown algorithm, or a digest over a
// transformed file that does not fit the file's own bytes, cannot be computed
// here: such a signature counts in Unchecked, unless another of its references
// to the file does not fit. It performs no signature verification.
//
// Coverage refuses what Inspect refuses, under the same Limits (DefaultLimits
// unless overridden via opts). Data objects are hashed as they are unpacked and
// not held.
func Coverage(container []byte, opts ...Option) (ContainerCoverage, error) {
	var none ContainerCoverage

	zr, b, err := openContainer(container, opts)
	if err != nil {
		return none, err
	}

	var (
		signatures []parsedSignature
		objects    []*zip.File
		unread     int
	)
	for _, f := range zr.File {
		switch {
		case f.Name == manifestPath:
			data, err := b.readXML(f)
			if err != nil {
				return none, err
			}
			if _, err := parseManifest(data, b.manifestRows(), &b.signatures); err != nil {
				return none, err
			}

		case isSignatureFile(f.Name):
			data, err := b.readXML(f)
			if err != nil {
				return none, err
			}
			parsed, _, err := readSignatures(f.Name, data, &b.signatures)
			if err != nil {
				return none, fmt.Errorf("%s: %w", f.Name, err)
			}
			signatures = append(signatures, parsed...)

		case isUnreadSignatureFile(f.Name):
			unread++

		case isDataObject(f.Name):
			if !safePath(f.Name) {
				return none, fmt.Errorf("%w: unsafe entry path %q", ErrInvalidContainer, f.Name)
			}
			objects = append(objects, f)
		}
	}

	refs := referencesByName(signatures)

	out := ContainerCoverage{Signatures: len(signatures), Unread: unread}
	for _, f := range objects {
		file, err := coverFile(f, refs[nameOf(f.Name)])
		if err != nil {
			return none, err
		}
		out.Files = append(out.Files, file)
	}

	// A folder entry is not the file a signature names.
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, "/") {
			delete(refs, nameOf(f.Name))
		}
	}
	for _, named := range refs {
		out.Missing = append(out.Missing, named[0].URI)
	}
	sort.Strings(out.Missing)

	return out, nil
}

// nameOf is entryName; a test counts the calls.
var nameOf = entryName

// namedRef is one reference to a name, with the signature it stands in.
type namedRef struct {
	Reference
	signature   int
	transformed bool
}

// referencesByName goes through the references once and gives each name, in the
// form names are compared in, the references to it in signature order.
func referencesByName(signatures []parsedSignature) map[string][]namedRef {
	refs := make(map[string][]namedRef)
	for s, ps := range signatures {
		for i, ref := range ps.refs {
			name := nameOf(ref.URI)
			refs[name] = append(refs[name], namedRef{Reference: ref, signature: s, transformed: ps.transformed[i]})
		}
	}

	return refs
}

// coverFile holds one data object against the references to its name.
func coverFile(f *zip.File, refs []namedRef) (FileCoverage, error) {
	out := FileCoverage{Name: f.Name}

	// One hash for every algorithm the signatures use for this file, all fed in
	// a single pass.
	hashes := make(map[string]hash.Hash)
	var writers []io.Writer
	for _, ref := range refs {
		if hashes[ref.Algorithm] != nil {
			continue
		}
		if h, err := newHash(ref.Algorithm); err == nil {
			hashes[ref.Algorithm] = h
			writers = append(writers, h)
		}
	}
	if len(writers) > 0 {
		if err := copyEntry(io.MultiWriter(writers...), f); err != nil {
			return FileCoverage{}, err
		}
	}
	digests := make(map[string]string, len(hashes))
	for algorithm, h := range hashes {
		digests[algorithm] = base64.StdEncoding.EncodeToString(h.Sum(nil))
	}

	// The references of one signature stand together.
	for i := 0; i < len(refs); {
		signature := refs[i].signature
		var changed, unchecked bool
		for ; i < len(refs) && refs[i].signature == signature; i++ {
			got, known := digests[refs[i].Algorithm]
			switch {
			case known && digestEqual(got, refs[i].DigestValue):
			case !known || refs[i].transformed:
				unchecked = true
			default:
				changed = true
			}
		}
		switch {
		case changed:
			out.Changed = true
		case unchecked:
			out.Unchecked++
		default:
			out.Covered++
		}
	}

	return out, nil
}

// copyEntry unpacks one entry into w. openContainer has bounded what the
// entries unpack to.
func copyEntry(w io.Writer, f *zip.File) error {
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("%w: open %q: %w", ErrInvalidContainer, f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(w, rc); err != nil { //nolint:gosec // bounded by openContainer
		return fmt.Errorf("%w: read %q: %w", ErrInvalidContainer, f.Name, err)
	}
	return nil
}
