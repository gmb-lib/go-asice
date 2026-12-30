package asice

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// ExtractSignatures returns the signature files (XAdES, see IsSignatureFile) of a container,
// including a fileless one. The returned File.Data is suitable to pass to
// AddSignature.
//
// The container is read under the decompression Limits (DefaultLimits unless
// overridden via opts).
func ExtractSignatures(container []byte, opts ...Option) ([]File, error) {
	zr, b, err := openContainer(container, opts)
	if err != nil {
		return nil, err
	}

	var sigs []File
	for _, f := range zr.File {
		if !isSignatureFile(f.Name) {
			continue
		}
		data, err := b.readXML(f)
		if err != nil {
			return nil, err
		}
		// Under another name than the usual ones, it is looked into; under a
		// usual one, its elements and attributes are counted all the same.
		if usualSignatureRE.MatchString(f.Name) {
			if err := b.signatures.markup(data); err != nil {
				return nil, err
			}
		} else {
			_, isSignature, err := readSignatures(f.Name, data, &b.signatures)
			if errors.Is(err, ErrTooManySignatures) || errors.Is(err, ErrTooLarge) {
				return nil, err
			}
			if !isSignature {
				continue
			}
		}
		sigs = append(sigs, File{Name: f.Name, Data: data})
	}

	if len(sigs) == 0 {
		return nil, ErrNoSignatures
	}
	return sigs, nil
}

// CoSign adds the signature(s) carried by a fileless container — the hash-only
// result a signing service returns when it never held the file bytes — as
// parallel co-signature(s) on an existing, complete container, returning the
// updated container. It is the one-call form of ExtractSignatures followed by
// AddSignature, so the caller never has to crack the fileless result itself.
//
// The co-signature(s) must reference exactly the data objects the original
// container already holds (same filenames and digests); otherwise an error
// wrapping ErrSignatureTargetMismatch is returned, and a SHA-1 digest of a file
// in a co-signature is refused with ErrSHA1Digest. The original's data objects
// and prior signatures are copied byte-for-byte, so previously valid signatures
// remain valid, and each added signature file is given the next free index.
func CoSign(original, fileless []byte, opts ...Option) ([]byte, error) {
	sigs, err := ExtractSignatures(fileless, opts...)
	if err != nil {
		return nil, err
	}
	updated := original
	for _, s := range sigs {
		if updated, err = AddSignature(updated, s.Data, opts...); err != nil {
			return nil, fmt.Errorf("signature %q: %w", s.Name, err)
		}
	}
	return updated, nil
}

// AddDocuments inserts data object(s) into a container that references them but
// is missing their bytes (e.g. a hash-signed, fileless container), producing a
// complete .asice. It verifies that each supplied document, and each one the
// container already holds, matches what every signature in the container records
// for it; a difference returns ErrDigestMismatch.
//
// The supplied names follow the rules BuildUnsigned states; a violation returns
// an error wrapping ErrBadDocumentName. A document the container already holds,
// under that name or another spelling of it, returns ErrFilenameMismatch.
//
// Every other entry of the container is kept byte for byte: mimetype, the data
// objects already there, then the new documents, the manifest (rewritten to name
// them) and the rest of META-INF/.
//
// The container is read under the decompression Limits (DefaultLimits unless
// overridden via opts).
func AddDocuments(container []byte, docs []File, opts ...Option) ([]byte, error) {
	zr, b, err := openContainer(container, opts)
	if err != nil {
		return nil, err
	}
	if err := checkDocumentNames(docs); err != nil {
		return nil, err
	}

	// Collect all data-object references from every signature in the container.
	refsByName := make(map[string][]Reference)
	hasSignatures := false
	for _, f := range zr.File {
		if !isSignatureFile(f.Name) {
			continue
		}
		data, err := b.readXML(f)
		if err != nil {
			return nil, err
		}
		parsed, isSignature, err := readSignatures(f.Name, data, &b.signatures)
		if err != nil {
			return nil, err
		}
		hasSignatures = hasSignatures || isSignature
		for _, ps := range parsed {
			for _, ref := range ps.refs {
				refsByName[ref.URI] = append(refsByName[ref.URI], ref)
			}
		}
	}
	if !hasSignatures {
		return nil, ErrNoSignatures
	}

	digests := fileDigests{}

	// Names of data objects already present in the container.
	presentObjects := make(map[string]bool)
	presentNames := make(map[string]bool) // the same, as names are compared
	for _, f := range zr.File {
		if !isDataObject(f.Name) {
			continue
		}
		presentObjects[f.Name] = true
		presentNames[entryName(f.Name)] = true
		refs, ok := refsByName[f.Name]
		if !ok {
			return nil, fmt.Errorf("%w: %q is in the container and not referenced by any signature",
				ErrFilenameMismatch, f.Name)
		}
		data, err := b.readEntry(f)
		if err != nil {
			return nil, err
		}
		if err := checkDigests(File{Name: f.Name, Data: data}, refs, digests); err != nil {
			return nil, err
		}
	}

	// Validate each supplied doc: must be referenced, not already present, and
	// its digest must match what the signature recorded.
	for _, doc := range docs {
		refs, ok := refsByName[doc.Name]
		if !ok {
			return nil, fmt.Errorf("%w: %q is not referenced by any signature in the container",
				ErrFilenameMismatch, doc.Name)
		}
		if presentNames[entryName(doc.Name)] {
			return nil, fmt.Errorf("%w: %q is already present in the container",
				ErrFilenameMismatch, doc.Name)
		}
		if err := checkDigests(doc, refs, digests); err != nil {
			return nil, err
		}
	}

	// After processing, every referenced object must be present (already in the
	// container or among the supplied docs).
	docsByName := make(map[string]bool)
	for _, d := range docs {
		docsByName[d.Name] = true
	}
	for name := range refsByName {
		if !presentObjects[name] && !docsByName[name] {
			return nil, fmt.Errorf("%w: referenced object %q not provided",
				ErrFilenameMismatch, name)
		}
	}

	// Parse the existing manifest so we can supplement it with entries for the
	// new docs (a fileless manifest usually already names them; add only if absent).
	var existingManifest Manifest
	for _, f := range zr.File {
		if f.Name != manifestPath {
			continue
		}
		data, err := b.readXML(f)
		if err != nil {
			return nil, err
		}
		existingManifest, err = parseManifest(data, b.manifestRows(), &b.signatures)
		if err != nil {
			return nil, err
		}
		break
	}
	manifestByPath := make(map[string]bool)
	for _, e := range existingManifest.Entries {
		manifestByPath[e.FullPath] = true
	}
	updatedManifest := existingManifest
	for _, doc := range docs {
		if !manifestByPath[doc.Name] {
			updatedManifest.Entries = append(updatedManifest.Entries, ManifestEntry{
				FullPath:  doc.Name,
				MediaType: mediaType(doc.Name),
			})
		}
	}
	manifestXML, err := updatedManifest.render()
	if err != nil {
		return nil, fmt.Errorf("render manifest: %w", err)
	}

	// Assemble the new container: mimetype first, what stood outside META-INF/,
	// the new docs, the updated manifest, then the rest of META-INF/. Entries of
	// the old container are copied raw, so signatures over them remain valid.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	for _, f := range zr.File {
		if f.Name == mimetypePath {
			if err := copyRaw(zw, f); err != nil {
				return nil, err
			}
			break
		}
	}
	for _, f := range zr.File {
		if f.Name == mimetypePath || strings.HasPrefix(f.Name, metaInfDir) {
			continue
		}
		if err := copyRaw(zw, f); err != nil {
			return nil, err
		}
	}
	for _, doc := range docs {
		if err := writeStoredFile(zw, doc.Name, doc.Data, zip.Deflate); err != nil {
			return nil, err
		}
	}
	if err := writeStoredFile(zw, manifestPath, manifestXML, zip.Deflate); err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, metaInfDir) || f.Name == manifestPath {
			continue
		}
		if err := copyRaw(zw, f); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalise container: %w", err)
	}
	return buf.Bytes(), nil
}

// checkDigests compares a document with every reference the signatures hold to it.
func checkDigests(doc File, refs []Reference, digests fileDigests) error {
	for _, ref := range refs {
		got, err := digests.of(ref.Algorithm, doc)
		if err != nil {
			return fmt.Errorf("document %q: %w", doc.Name, err)
		}
		if !digestEqual(got, ref.DigestValue) {
			return fmt.Errorf("%w: document %q", ErrDigestMismatch, doc.Name)
		}
	}
	return nil
}
