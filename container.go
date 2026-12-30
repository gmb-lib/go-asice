package asice

import (
	"archive/zip"
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

// BuildContainer assembles a new ASiC-E container from one or more original
// documents and one or more XAdES signature files, returning the raw .asice
// bytes.
//
// Document names must be bare container-root paths: non-empty, safe (no
// absolute paths or ".." segments), not "mimetype" or under "META-INF/", and no
// two the same ("a.pdf" and "./a.pdf" are one name) — violations return an error
// wrapping ErrBadDocumentName, also when opts.SkipReferenceCheck is set.
//
// Unless opts.SkipReferenceCheck is set, it then verifies (via CheckReferences)
// that the signatures reference exactly the supplied documents. The ZIP is laid
// out per ETSI EN 319 162-1: an uncompressed "mimetype" entry first, the
// documents in the container root, then META-INF/manifest.xml and one
// META-INF/signatures*.xml per signature.
func BuildContainer(docs, signatures []File, opts *BuildOptions) ([]byte, error) {
	if opts == nil {
		opts = &BuildOptions{}
	}
	if len(docs) == 0 {
		return nil, ErrNoDocuments
	}
	if len(signatures) == 0 {
		return nil, ErrNoSignatures
	}
	if err := checkDocumentNames(docs); err != nil {
		return nil, err
	}
	if !opts.SkipReferenceCheck {
		if err := CheckReferences(docs, signatures); err != nil {
			return nil, err
		}
	}
	// Beside the documents: the mimetype and the manifest.
	sigs, err := collectSignatures(signatures, newMergeRoom(DefaultLimits, len(docs)+2))
	if err != nil {
		return nil, err
	}

	manifest, err := buildManifest(docs).render()
	if err != nil {
		return nil, fmt.Errorf("render manifest: %w", err)
	}
	held := newSignatureCount(DefaultLimits)
	if err := held.written(manifest); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := writeMimetype(zw); err != nil {
		return nil, err
	}
	for _, d := range docs {
		if err := writeStoredFile(zw, d.Name, d.Data, zip.Deflate); err != nil {
			return nil, err
		}
	}
	if err := writeStoredFile(zw, manifestPath, manifest, zip.Deflate); err != nil {
		return nil, err
	}
	for i, ps := range sigs {
		sigXML, err := wrapSignature(ps)
		if err != nil {
			return nil, err
		}
		if err := held.written(sigXML); err != nil {
			return nil, err
		}
		if err := writeStoredFile(zw, signatureFileName(i), sigXML, zip.Deflate); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalise container: %w", err)
	}
	return buf.Bytes(), nil
}

// BuildUnsigned assembles a signature-less ASiC-E container from one or more
// original documents, returning the raw .asice bytes. The result is a valid
// container holding only data objects — an uncompressed "mimetype" entry
// first, the documents in the container root in the given order, then
// META-INF/manifest.xml with one file-entry per document. No
// META-INF/signatures*.xml is written; signatures are added later via
// AddSignature (or CoSign), which treats the first signature exactly like any
// parallel one.
//
// Use it to hold a multi-document set in its final container form before
// anyone has signed: the data-object order is fixed here and preserved by
// every later signature merge.
//
// Document names must be bare container-root paths: non-empty, safe (no
// absolute paths or ".." segments), not "mimetype" or under "META-INF/", and
// unique within the set — violations return an error wrapping
// ErrBadDocumentName.
func BuildUnsigned(docs []File) ([]byte, error) {
	if len(docs) == 0 {
		return nil, ErrNoDocuments
	}
	if err := checkDocumentNames(docs); err != nil {
		return nil, err
	}

	manifest, err := buildManifest(docs).render()
	if err != nil {
		return nil, fmt.Errorf("render manifest: %w", err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := writeMimetype(zw); err != nil {
		return nil, err
	}
	for _, d := range docs {
		if err := writeStoredFile(zw, d.Name, d.Data, zip.Deflate); err != nil {
			return nil, err
		}
	}
	if err := writeStoredFile(zw, manifestPath, manifest, zip.Deflate); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalise container: %w", err)
	}
	return buf.Bytes(), nil
}

// AddSignature adds a parallel (co-) signature to an existing ASiC-E container
// and returns a new container. The existing entries — data objects and prior
// signatures — are copied byte-for-byte so that previously valid signatures are
// never broken; the container is treated as immutable input.
//
// The new signature must reference the same data objects the container already
// holds (same filenames and digests), otherwise an error wrapping
// ErrSignatureTargetMismatch is returned. One that names a data object with a
// SHA-1 digest is refused with ErrSHA1Digest; the signatures the container
// already holds are not judged. The next signatures*.xml index is derived
// internally — the caller never supplies it.
//
// The new signature is read under the Limits, and what the result would hold as
// XML, the signature files and manifest already there and the new ones, is held
// to MaxXMLBytes and MaxXMLElements: more returns ErrTooLarge and no container.
//
// The container is read under the decompression Limits (DefaultLimits unless
// overridden via opts).
func AddSignature(container, newSignature []byte, opts ...Option) ([]byte, error) {
	zr, b, err := openContainer(container, opts)
	if err != nil {
		return nil, err
	}

	objects, names, err := readEntries(zr, b)
	if err != nil {
		return nil, err
	}

	// The new signature must target exactly the container's data objects.
	if err := b.signatures.bytes(len(newSignature)); err != nil {
		return nil, err
	}
	parsed, err := scanSignatures(newSignature, newMergeRoom(b.limits, len(zr.File)), &b.signatures)
	if err != nil {
		return nil, err
	}
	digests := fileDigests{}
	for _, ps := range parsed {
		if err := verifySignatureTargets(ps.refs, objects, digests); err != nil {
			return nil, err
		}
	}

	held, err := heldXML(zr, b.limits)
	if err != nil {
		return nil, err
	}
	index := nextSignatureIndex(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// Copy every existing entry raw (compressed bytes + CRC preserved), keeping
	// original order so the mimetype stays first.
	for _, f := range zr.File {
		if err := copyRaw(zw, f); err != nil {
			return nil, err
		}
	}
	// Append the new signature(s); a multi-signature file becomes consecutive
	// signatures*.xml entries.
	for _, ps := range parsed {
		sigXML, err := wrapSignature(ps)
		if err != nil {
			return nil, err
		}
		if err := held.written(sigXML); err != nil {
			return nil, err
		}
		if err := writeStoredFile(zw, signatureFileName(index), sigXML, zip.Deflate); err != nil {
			return nil, err
		}
		index++
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalise container: %w", err)
	}
	return buf.Bytes(), nil
}

// DataObjects returns the container-root data objects (the signed files) with
// their bytes, in container order. The mimetype, anything under META-INF/, and
// directory entries are excluded. Use it to re-compute the digests a parallel
// co-signature must reference: a co-signature signs the existing container's
// inner files, not the container blob as a whole. It performs no signature
// verification.
//
// It returns ErrInvalidContainer if the bytes are not a readable container (the
// error also wraps ErrDuplicateEntry when two entries have one name), or
// ErrNoDocuments if the container holds no data objects (e.g. a fileless one).
//
// The container is read under the decompression Limits (DefaultLimits unless
// overridden via opts).
func DataObjects(container []byte, opts ...Option) ([]File, error) {
	zr, b, err := openContainer(container, opts)
	if err != nil {
		return nil, err
	}
	objects, _, err := readEntries(zr, b)
	if err != nil {
		return nil, err
	}
	if len(objects) == 0 {
		return nil, ErrNoDocuments
	}
	return objects, nil
}

// verifySignatureTargets checks that a new signature's references match the
// container's data objects exactly, returning errors wrapping
// ErrSignatureTargetMismatch.
func verifySignatureTargets(refs []Reference, objects []File, digests fileDigests) error {
	byName := make(map[string]File, len(objects))
	for _, o := range objects {
		byName[o.Name] = o
	}
	refNames := distinctNames(refs)
	if len(refNames) != len(byName) {
		return fmt.Errorf("%w: new signature references %d object(s), container holds %d (%v)",
			ErrSignatureTargetMismatch, len(refNames), len(byName), sortedNames(toSet(objects)))
	}
	for name := range refNames {
		if _, ok := byName[name]; !ok {
			return fmt.Errorf("%w: new signature references %q, not present in container",
				ErrSignatureTargetMismatch, name)
		}
	}
	for _, ref := range refs {
		obj := byName[ref.URI]
		if ref.Algorithm == digestSHA1 {
			return fmt.Errorf("new signature, reference %q: %w", ref.URI, ErrSHA1Digest)
		}
		got, err := digests.of(ref.Algorithm, obj)
		if err != nil {
			return err
		}
		if !digestEqual(got, ref.DigestValue) {
			return fmt.Errorf("%w: digest for %q differs from the container's data object",
				ErrSignatureTargetMismatch, ref.URI)
		}
	}
	return nil
}

func toSet(objects []File) map[string]bool {
	s := make(map[string]bool, len(objects))
	for _, o := range objects {
		s[o.Name] = true
	}
	return s
}

// readEntries reads a container's root-level data objects and returns their
// contents plus the full list of entry names (used for signature indexing).
func readEntries(zr *zip.Reader, b *budget) (objects []File, names []string, err error) {
	for _, f := range zr.File {
		names = append(names, f.Name)
		if !isDataObject(f.Name) {
			continue
		}
		data, rerr := b.readEntry(f)
		if rerr != nil {
			return nil, nil, rerr
		}
		objects = append(objects, File{Name: f.Name, Data: data})
	}
	return objects, names, nil
}

// isDataObject reports whether an entry is a container-root data object (not the
// mimetype, not anything under META-INF/, not a directory).
func isDataObject(name string) bool {
	if name == mimetypePath || strings.HasPrefix(name, metaInfDir) {
		return false
	}
	if strings.HasSuffix(name, "/") {
		return false
	}
	return true
}

// safePath rejects absolute paths and any path containing a ".." segment,
// guarding against path traversal when reading an untrusted container.
func safePath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(name, `\`, "/"), "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// writeMimetype writes the uncompressed "mimetype" entry as the first member of
// the ZIP, with a clean local header (no data descriptor) via CreateRaw, as
// required for ASiC-E.
func writeMimetype(zw *zip.Writer) error {
	content := []byte(MimeType)
	fh := &zip.FileHeader{Name: mimetypePath, Method: zip.Store}
	fh.CRC32 = crc32.ChecksumIEEE(content)
	fh.CompressedSize64 = uint64(len(content))
	fh.UncompressedSize64 = uint64(len(content))
	w, err := zw.CreateRaw(fh)
	if err != nil {
		return fmt.Errorf("write mimetype header: %w", err)
	}
	if _, err := w.Write(content); err != nil {
		return fmt.Errorf("write mimetype: %w", err)
	}
	return nil
}

// writeStoredFile writes a normal entry with the given compression method.
func writeStoredFile(zw *zip.Writer, name string, data []byte, method uint16) error {
	fh := &zip.FileHeader{Name: name, Method: method}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		return fmt.Errorf("write %q header: %w", name, err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write %q: %w", name, err)
	}
	return nil
}

// copyRaw copies an existing entry into zw preserving its exact bytes, CRC, and
// compression, so signatures over it remain valid.
func copyRaw(zw *zip.Writer, f *zip.File) error {
	if !safePath(f.Name) {
		return fmt.Errorf("%w: unsafe entry path %q", ErrInvalidContainer, f.Name)
	}
	header := f.FileHeader
	// Clear the data-descriptor flag: CreateRaw writes CRC/sizes in the local
	// header itself, so a trailing descriptor must not be advertised.
	header.Flags &^= 0x08
	w, err := zw.CreateRaw(&header)
	if err != nil {
		return fmt.Errorf("copy %q header: %w", f.Name, err)
	}
	rc, err := f.OpenRaw()
	if err != nil {
		return fmt.Errorf("open raw %q: %w", f.Name, err)
	}
	if _, err := io.Copy(w, rc); err != nil {
		return fmt.Errorf("copy %q: %w", f.Name, err)
	}
	return nil
}
