package asice

import "fmt"

// SignatureInfo describes one ds:Signature found in a container, with the
// signature file it lives in and the data objects it references.
type SignatureInfo struct {
	Path       string      // e.g. META-INF/signatures0.xml
	References []Reference // data objects this signature covers
}

// DataObject describes one container-root data object.
type DataObject struct {
	Name      string
	MediaType string
	Size      int64
}

// Inspect enumerates the contents of an ASiC-E container: its parsed manifest,
// the signatures it holds, and its data objects. It does not validate the
// container cryptographically.
//
// A container that holds two entries of one name is refused with an error
// wrapping ErrInvalidContainer and ErrDuplicateEntry, an archive that can be read
// in more than one way with one wrapping ErrInvalidContainer and
// ErrAmbiguousArchive.
//
// The manifest and signature entries are decompressed under the Limits
// (DefaultLimits unless overridden via opts); data-object bytes are not kept —
// they are unpacked, up to 1 GiB in all, only to see where each one ends.
func Inspect(container []byte, opts ...Option) (Manifest, []SignatureInfo, []DataObject, error) {
	zr, b, err := openContainer(container, opts)
	if err != nil {
		return Manifest{}, nil, nil, err
	}

	var (
		manifest   Manifest
		signatures []SignatureInfo
		objects    []DataObject
	)

	for _, f := range zr.File {
		switch {
		case f.Name == manifestPath:
			data, err := b.readXML(f)
			if err != nil {
				return Manifest{}, nil, nil, err
			}
			if manifest, err = parseManifest(data, b.manifestRows(), &b.signatures); err != nil {
				return Manifest{}, nil, nil, err
			}

		case isSignatureFile(f.Name):
			data, err := b.readXML(f)
			if err != nil {
				return Manifest{}, nil, nil, err
			}
			parsed, _, err := readSignatures(f.Name, data, &b.signatures)
			if err != nil {
				return Manifest{}, nil, nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			for _, ps := range parsed {
				signatures = append(signatures, SignatureInfo{
					Path:       f.Name,
					References: ps.refs,
				})
			}

		case isDataObject(f.Name):
			if !safePath(f.Name) {
				return Manifest{}, nil, nil, fmt.Errorf("%w: unsafe entry path %q", ErrInvalidContainer, f.Name)
			}
			objects = append(objects, DataObject{
				Name:      f.Name,
				MediaType: mediaType(f.Name),
				Size:      int64(f.UncompressedSize64),
			})
		}
	}

	return manifest, signatures, objects, nil
}
