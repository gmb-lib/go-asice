package asice

import (
	"archive/zip"
	"bytes"
	"fmt"
	"path"
	"strings"
)

// entryName is the form two names are compared in: backslashes read as slashes,
// then the path cleaned, so "a.pdf", "./a.pdf" and `.\a.pdf` are one name.
// Letter case is kept.
func entryName(name string) string {
	return path.Clean(strings.ReplaceAll(name, `\`, "/"))
}

// openContainer opens a container for reading: it parses the ZIP, applies the
// entry-count limit, refuses two entries of one name, and refuses an archive that
// can be read in more than one way. Every function that reads a container's
// entries starts here.
func openContainer(container []byte, opts []Option) (*zip.Reader, *budget, error) {
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidContainer, err)
	}
	b := newBudget(effectiveLimits(opts))
	if err := b.checkArchive(zr); err != nil {
		return nil, nil, err
	}
	if err := checkEntryNames(zr); err != nil {
		return nil, nil, err
	}
	if err := checkOneReading(container, zr, maxUnpacked); err != nil {
		return nil, nil, err
	}
	return zr, b, nil
}

// checkEntryNames refuses an archive in which two entries have one name: a
// reader could check one of them and hand out the other. Folder entries are
// left out.
func checkEntryNames(zr *zip.Reader) error {
	seen := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		name := entryName(f.Name)
		if seen[name] {
			return fmt.Errorf("%w: %w: %q", ErrInvalidContainer, ErrDuplicateEntry, f.Name)
		}
		seen[name] = true
	}
	return nil
}

// checkDocumentNames holds the names of documents that are to be written into a
// container: safe as a ZIP path, not reserved, not a folder's and no two the
// same.
func checkDocumentNames(docs []File) error {
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		name := entryName(d.Name)
		if !safePath(d.Name) || !isDataObject(d.Name) || !isDataObject(name) {
			return fmt.Errorf("%w: %q", ErrBadDocumentName, d.Name)
		}
		if seen[name] {
			return fmt.Errorf("%w: duplicate %q", ErrBadDocumentName, d.Name)
		}
		seen[name] = true
	}
	return nil
}
