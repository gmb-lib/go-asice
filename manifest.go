package asice

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"mime"
	"path"
	"strings"
)

// ManifestEntry is one file-entry in META-INF/manifest.xml.
type ManifestEntry struct {
	FullPath  string // manifest:full-path ("/" for the container root entry)
	MediaType string // manifest:media-type
}

// Manifest is the parsed META-INF/manifest.xml (OpenDocument-style), as used by
// .asice profile.
type Manifest struct {
	Entries []ManifestEntry
}

// buildManifest constructs the manifest for a set of data objects. The root file-entry media-type is always the ASiC-E media
// type, followed by one entry per data object with a per-file media type.
func buildManifest(docs []File) Manifest {
	entries := make([]ManifestEntry, 0, len(docs)+1)
	entries = append(entries, ManifestEntry{FullPath: "/", MediaType: MimeType})
	for _, d := range docs {
		entries = append(entries, ManifestEntry{
			FullPath:  d.Name,
			MediaType: mediaType(d.Name),
		})
	}
	return Manifest{Entries: entries}
}

// render serialises the manifest to XML bytes. The fixed shape is written
// directly so the conventional "manifest:" prefix is preserved exactly
// (encoding/xml does not give reliable control over output prefixes).
func (m Manifest) render() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(xml.Header) // <?xml version="1.0" encoding="UTF-8"?>\n
	b.WriteString(`<manifest:manifest xmlns:manifest="` + nsManifest + "\">\n")
	for _, e := range m.Entries {
		b.WriteString(`  <manifest:file-entry manifest:media-type="`)
		if err := xml.EscapeText(&b, []byte(e.MediaType)); err != nil {
			return nil, err
		}
		b.WriteString(`" manifest:full-path="`)
		if err := xml.EscapeText(&b, []byte(e.FullPath)); err != nil {
			return nil, err
		}
		b.WriteString("\"/>\n")
	}
	b.WriteString("</manifest:manifest>\n")
	return b.Bytes(), nil
}

// xmlFileEntry is one row of META-INF/manifest.xml. Tags omit namespaces so
// attributes match by local name regardless of the (conventional) manifest:
// prefix.
type xmlFileEntry struct {
	MediaType string `xml:"media-type,attr"`
	FullPath  string `xml:"full-path,attr"`
}

// parseManifest reads a META-INF/manifest.xml: the file-entry children of its
// root element. It stops at the first row past most (zero: no bound) with
// ErrTooManyEntries. Its elements and attributes are counted in count before it
// is decoded.
func parseManifest(data []byte, most int, count *signatureCount) (Manifest, error) {
	invalid := func(err error) (Manifest, error) {
		return Manifest{}, fmt.Errorf("%w: manifest.xml: %w", ErrInvalidContainer, err)
	}

	if err := count.markup(data); err != nil {
		return Manifest{}, fmt.Errorf("manifest.xml: %w", err)
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	var m Manifest
	root := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return invalid(err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			// The rows are read or skipped whole, so this ends the root.
			return m, nil

		case xml.StartElement:
			switch {
			case !root:
				root = true
			case t.Name.Local != "file-entry":
				if err := dec.Skip(); err != nil {
					return invalid(err)
				}
			case most > 0 && len(m.Entries) == most:
				return Manifest{}, fmt.Errorf("%w: manifest.xml lists more than %d files", ErrTooManyEntries, most-1)
			default:
				var row xmlFileEntry
				if err := dec.DecodeElement(&row, &t); err != nil {
					return invalid(err)
				}
				m.Entries = append(m.Entries, ManifestEntry{FullPath: row.FullPath, MediaType: row.MediaType})
			}
		}
	}
}

// extraMediaTypes covers types commonly seen in signed documents that the Go
// mime database may not map on every platform (notably Windows registry-backed
// lookups). Container assembly stays robust regardless of host configuration.
var extraMediaTypes = map[string]string{
	".pdf":   "application/pdf",
	".xml":   "text/xml",
	".txt":   "text/plain",
	".csv":   "text/csv",
	".json":  "application/json",
	".html":  "text/html",
	".htm":   "text/html",
	".doc":   "application/msword",
	".docx":  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xls":   "application/vnd.ms-excel",
	".xlsx":  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".ppt":   "application/vnd.ms-powerpoint",
	".pptx":  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".odt":   "application/vnd.oasis.opendocument.text",
	".ods":   "application/vnd.oasis.opendocument.spreadsheet",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".gif":   "image/gif",
	".tif":   "image/tiff",
	".tiff":  "image/tiff",
	".zip":   "application/zip",
	".asice": MimeType,
	".edoc":  MimeType,
}

// mediaType returns the media type for a data-object filename, falling back to
// application/octet-stream when unknown.
func mediaType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := extraMediaTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		// Drop any "; charset=..." parameter the mime db appends.
		if i := strings.IndexByte(t, ';'); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		return t
	}
	return "application/octet-stream"
}
