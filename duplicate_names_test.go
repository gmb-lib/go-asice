package asice

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// entriesOf lists a container's entries with their content, so that a test can
// put together a container the builders would not write.
func entriesOf(t *testing.T, container []byte) []zipEntry {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		t.Fatalf("open container: %v", err)
	}
	var out []zipEntry
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %q: %v", f.Name, err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %q: %v", f.Name, err)
		}
		out = append(out, zipEntry{name: f.Name, content: data, method: f.Method})
	}
	return out
}

func contractDocs() []File {
	return []File{{Name: "contract.pdf", Data: []byte("%PDF-1.4 the signed contract")}}
}

func signedContainer(t *testing.T, docs []File, id string) []byte {
	t.Helper()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{id: id})}
	container, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	return container
}

// Every function that reads a container refuses one in which a name stands
// twice, whichever of the two the signature fits and wherever it stands.
func TestReadersRefuseTwoEntriesOfOneName(t *testing.T) {
	docs := contractDocs()
	genuine := signedContainer(t, docs, "FIRST")
	fileless := makeFileless(t, signedContainer(t, docs, "SECOND"))
	signature := makeXAdES(t, docs, xadesOpts{id: "SECOND"})
	sig0, _ := readZipEntry(t, genuine, "META-INF/signatures0.xml")
	manifest, _ := readZipEntry(t, genuine, manifestPath)
	forged := []byte("%PDF-1.4 a false contract")

	duplicates := []struct {
		name    string
		entry   string
		content []byte
		inError string
	}{
		{"same document name", "contract.pdf", forged, "contract.pdf"},
		{"document name with ./", "./contract.pdf", forged, "contract.pdf"},
		{"document name with a backslash", `.\contract.pdf`, forged, "contract.pdf"},
		{"signature file", "META-INF/signatures0.xml", sig0, "signatures0.xml"},
		{"manifest", manifestPath, manifest, "manifest.xml"},
	}

	readers := []struct {
		name string
		read func(container []byte) error
	}{
		{"Inspect", func(c []byte) error { _, _, _, err := Inspect(c); return err }},
		{"DataObjects", func(c []byte) error { _, err := DataObjects(c); return err }},
		{"ExtractSignatures", func(c []byte) error { _, err := ExtractSignatures(c); return err }},
		{"AddSignature", func(c []byte) error { _, err := AddSignature(c, signature); return err }},
		{"AddDocuments", func(c []byte) error { _, err := AddDocuments(c, nil); return err }},
		{"CoSign original", func(c []byte) error { _, err := CoSign(c, fileless); return err }},
		{"CoSign fileless", func(c []byte) error { _, err := CoSign(genuine, c); return err }},
	}

	for _, d := range duplicates {
		for _, first := range []bool{true, false} {
			position := "added last"
			at := len(entriesOf(t, genuine))
			if first {
				position, at = "added first", 1 // right after the mimetype
			}
			container := buildZip(t, slices.Insert(entriesOf(t, genuine), at,
				zipEntry{name: d.entry, content: d.content, method: zip.Deflate}))

			t.Run(d.name+", "+position, func(t *testing.T) {
				if err := Sniff(container); err != nil {
					t.Fatalf("Sniff is shape-only and must pass, got %v", err)
				}
				for _, r := range readers {
					err := r.read(container)
					if !errors.Is(err, ErrDuplicateEntry) || !errors.Is(err, ErrInvalidContainer) {
						t.Errorf("%s: want ErrDuplicateEntry and ErrInvalidContainer, got %v", r.name, err)
						continue
					}
					if !strings.Contains(err.Error(), d.inError) {
						t.Errorf("%s: error does not name the entry: %v", r.name, err)
					}
				}
			})
		}
	}
}

// Names that differ only in letter case are two names, and a folder entry may
// stand twice.
func TestReadersTakeContainersWithoutDuplicates(t *testing.T) {
	twoCases := []File{
		{Name: "A.txt", Data: []byte("upper")},
		{Name: "a.txt", Data: []byte("lower")},
	}
	folder := zipEntry{name: "sub/", method: zip.Store}

	cases := []struct {
		name      string
		docs      []File
		container []byte
	}{
		{"names differing in case", twoCases, signedContainer(t, twoCases, "FIRST")},
		{"a folder entry twice", contractDocs(), buildZip(t,
			append(entriesOf(t, signedContainer(t, contractDocs(), "FIRST")), folder, folder))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fileless := makeFileless(t, signedContainer(t, tc.docs, "SECOND"))

			if _, _, _, err := Inspect(tc.container); err != nil {
				t.Errorf("Inspect: %v", err)
			}
			objects, err := DataObjects(tc.container)
			if err != nil || len(objects) != len(tc.docs) {
				t.Errorf("DataObjects: %d objects, %v", len(objects), err)
			}
			if _, err := ExtractSignatures(tc.container); err != nil {
				t.Errorf("ExtractSignatures: %v", err)
			}
			if _, err := AddSignature(tc.container, makeXAdES(t, tc.docs, xadesOpts{id: "THIRD"})); err != nil {
				t.Errorf("AddSignature: %v", err)
			}
			if _, err := CoSign(tc.container, fileless); err != nil {
				t.Errorf("CoSign: %v", err)
			}
			if _, err := AddDocuments(fileless, tc.docs); err != nil {
				t.Errorf("AddDocuments: %v", err)
			}
		})
	}
}

func TestTwoDocumentsOfOneNameAreRefused(t *testing.T) {
	docs := contractDocs()
	signatures := []File{{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}}
	fileless := makeFileless(t, signedContainer(t, docs, "FIRST"))
	forged := []byte("%PDF-1.4 a false contract")

	sets := []struct {
		name string
		docs []File
	}{
		{"false one first", []File{{Name: "contract.pdf", Data: forged}, docs[0]}},
		{"false one last", []File{docs[0], {Name: "contract.pdf", Data: forged}}},
		{"the same file twice", []File{docs[0], docs[0]}},
		{"one with ./", []File{docs[0], {Name: "./contract.pdf", Data: forged}}},
	}

	calls := []struct {
		name string
		call func(docs []File) error
	}{
		{"CheckReferences", func(d []File) error { return CheckReferences(d, signatures) }},
		{"BuildContainer", func(d []File) error { _, err := BuildContainer(d, signatures, nil); return err }},
		{"BuildContainer without the reference check", func(d []File) error {
			_, err := BuildContainer(d, signatures, &BuildOptions{SkipReferenceCheck: true})
			return err
		}},
		{"AddDocuments", func(d []File) error { _, err := AddDocuments(fileless, d); return err }},
	}

	for _, set := range sets {
		t.Run(set.name, func(t *testing.T) {
			for _, c := range calls {
				if err := c.call(set.docs); !errors.Is(err, ErrBadDocumentName) {
					t.Errorf("%s: want ErrBadDocumentName, got %v", c.name, err)
				}
			}
		})
	}
}

func TestBuildContainerRefusesReservedNamesWithoutTheReferenceCheck(t *testing.T) {
	signatures := []File{{Name: "xades.xml", Data: makeXAdES(t, contractDocs(), xadesOpts{})}}

	for _, name := range []string{"mimetype", "./mimetype", manifestPath, "./" + manifestPath} {
		t.Run(name, func(t *testing.T) {
			_, err := BuildContainer([]File{{Name: name, Data: []byte("x")}}, signatures,
				&BuildOptions{SkipReferenceCheck: true})
			if !errors.Is(err, ErrBadDocumentName) {
				t.Fatalf("want ErrBadDocumentName, got %v", err)
			}
		})
	}
}

// Completing a container that already holds one of its two files keeps that
// file, and everything else it came with, as it was.
func TestAddDocumentsKeepsWhatTheContainerHolds(t *testing.T) {
	docs := sampleDocs()
	full := signedContainer(t, docs, "FIRST")

	var entries []zipEntry
	for _, e := range entriesOf(t, full) {
		if e.name != docs[1].Name {
			entries = append(entries, e)
		}
	}
	entries = append(entries,
		zipEntry{name: "sub/", method: zip.Store},
		zipEntry{name: "META-INF/timestamp.tst", content: []byte("a timestamp"), method: zip.Deflate})
	partial := buildZip(t, entries)

	completed, err := AddDocuments(partial, docs[1:])
	if err != nil {
		t.Fatalf("AddDocuments: %v", err)
	}

	for _, name := range []string{mimetypePath, docs[0].Name, "sub/", "META-INF/signatures0.xml", "META-INF/timestamp.tst"} {
		want, wantFile := readZipEntry(t, partial, name)
		got, gotFile := readZipEntry(t, completed, name)
		if !bytes.Equal(got, want) || gotFile.CRC32 != wantFile.CRC32 || gotFile.Method != wantFile.Method {
			t.Errorf("%q differs after AddDocuments", name)
		}
	}
	got, _ := readZipEntry(t, completed, docs[1].Name)
	if !bytes.Equal(got, docs[1].Data) {
		t.Errorf("%q content differs from the supplied document", docs[1].Name)
	}

	var names []string
	for _, e := range entriesOf(t, completed) {
		names = append(names, e.name)
	}
	want := []string{
		mimetypePath, docs[0].Name, "sub/", docs[1].Name,
		manifestPath, "META-INF/signatures0.xml", "META-INF/timestamp.tst",
	}
	if !slices.Equal(names, want) {
		t.Errorf("entries = %q, want %q", names, want)
	}
}

// A document the container holds under another spelling of its name is already
// there: adding it would put one name into the container twice.
func TestAddDocumentsRefusesAnotherSpellingOfAPresentName(t *testing.T) {
	docs := contractDocs()
	entries := entriesOf(t, signedContainer(t, docs, "FIRST"))
	for i := range entries {
		if entries[i].name == "contract.pdf" {
			entries[i].name = "./contract.pdf"
		}
	}

	if _, err := AddDocuments(buildZip(t, entries), docs); !errors.Is(err, ErrFilenameMismatch) {
		t.Fatalf("want ErrFilenameMismatch, got %v", err)
	}
}

// Two signatures of one container may record different digests for one name. A
// document fits only when it fits both, wherever it comes from.
func TestAddDocumentsComparesWithEverySignature(t *testing.T) {
	genuine := contractDocs()
	other := []File{{Name: "contract.pdf", Data: []byte("%PDF-1.4 a false contract")}}
	sigOf := func(docs []File, path, id string) zipEntry {
		return zipEntry{name: path, content: makeXAdES(t, docs, xadesOpts{id: id}), method: zip.Deflate}
	}
	head := []zipEntry{{name: mimetypePath, content: []byte(MimeType), method: zip.Store}}
	twoSignatures := []zipEntry{
		sigOf(genuine, "META-INF/signatures0.xml", "FIRST"),
		sigOf(other, "META-INF/signatures1.xml", "SECOND"),
	}

	for _, docs := range [][]File{genuine, other} {
		_, err := AddDocuments(buildZip(t, slices.Concat(head, twoSignatures)), docs)
		if !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("supplied %q: want ErrDigestMismatch, got %v", docs[0].Data, err)
		}
	}

	// One document is supplied, the other already stands in the container.
	docs := sampleDocs()
	held := zipEntry{name: docs[0].Name, content: []byte("not what was signed"), method: zip.Deflate}
	_, err := AddDocuments(buildZip(t, slices.Concat(head, []zipEntry{held, sigOf(docs, "META-INF/signatures0.xml", "FIRST")})), docs[1:])
	if !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("a held document that was not signed: want ErrDigestMismatch, got %v", err)
	}
}

// A file that no signature refers to does not become part of a signed container.
func TestAddDocumentsRefusesAnUnsignedFileInTheContainer(t *testing.T) {
	docs := contractDocs()
	container := buildZip(t, []zipEntry{
		{name: mimetypePath, content: []byte(MimeType), method: zip.Store},
		{name: "annex.pdf", content: []byte("nobody signed this"), method: zip.Deflate},
		{name: "META-INF/signatures0.xml", content: makeXAdES(t, docs, xadesOpts{id: "FIRST"}), method: zip.Deflate},
	})
	if _, err := AddDocuments(container, docs); !errors.Is(err, ErrFilenameMismatch) {
		t.Errorf("want ErrFilenameMismatch, got %v", err)
	}
}
