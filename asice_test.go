package asice

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// --- test fixtures -----------------------------------------------------------

func sha256b64(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// xadesOpts controls how the synthetic XAdES fixture is shaped.
type xadesOpts struct {
	id          string // ds:Signature Id
	nsOnWrapper bool   // declare xmlns:ds on a wrapper instead of the Signature
	wrongDigest bool   // emit a corrupted digest for the first reference
}

// makeXAdES builds a minimal-but-realistic detached XAdES signature file that
// references the given documents (correct SHA-256 digests) plus a
// SignedProperties fragment reference that must be ignored as a data object.
func makeXAdES(t *testing.T, docs []File, o xadesOpts) []byte {
	t.Helper()
	dsNS := `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
	wrapperOpen, wrapperClose := "", ""
	sigNS := dsNS
	if o.nsOnWrapper {
		// Move the ds namespace declaration up to a wrapper so the Signature
		// element inherits it — exercises inheritNamespaces.
		wrapperOpen = fmt.Sprintf(`<asic:XAdESSignatures xmlns:asic="%s" %s>`, nsXAdESSignatures, dsNS)
		wrapperClose = `</asic:XAdESSignatures>`
		sigNS = ""
	}

	var refs strings.Builder
	for i, d := range docs {
		dv := sha256b64(d.Data)
		if o.wrongDigest && i == 0 {
			dv = base64.StdEncoding.EncodeToString([]byte("not the real digest!"))
		}
		fmt.Fprintf(&refs, `<ds:Reference Id="r%d" URI="%s">`+
			`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
			`<ds:DigestValue>%s</ds:DigestValue></ds:Reference>`, i, d.Name, dv)
	}

	id := o.id
	if id == "" {
		id = "S0"
	}
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>`+
		`%s<ds:Signature %s Id="%s"><ds:SignedInfo>`+
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`+
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>`+
		`%s`+
		`<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#sp-%s">`+
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
		`<ds:DigestValue>%s</ds:DigestValue></ds:Reference>`+
		`</ds:SignedInfo>`+
		`<ds:SignatureValue>Zm9v</ds:SignatureValue>`+
		`</ds:Signature>%s`,
		wrapperOpen, sigNS, id, refs.String(), id, sha256b64([]byte("props")), wrapperClose)
	return []byte(xml)
}

func sampleDocs() []File {
	return []File{
		{Name: "doc1.txt", Data: []byte("hello world")},
		{Name: "report.pdf", Data: []byte("%PDF-1.4 fake pdf bytes")},
	}
}

func readZipEntry(t *testing.T, container []byte, name string) ([]byte, *zip.File) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		t.Fatalf("open container: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %q: %v", name, err)
			}
			defer func() { _ = rc.Close() }()
			data, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read %q: %v", name, err)
			}
			return data, f
		}
	}
	t.Fatalf("entry %q not found", name)
	return nil, nil
}

// --- CheckReferences ---------------------------------------------------------

func TestCheckReferences_OK(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	if err := CheckReferences(docs, []File{sig}); err != nil {
		t.Fatalf("expected pass, got %v", err)
	}
}

func TestCheckReferences_Errors(t *testing.T) {
	docs := sampleDocs()

	t.Run("count mismatch", func(t *testing.T) {
		sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
		// Provide only one of the two referenced docs.
		err := CheckReferences(docs[:1], []File{sig})
		if !errors.Is(err, ErrFileCountMismatch) {
			t.Fatalf("want ErrFileCountMismatch, got %v", err)
		}
	})

	t.Run("filename mismatch", func(t *testing.T) {
		sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
		renamed := []File{docs[0], {Name: "other.pdf", Data: docs[1].Data}}
		err := CheckReferences(renamed, []File{sig})
		if !errors.Is(err, ErrFilenameMismatch) {
			t.Fatalf("want ErrFilenameMismatch, got %v", err)
		}
	})

	t.Run("digest mismatch", func(t *testing.T) {
		sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{wrongDigest: true})}
		err := CheckReferences(docs, []File{sig})
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("want ErrDigestMismatch, got %v", err)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		sig := File{Name: "xades.xml", Data: []byte("not xml at all <<<")}
		err := CheckReferences(docs, []File{sig})
		if !errors.Is(err, ErrMalformedXAdES) {
			t.Fatalf("want ErrMalformedXAdES, got %v", err)
		}
	})

	t.Run("no documents", func(t *testing.T) {
		if err := CheckReferences(nil, []File{{Name: "x", Data: []byte("x")}}); !errors.Is(err, ErrNoDocuments) {
			t.Fatalf("want ErrNoDocuments, got %v", err)
		}
	})
}

// --- BuildContainer ----------------------------------------------------------

func TestBuildContainer_Layout(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}

	container, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	// mimetype must be the first entry, stored, with the right magic layout and
	// no data descriptor flag (offset reference: ETSI EN 319 162-1).
	if got := string(container[0:4]); got != "PK\x03\x04" {
		t.Fatalf("missing local file header magic, got %q", got)
	}
	flag := uint16(container[6]) | uint16(container[7])<<8
	if flag&0x08 != 0 {
		t.Fatalf("mimetype entry must not use a data descriptor (flag=%#x)", flag)
	}
	method := uint16(container[8]) | uint16(container[9])<<8
	if method != zip.Store {
		t.Fatalf("mimetype must be stored (method=%d)", method)
	}
	if got := string(container[30:38]); got != "mimetype" {
		t.Fatalf("first entry name = %q, want mimetype", got)
	}
	if got := string(container[38 : 38+len(MimeType)]); got != MimeType {
		t.Fatalf("mimetype content = %q, want %q", got, MimeType)
	}

	// Entry order: mimetype first.
	zr, _ := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if zr.File[0].Name != mimetypePath {
		t.Fatalf("first zip entry = %q, want mimetype", zr.File[0].Name)
	}

	// Required members present.
	for _, name := range []string{mimetypePath, manifestPath, "doc1.txt", "report.pdf", "META-INF/signatures0.xml"} {
		readZipEntry(t, container, name) // fatals if missing / bad CRC
	}

	// Documents stored byte-identical.
	got, _ := readZipEntry(t, container, "doc1.txt")
	if !bytes.Equal(got, docs[0].Data) {
		t.Fatalf("doc1.txt content altered")
	}
}

func TestBuildContainer_ManifestAndSignature(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	container, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	manifest, sigs, objs, err := Inspect(container)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}

	// Manifest: root entry first with the ASiC media type, then one per doc.
	if len(manifest.Entries) != 3 {
		t.Fatalf("manifest entries = %d, want 3", len(manifest.Entries))
	}
	if manifest.Entries[0].FullPath != "/" || manifest.Entries[0].MediaType != MimeType {
		t.Fatalf("manifest root entry wrong: %+v", manifest.Entries[0])
	}
	wantTypes := map[string]string{"doc1.txt": "text/plain", "report.pdf": "application/pdf"}
	for _, e := range manifest.Entries[1:] {
		if wantTypes[e.FullPath] != e.MediaType {
			t.Fatalf("manifest entry %q media-type = %q, want %q", e.FullPath, e.MediaType, wantTypes[e.FullPath])
		}
	}

	if len(sigs) != 1 {
		t.Fatalf("signatures = %d, want 1", len(sigs))
	}
	if sigs[0].Path != "META-INF/signatures0.xml" {
		t.Fatalf("signature path = %q", sigs[0].Path)
	}
	if len(sigs[0].References) != 2 {
		t.Fatalf("data-object references = %d, want 2", len(sigs[0].References))
	}
	if len(objs) != 2 {
		t.Fatalf("data objects = %d, want 2", len(objs))
	}
}

func TestBuildContainer_MultipleSignatures(t *testing.T) {
	docs := sampleDocs()
	s0 := File{Name: "a.xml", Data: makeXAdES(t, docs, xadesOpts{id: "A"})}
	s1 := File{Name: "b.xml", Data: makeXAdES(t, docs, xadesOpts{id: "B"})}
	container, err := BuildContainer(docs, []File{s0, s1}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	readZipEntry(t, container, "META-INF/signatures0.xml")
	readZipEntry(t, container, "META-INF/signatures1.xml")
}

func TestBuildContainer_NamespaceInheritance(t *testing.T) {
	docs := sampleDocs()
	// ds namespace lives on the wrapper, not the Signature element.
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{nsOnWrapper: true})}
	container, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	sigXML, _ := readZipEntry(t, container, "META-INF/signatures0.xml")

	// The lifted Signature element must now carry the ds declaration in its own
	// start tag (it was declared on the wrapper in the input).
	start := bytes.Index(sigXML, []byte("<ds:Signature"))
	if start < 0 {
		t.Fatalf("ds:Signature element not found in output:\n%s", sigXML)
	}
	rel := bytes.IndexByte(sigXML[start:], '>')
	if rel < 0 {
		t.Fatalf("unterminated Signature start tag")
	}
	startTag := string(sigXML[start : start+rel+1])
	if !strings.Contains(startTag, `xmlns:ds="`+nsDSig+`"`) {
		t.Fatalf("ds namespace not inherited onto Signature element; start tag = %s", startTag)
	}
	// And it must still be parseable with its references intact.
	if _, _, sigs := mustInspect(t, container); len(sigs[0].References) != 2 {
		t.Fatalf("references lost after wrapping")
	}
}

func mustInspect(t *testing.T, container []byte) (Manifest, []DataObject, []SignatureInfo) {
	t.Helper()
	m, s, o, err := Inspect(container)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	return m, o, s
}

// --- AddSignature ------------------------------------------------------------

// --- BuildUnsigned -------------------------------------------------------------

func TestBuildUnsigned_Layout(t *testing.T) {
	docs := sampleDocs()
	container, err := BuildUnsigned(docs)
	if err != nil {
		t.Fatalf("BuildUnsigned: %v", err)
	}

	// Same ASiC-E layout rules as a signed build: mimetype first, stored, no
	// data descriptor.
	if got := string(container[30:38]); got != "mimetype" {
		t.Fatalf("first entry name = %q, want mimetype", got)
	}
	method := uint16(container[8]) | uint16(container[9])<<8
	if method != zip.Store {
		t.Fatalf("mimetype must be stored (method=%d)", method)
	}
	if err := Sniff(container); err != nil {
		t.Fatalf("Sniff rejects an unsigned container: %v", err)
	}

	// Exactly mimetype + docs + manifest — no signature entries.
	zr, _ := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	want := []string{mimetypePath, "doc1.txt", "report.pdf", manifestPath}
	if len(zr.File) != len(want) {
		t.Fatalf("entry count = %d, want %d", len(zr.File), len(want))
	}
	for i, name := range want {
		if zr.File[i].Name != name {
			t.Fatalf("entry[%d] = %q, want %q", i, zr.File[i].Name, name)
		}
	}

	// Documents byte-identical; manifest lists root + both docs.
	got, _ := readZipEntry(t, container, "doc1.txt")
	if !bytes.Equal(got, docs[0].Data) {
		t.Fatalf("doc1.txt content altered")
	}
	manifest, sigs, objs, err := Inspect(container)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(manifest.Entries) != 3 {
		t.Fatalf("manifest entries = %d, want 3", len(manifest.Entries))
	}
	if len(sigs) != 0 {
		t.Fatalf("signatures = %d, want 0", len(sigs))
	}
	if len(objs) != 2 {
		t.Fatalf("data objects = %d, want 2", len(objs))
	}

	// DataObjects preserves the supplied order.
	files, err := DataObjects(container)
	if err != nil {
		t.Fatalf("DataObjects: %v", err)
	}
	if len(files) != 2 || files[0].Name != "doc1.txt" || files[1].Name != "report.pdf" {
		t.Fatalf("data-object order wrong: %+v", files)
	}
}

func TestBuildUnsigned_Errors(t *testing.T) {
	if _, err := BuildUnsigned(nil); !errors.Is(err, ErrNoDocuments) {
		t.Fatalf("want ErrNoDocuments, got %v", err)
	}
	bad := [][]File{
		{{Name: "", Data: []byte("x")}},
		{{Name: "mimetype", Data: []byte("x")}},
		{{Name: "META-INF/evil.xml", Data: []byte("x")}},
		{{Name: "../escape.txt", Data: []byte("x")}},
		{{Name: "/abs.txt", Data: []byte("x")}},
		{{Name: "dup.txt", Data: []byte("a")}, {Name: "dup.txt", Data: []byte("b")}},
	}
	for _, docs := range bad {
		if _, err := BuildUnsigned(docs); !errors.Is(err, ErrBadDocumentName) {
			t.Fatalf("docs %v: want ErrBadDocumentName, got %v", docs, err)
		}
	}
}

// The first signature lands on an unsigned container exactly like a parallel
// co-signature: via AddSignature directly, and via the CoSign fileless-merge
// path. This is the primitive that lets a multi-document set be held in its
// final container form before anyone signs.
func TestBuildUnsigned_FirstSignatureMerge(t *testing.T) {
	docs := sampleDocs()
	unsigned, err := BuildUnsigned(docs)
	if err != nil {
		t.Fatalf("BuildUnsigned: %v", err)
	}

	t.Run("AddSignature onto zero signatures", func(t *testing.T) {
		signed, err := AddSignature(unsigned, makeXAdES(t, docs, xadesOpts{id: "A"}))
		if err != nil {
			t.Fatalf("AddSignature onto unsigned: %v", err)
		}
		readZipEntry(t, signed, "META-INF/signatures0.xml")
		_, sigs, objs, err := Inspect(signed)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(sigs) != 1 || len(objs) != 2 {
			t.Fatalf("after first signature: sigs=%d objs=%d, want 1/2", len(sigs), len(objs))
		}
	})

	t.Run("CoSign fileless merge onto zero signatures", func(t *testing.T) {
		full, err := BuildContainer(docs, []File{{Name: "s.xml", Data: makeXAdES(t, docs, xadesOpts{id: "B"})}}, nil)
		if err != nil {
			t.Fatalf("BuildContainer: %v", err)
		}
		signed, err := CoSign(unsigned, makeFileless(t, full))
		if err != nil {
			t.Fatalf("CoSign onto unsigned: %v", err)
		}
		readZipEntry(t, signed, "META-INF/signatures0.xml")

		// And a second, ordinary parallel co-sign still works on top.
		full2, err := BuildContainer(docs, []File{{Name: "s.xml", Data: makeXAdES(t, docs, xadesOpts{id: "C"})}}, nil)
		if err != nil {
			t.Fatalf("BuildContainer: %v", err)
		}
		cosigned, err := CoSign(signed, makeFileless(t, full2))
		if err != nil {
			t.Fatalf("CoSign second signature: %v", err)
		}
		readZipEntry(t, cosigned, "META-INF/signatures0.xml")
		readZipEntry(t, cosigned, "META-INF/signatures1.xml")
		_, sigs, _, err := Inspect(cosigned)
		if err != nil {
			t.Fatalf("Inspect: %v", err)
		}
		if len(sigs) != 2 {
			t.Fatalf("signatures = %d, want 2", len(sigs))
		}
	})
}

func TestAddSignature(t *testing.T) {
	docs := sampleDocs()
	first := File{Name: "first.xml", Data: makeXAdES(t, docs, xadesOpts{id: "FIRST"})}
	container, err := BuildContainer(docs, []File{first}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	orig0, _ := readZipEntry(t, container, "META-INF/signatures0.xml")
	origDoc1, _ := readZipEntry(t, container, "doc1.txt")

	second := makeXAdES(t, docs, xadesOpts{id: "SECOND"})
	updated, err := AddSignature(container, second)
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}

	// New signature lands at the next free index.
	readZipEntry(t, updated, "META-INF/signatures1.xml")

	// Existing entries are byte-identical (so prior signatures stay valid).
	new0, _ := readZipEntry(t, updated, "META-INF/signatures0.xml")
	if !bytes.Equal(orig0, new0) {
		t.Fatalf("existing signature0 changed after AddSignature")
	}
	newDoc1, _ := readZipEntry(t, updated, "doc1.txt")
	if !bytes.Equal(origDoc1, newDoc1) {
		t.Fatalf("data object changed after AddSignature")
	}

	_, sigs, _, err := Inspect(updated)
	if err != nil {
		t.Fatalf("Inspect updated: %v", err)
	}
	if len(sigs) != 2 {
		t.Fatalf("signatures after add = %d, want 2", len(sigs))
	}
}

func TestAddSignature_TargetMismatch(t *testing.T) {
	docs := sampleDocs()
	first := File{Name: "first.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	container, err := BuildContainer(docs, []File{first}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	// A signature over a different set of documents.
	otherDocs := []File{{Name: "doc1.txt", Data: []byte("hello world")}, {Name: "extra.txt", Data: []byte("xxx")}}
	bad := makeXAdES(t, otherDocs, xadesOpts{})
	if _, err := AddSignature(container, bad); !errors.Is(err, ErrSignatureTargetMismatch) {
		t.Fatalf("want ErrSignatureTargetMismatch, got %v", err)
	}
}

// --- unit helpers ------------------------------------------------------------

func TestNextSignatureIndex(t *testing.T) {
	cases := []struct {
		names []string
		want  int
	}{
		{nil, 0},
		{[]string{"mimetype", "META-INF/manifest.xml"}, 0},
		{[]string{"META-INF/signatures0.xml"}, 1},
		{[]string{"META-INF/signatures0.xml", "META-INF/signatures1.xml"}, 2},
		{[]string{"META-INF/signatures.xml"}, 1}, // bare name == index 0
		{[]string{"META-INF/signatures5.xml", "META-INF/signatures2.xml"}, 6},
	}
	for _, c := range cases {
		if got := nextSignatureIndex(c.names); got != c.want {
			t.Errorf("nextSignatureIndex(%v) = %d, want %d", c.names, got, c.want)
		}
	}
}

func TestMediaType(t *testing.T) {
	cases := map[string]string{
		"a.pdf":     "application/pdf",
		"b.TXT":     "text/plain",
		"c.unknown": "application/octet-stream",
		"d.docx":    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	}
	for name, want := range cases {
		if got := mediaType(name); got != want {
			t.Errorf("mediaType(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestSafePath(t *testing.T) {
	bad := []string{"", "/etc/passwd", "../escape", "a/../../b", `..\windows`}
	for _, p := range bad {
		if safePath(p) {
			t.Errorf("safePath(%q) = true, want false", p)
		}
	}
	for _, p := range []string{"doc.pdf", "META-INF/signatures0.xml", "sub/dir/file.txt"} {
		if !safePath(p) {
			t.Errorf("safePath(%q) = false, want true", p)
		}
	}
}

// --- ExtractSignatures / AddDocuments (fileless containers) ------------------

// makeFileless strips the data objects from a complete container, producing a
// fileless one as if the signing service never had the file bytes.
func makeFileless(t *testing.T, full []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(full), int64(len(full)))
	if err != nil {
		t.Fatalf("makeFileless: open zip: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		if isDataObject(f.Name) {
			continue
		}
		if err := copyRaw(zw, f); err != nil {
			t.Fatalf("makeFileless: copy %q: %v", f.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("makeFileless: close: %v", err)
	}
	return buf.Bytes()
}

func TestAddDocuments_Complete(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	full, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	fileless := makeFileless(t, full)

	completed, err := AddDocuments(fileless, docs)
	if err != nil {
		t.Fatalf("AddDocuments: %v", err)
	}

	// Data objects are present and byte-identical to the originals.
	for _, doc := range docs {
		got, _ := readZipEntry(t, completed, doc.Name)
		if !bytes.Equal(got, doc.Data) {
			t.Fatalf("%q content differs after AddDocuments", doc.Name)
		}
	}

	// Container parses correctly with the right counts.
	_, sigs, objs, err := Inspect(completed)
	if err != nil {
		t.Fatalf("Inspect completed: %v", err)
	}
	if len(sigs) != 1 {
		t.Fatalf("signatures = %d, want 1", len(sigs))
	}
	if len(objs) != 2 {
		t.Fatalf("data objects = %d, want 2", len(objs))
	}
}

func TestAddDocuments_Errors(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	full, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	fileless := makeFileless(t, full)

	t.Run("wrong digest", func(t *testing.T) {
		badDoc := File{Name: docs[0].Name, Data: []byte("tampered content")}
		_, err := AddDocuments(fileless, []File{badDoc, docs[1]})
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("want ErrDigestMismatch, got %v", err)
		}
	})

	t.Run("wrong name", func(t *testing.T) {
		wrongName := File{Name: "other.txt", Data: docs[0].Data}
		_, err := AddDocuments(fileless, []File{wrongName, docs[1]})
		if !errors.Is(err, ErrFilenameMismatch) {
			t.Fatalf("want ErrFilenameMismatch, got %v", err)
		}
	})

	t.Run("incomplete — one doc missing", func(t *testing.T) {
		// Provide only one of the two referenced documents.
		_, err := AddDocuments(fileless, docs[:1])
		if !errors.Is(err, ErrFilenameMismatch) {
			t.Fatalf("want ErrFilenameMismatch (incomplete), got %v", err)
		}
	})

	t.Run("no signatures", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		_ = writeMimetype(zw)
		_ = zw.Close()
		_, err := AddDocuments(buf.Bytes(), docs)
		if !errors.Is(err, ErrNoSignatures) {
			t.Fatalf("want ErrNoSignatures, got %v", err)
		}
	})
}

func TestExtractSignatures_Basic(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	full, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	fileless := makeFileless(t, full)

	extracted, err := ExtractSignatures(fileless)
	if err != nil {
		t.Fatalf("ExtractSignatures: %v", err)
	}
	if len(extracted) != 1 {
		t.Fatalf("extracted %d signatures, want 1", len(extracted))
	}
	if extracted[0].Name != "META-INF/signatures0.xml" {
		t.Fatalf("Name = %q, want META-INF/signatures0.xml", extracted[0].Name)
	}
}

func TestExtractSignatures_NoSignatures(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	_ = writeMimetype(zw)
	_ = zw.Close()
	_, err := ExtractSignatures(buf.Bytes())
	if !errors.Is(err, ErrNoSignatures) {
		t.Fatalf("want ErrNoSignatures, got %v", err)
	}
}

func TestExtractSignatures_InvalidContainer(t *testing.T) {
	_, err := ExtractSignatures([]byte("not a zip"))
	if !errors.Is(err, ErrInvalidContainer) {
		t.Fatalf("want ErrInvalidContainer, got %v", err)
	}
}

func TestExtractAndMerge(t *testing.T) {
	docs := sampleDocs()

	// First party: build a complete container.
	target, err := BuildContainer(docs, []File{{Name: "first.xml", Data: makeXAdES(t, docs, xadesOpts{id: "FIRST"})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer target: %v", err)
	}

	// Second party: co-signs the same docs; signing service produces a fileless container.
	secondFull, err := BuildContainer(docs, []File{{Name: "second.xml", Data: makeXAdES(t, docs, xadesOpts{id: "SECOND"})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer second: %v", err)
	}
	fileless := makeFileless(t, secondFull)

	// Extract the co-signature and merge it into the target.
	extracted, err := ExtractSignatures(fileless)
	if err != nil {
		t.Fatalf("ExtractSignatures: %v", err)
	}
	merged, err := AddSignature(target, extracted[0].Data)
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}

	_, sigs, _, err := Inspect(merged)
	if err != nil {
		t.Fatalf("Inspect merged: %v", err)
	}
	if len(sigs) != 2 {
		t.Fatalf("merged signatures = %d, want 2", len(sigs))
	}
}

func TestExtractAndMerge_TargetMismatch(t *testing.T) {
	docs := sampleDocs()
	target, err := BuildContainer(docs, []File{{Name: "sig.xml", Data: makeXAdES(t, docs, xadesOpts{})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	// A second party that signed a different set of docs — name differs.
	otherDocs := []File{
		{Name: "doc1.txt", Data: []byte("hello world")},
		{Name: "extra.txt", Data: []byte("extra file content")},
	}
	secondFull, err := BuildContainer(otherDocs, []File{{Name: "sig2.xml", Data: makeXAdES(t, otherDocs, xadesOpts{})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer otherDocs: %v", err)
	}
	fileless := makeFileless(t, secondFull)

	extracted, err := ExtractSignatures(fileless)
	if err != nil {
		t.Fatalf("ExtractSignatures: %v", err)
	}
	if _, err := AddSignature(target, extracted[0].Data); !errors.Is(err, ErrSignatureTargetMismatch) {
		t.Fatalf("want ErrSignatureTargetMismatch, got %v", err)
	}
}

// --- DataObjects -------------------------------------------------------------

func TestDataObjects(t *testing.T) {
	docs := sampleDocs()
	container, err := BuildContainer(docs, []File{{Name: "x.xml", Data: makeXAdES(t, docs, xadesOpts{})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	objs, err := DataObjects(container)
	if err != nil {
		t.Fatalf("DataObjects: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("data objects = %d, want 2", len(objs))
	}
	byName := make(map[string][]byte, len(objs))
	for _, o := range objs {
		byName[o.Name] = o.Data
	}
	for _, d := range docs {
		got, ok := byName[d.Name]
		if !ok {
			t.Fatalf("data object %q missing", d.Name)
		}
		if !bytes.Equal(got, d.Data) {
			t.Fatalf("data object %q bytes differ", d.Name)
		}
	}
}

func TestDataObjects_Errors(t *testing.T) {
	docs := sampleDocs()
	full, err := BuildContainer(docs, []File{{Name: "x.xml", Data: makeXAdES(t, docs, xadesOpts{})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	t.Run("fileless has no data objects", func(t *testing.T) {
		if _, err := DataObjects(makeFileless(t, full)); !errors.Is(err, ErrNoDocuments) {
			t.Fatalf("want ErrNoDocuments, got %v", err)
		}
	})

	t.Run("invalid container", func(t *testing.T) {
		if _, err := DataObjects([]byte("not a zip")); !errors.Is(err, ErrInvalidContainer) {
			t.Fatalf("want ErrInvalidContainer, got %v", err)
		}
	})
}

// --- CoSign ------------------------------------------------------------------

func TestCoSign(t *testing.T) {
	docs := sampleDocs()

	// First party: a complete container with one signature.
	target, err := BuildContainer(docs, []File{{Name: "first.xml", Data: makeXAdES(t, docs, xadesOpts{id: "FIRST"})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer target: %v", err)
	}
	origSig0, _ := readZipEntry(t, target, "META-INF/signatures0.xml")
	origDoc1, _ := readZipEntry(t, target, "doc1.txt")

	// Second party signs the same data objects; the signing service returns a
	// fileless container holding only the new signature.
	secondFull, err := BuildContainer(docs, []File{{Name: "second.xml", Data: makeXAdES(t, docs, xadesOpts{id: "SECOND"})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer second: %v", err)
	}
	fileless := makeFileless(t, secondFull)

	merged, err := CoSign(target, fileless)
	if err != nil {
		t.Fatalf("CoSign: %v", err)
	}

	// Two parallel signatures now, both over the same data objects.
	_, sigs, objs, err := Inspect(merged)
	if err != nil {
		t.Fatalf("Inspect merged: %v", err)
	}
	if len(sigs) != 2 {
		t.Fatalf("merged signatures = %d, want 2", len(sigs))
	}
	if len(objs) != 2 {
		t.Fatalf("merged data objects = %d, want 2", len(objs))
	}
	readZipEntry(t, merged, "META-INF/signatures1.xml") // new sig at the next free index

	// The first signature and the data objects are untouched, so the prior
	// signature stays valid.
	newSig0, _ := readZipEntry(t, merged, "META-INF/signatures0.xml")
	if !bytes.Equal(origSig0, newSig0) {
		t.Fatalf("signatures0.xml changed after CoSign")
	}
	newDoc1, _ := readZipEntry(t, merged, "doc1.txt")
	if !bytes.Equal(origDoc1, newDoc1) {
		t.Fatalf("data object changed after CoSign")
	}
}

func TestCoSign_Errors(t *testing.T) {
	docs := sampleDocs()
	target, err := BuildContainer(docs, []File{{Name: "sig.xml", Data: makeXAdES(t, docs, xadesOpts{})}}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	t.Run("co-signature targets different data objects", func(t *testing.T) {
		otherDocs := []File{
			{Name: "doc1.txt", Data: []byte("hello world")},
			{Name: "extra.txt", Data: []byte("extra file content")},
		}
		otherFull, err := BuildContainer(otherDocs, []File{{Name: "s.xml", Data: makeXAdES(t, otherDocs, xadesOpts{})}}, nil)
		if err != nil {
			t.Fatalf("BuildContainer otherDocs: %v", err)
		}
		if _, err := CoSign(target, makeFileless(t, otherFull)); !errors.Is(err, ErrSignatureTargetMismatch) {
			t.Fatalf("want ErrSignatureTargetMismatch, got %v", err)
		}
	})

	t.Run("fileless carries no signatures", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		_ = writeMimetype(zw)
		_ = zw.Close()
		if _, err := CoSign(target, buf.Bytes()); !errors.Is(err, ErrNoSignatures) {
			t.Fatalf("want ErrNoSignatures, got %v", err)
		}
	})

	t.Run("invalid fileless", func(t *testing.T) {
		if _, err := CoSign(target, []byte("not a zip")); !errors.Is(err, ErrInvalidContainer) {
			t.Fatalf("want ErrInvalidContainer, got %v", err)
		}
	})
}

func TestAddDocuments_RoundTrip(t *testing.T) {
	docs := sampleDocs()
	sig := File{Name: "xades.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	original, err := BuildContainer(docs, []File{sig}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	origSig0, _ := readZipEntry(t, original, "META-INF/signatures0.xml")

	fileless := makeFileless(t, original)
	completed, err := AddDocuments(fileless, docs)
	if err != nil {
		t.Fatalf("AddDocuments: %v", err)
	}

	// Data objects match the originals byte-for-byte.
	for _, doc := range docs {
		got, _ := readZipEntry(t, completed, doc.Name)
		if !bytes.Equal(got, doc.Data) {
			t.Fatalf("round-trip: %q content differs", doc.Name)
		}
	}

	// Signature is byte-for-byte unchanged (so it remains valid).
	newSig0, _ := readZipEntry(t, completed, "META-INF/signatures0.xml")
	if !bytes.Equal(origSig0, newSig0) {
		t.Fatalf("round-trip: signatures0.xml was modified by AddDocuments")
	}
}

// Signing programs name their signature files in ways of their own.
func TestSignatureFilesOfOtherPrograms(t *testing.T) {
	docs := sampleDocs()
	named := func(names ...string) []byte {
		entries := []zipEntry{{name: mimetypePath, content: []byte(MimeType), method: zip.Store}}
		for _, d := range docs {
			entries = append(entries, zipEntry{name: d.Name, content: d.Data, method: zip.Deflate})
		}
		for _, n := range names {
			entries = append(entries, zipEntry{name: n, content: makeXAdES(t, docs, xadesOpts{id: "S1"}), method: zip.Deflate})
		}
		return buildZip(t, entries)
	}

	for _, name := range []string{
		"META-INF/edoc-signatures-S1.xml", "META-INF/signatures-1.xml", "META-INF/ASiCsignatures.xml", "META-INF/signatures001.xml",
	} {
		container := named(name)
		_, signatures, _, err := Inspect(container)
		if err != nil || len(signatures) != 1 || signatures[0].Path != name {
			t.Errorf("%s: Inspect = %+v, %v", name, signatures, err)
			continue
		}
		files, err := ExtractSignatures(container)
		if err != nil {
			t.Errorf("%s: ExtractSignatures: %v", name, err)
			continue
		}
		if err := CheckReferences(docs, files); err != nil {
			t.Errorf("%s: CheckReferences: %v", name, err)
		}
	}

	for _, name := range []string{"META-INF/manifest.xml", "META-INF/signature.p7s", "META-INF/old/signatures0.xml", "signatures0.xml"} {
		if isSignatureFile(name) {
			t.Errorf("%s is taken for a signature file", name)
		}
	}

	// A further signature gets a name of its own beside theirs.
	both, err := AddSignature(named("META-INF/edoc-signatures-S1.xml"), makeXAdES(t, docs, xadesOpts{id: "S2"}))
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	if _, signatures, _, err := Inspect(both); err != nil || len(signatures) != 2 || signatures[1].Path != "META-INF/signatures0.xml" {
		t.Errorf("after AddSignature: %+v, %v", signatures, err)
	}
}
