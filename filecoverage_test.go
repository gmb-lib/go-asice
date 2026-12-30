package asice

import (
	"archive/zip"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// withSignatures is a container of the given files and signature files.
func withSignatures(t *testing.T, files []File, signatures ...File) []byte {
	t.Helper()
	entries := []zipEntry{{name: mimetypePath, content: []byte(MimeType), method: zip.Store}}
	for _, f := range append(append([]File(nil), files...), signatures...) {
		entries = append(entries, zipEntry{name: f.Name, content: f.Data, method: zip.Deflate})
	}
	return buildZip(t, entries)
}

// signedOver is a container of the given files with one signature file for every
// set of files a signature was made over.
func signedOver(t *testing.T, files []File, sets ...[]File) []byte {
	t.Helper()
	signatures := make([]File, len(sets))
	for i, set := range sets {
		signatures[i] = File{Name: signatureFileName(i), Data: makeXAdES(t, set, xadesOpts{})}
	}
	return withSignatures(t, files, signatures...)
}

func TestCoverage(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("first")}
	b := File{Name: "b.txt", Data: []byte("second")}
	changedA := File{Name: "a.txt", Data: []byte("first, edited")}
	both := []File{a, b}

	cases := []struct {
		name      string
		container []byte
		want      ContainerCoverage
	}{
		{
			name:      "every file covered by every signature",
			container: signedOver(t, both, both, both),
			want:      ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "a.txt", Covered: 2}, {Name: "b.txt", Covered: 2}}},
		},
		{
			name:      "a file no signature names",
			container: signedOver(t, both, []File{a}),
			want:      ContainerCoverage{Signatures: 1, Files: []FileCoverage{{Name: "a.txt", Covered: 1}, {Name: "b.txt"}}},
		},
		{
			name:      "a second signature covers both",
			container: signedOver(t, both, []File{a}, both),
			want:      ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "a.txt", Covered: 2}, {Name: "b.txt", Covered: 1}}},
		},
		{
			name:      "no signature",
			container: signedOver(t, both),
			want:      ContainerCoverage{Files: []FileCoverage{{Name: "a.txt"}, {Name: "b.txt"}}},
		},
		{
			name:      "a file changed after signing",
			container: signedOver(t, []File{changedA, b}, both),
			want:      ContainerCoverage{Signatures: 1, Files: []FileCoverage{{Name: "a.txt", Changed: true}, {Name: "b.txt", Covered: 1}}},
		},
		{
			name:      "changed for one signature, covered by another",
			container: signedOver(t, []File{changedA}, []File{a}, []File{changedA}),
			want:      ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "a.txt", Covered: 1, Changed: true}}},
		},
		{
			name:      "a signed file taken out",
			container: signedOver(t, []File{b}, both, both),
			want:      ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "b.txt", Covered: 2}}, Missing: []string{"a.txt"}},
		},
	}
	for _, c := range cases {
		got, err := Coverage(c.container)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Coverage = %+v, %v; want %+v", c.name, got, err, c.want)
		}
	}
}

func TestCoverageDigestThatCannotBeComputed(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("first")}
	unknown := strings.Replace(string(makeXAdES(t, []File{a}, xadesOpts{})),
		"http://www.w3.org/2001/04/xmlenc#sha256", "urn:example:unknown", 1)
	// The digest is of other bytes than the file's own, as after a transform.
	transformed := strings.Replace(string(makeXAdES(t, []File{{Name: "a.txt", Data: []byte("canonical")}}, xadesOpts{})),
		`<ds:DigestMethod`, `<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod`, 1)

	for name, signature := range map[string]string{"unknown algorithm": unknown, "transformed file": transformed} {
		got, err := Coverage(withSignatures(t, []File{a}, File{Name: "META-INF/signatures0.xml", Data: []byte(signature)}))
		want := ContainerCoverage{Signatures: 1, Files: []FileCoverage{{Name: "a.txt", Unchecked: 1}}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Coverage = %+v, %v; want %+v", name, got, err, want)
		}
	}
}

func TestCoverageAsOtherProgramsWrite(t *testing.T) {
	spaced := File{Name: "my file.txt", Data: []byte("first")}
	b := File{Name: "b.txt", Data: []byte("second")}
	// Names as two signatures write them, both in one signature file named as
	// another program names it.
	encoded := makeXAdES(t, []File{{Name: "my%20file.txt", Data: spaced.Data}}, xadesOpts{id: "S1"})
	dotted := makeXAdES(t, []File{{Name: "./my file.txt", Data: spaced.Data}, {Name: `.\b.txt`, Data: b.Data}}, xadesOpts{id: "S2"})
	const declaration = `<?xml version="1.0" encoding="UTF-8"?>`
	one := declaration + `<asic:XAdESSignatures xmlns:asic="` + nsXAdESSignatures + `">` +
		strings.TrimPrefix(string(encoded), declaration) + strings.TrimPrefix(string(dotted), declaration) +
		`</asic:XAdESSignatures>`

	got, err := Coverage(withSignatures(t, []File{spaced, b}, File{Name: "META-INF/edoc-signatures-S1.xml", Data: []byte(one)}))
	want := ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "my file.txt", Covered: 2}, {Name: "b.txt", Covered: 1}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Coverage = %+v, %v; want %+v", got, err, want)
	}
}

func TestCoverageReferenceToAnotherEntry(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("first")}
	manifest := File{Name: manifestPath, Data: []byte("<manifest/>")}
	// The mimetype is in the archive as withSignatures writes it.
	mimetype := File{Name: mimetypePath, Data: []byte(MimeType)}
	signature := File{Name: "META-INF/signatures0.xml", Data: makeXAdES(t, []File{a, mimetype, manifest, {Name: "gone.txt"}}, xadesOpts{})}

	got, err := Coverage(withSignatures(t, []File{a, manifest}, signature))
	want := ContainerCoverage{Signatures: 1, Files: []FileCoverage{{Name: "a.txt", Covered: 1}}, Missing: []string{"gone.txt"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Coverage = %+v, %v; want %+v", got, err, want)
	}

	// A folder of the name is not the file.
	got, err = Coverage(withSignatures(t, []File{a, {Name: "gone.txt/"}, manifest}, signature))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("with a folder: Coverage = %+v, %v; want %+v", got, err, want)
	}
}

func TestContainerCoverageAnswers(t *testing.T) {
	c := ContainerCoverage{Signatures: 2, Files: []FileCoverage{
		{Name: "both", Covered: 2},
		{Name: "one", Covered: 1},
		{Name: "one and one unchecked", Covered: 1, Unchecked: 1},
		{Name: "unchecked and not named", Unchecked: 1},
		{Name: "none"},
	}}
	if got, want := c.NotCoveredByAll(), []string{"one", "unchecked and not named", "none"}; !reflect.DeepEqual(got, want) {
		t.Errorf("NotCoveredByAll = %q, want %q", got, want)
	}
	if c.Altered() {
		t.Error("Altered, though no file is changed or missing")
	}

	changed := ContainerCoverage{Signatures: 2, Files: []FileCoverage{{Name: "a", Covered: 1, Changed: true}}}
	if !changed.Altered() || !reflect.DeepEqual(changed.NotCoveredByAll(), []string{"a"}) {
		t.Errorf("a changed file: Altered = %v, NotCoveredByAll = %q", changed.Altered(), changed.NotCoveredByAll())
	}
	if !(ContainerCoverage{Signatures: 1, Missing: []string{"a"}}).Altered() {
		t.Error("a missing name is not Altered")
	}
	unsigned := ContainerCoverage{Files: []FileCoverage{{Name: "a"}}}
	if unsigned.Altered() || unsigned.NotCoveredByAll() != nil {
		t.Errorf("no signature: Altered = %v, NotCoveredByAll = %q", unsigned.Altered(), unsigned.NotCoveredByAll())
	}
}

// Every name is compared once, however many files and references there are: the
// work is their sum, not their product.
func TestCoverageComparesEveryNameOnce(t *testing.T) {
	const files, repeats = 100, 1000
	objects := make([]File, files)
	for i := range objects {
		objects[i] = File{Name: fmt.Sprintf("f%d", i), Data: []byte("x")}
	}
	referred := make([]File, repeats)
	for i := range referred {
		referred[i] = objects[0]
	}
	container := signedOver(t, objects, referred)

	calls := 0
	nameOf = func(name string) string { calls++; return entryName(name) }
	defer func() { nameOf = entryName }()

	c, err := Coverage(container)
	if err != nil || c.Files[0].Covered != 1 || len(c.NotCoveredByAll()) != files-1 {
		t.Fatalf("Coverage = %+v, %v", c.Files[0], err)
	}
	// The references, the files, and the entries once more for the missing names.
	if most := repeats + files + files + 2; calls > most {
		t.Errorf("%d names compared, want at most %d", calls, most)
	}
}

func TestCoverageRefusals(t *testing.T) {
	broken := withSignatures(t, sampleDocs(), File{Name: "META-INF/signatures0.xml", Data: []byte("<nothing/>")})
	if _, err := Coverage(broken); !errors.Is(err, ErrMalformedXAdES) {
		t.Errorf("a signature file without a signature: %v", err)
	}
	if _, err := Coverage([]byte("%PDF-1.7")); !errors.Is(err, ErrInvalidContainer) {
		t.Errorf("not an archive: %v", err)
	}
	if _, err := Coverage(sampleContainer(t), WithLimits(Limits{MaxEntries: 1})); !errors.Is(err, ErrTooManyEntries) {
		t.Errorf("too many entries: %v", err)
	}
}
