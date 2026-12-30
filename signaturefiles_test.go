package asice

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

func TestIsSignatureFile(t *testing.T) {
	for name, want := range map[string]bool{
		"META-INF/signatures0.xml":          true,
		"META-INF/edoc-signatures-S1.xml":   true,
		"META-INF/signature1.xml":           true,
		"META-INF/my-signature.xml":         true,
		"META-INF/x/signatures0.xml":        true,
		"META-INF/signature.p7s":            true,
		"META-INF/manifest.xml":             false,
		"META-INF/ASiCManifest.xml":         false,
		"META-INF/signaturesManifest.xml":   false,
		"META-INF/Signatures0.xml":          false,
		"META-INF/signatures0.txt":          false,
		"meta-inf/signatures0.xml":          false,
		"signatures0.xml":                   false,
		"other/META-INF/signatures0.xml":    false,
		"META-INF/signatures0.xml/":         false,
		"META-INF/x/evidence-signature.tst": false,
	} {
		if got := IsSignatureFile(name); got != want {
			t.Errorf("IsSignatureFile(%q) = %v, want %v", name, got, want)
		}
	}
}

// A signature under any name the validator takes is read.
func TestSignatureFilesTheValidatorTakes(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("signed")}
	b := File{Name: "b.txt", Data: []byte("put in later")}

	for _, name := range []string{"META-INF/signature1.xml", "META-INF/x/signatures0.xml", "META-INF/my-signature.xml"} {
		container := withSignatures(t, []File{a, b}, File{Name: name, Data: makeXAdES(t, []File{a}, xadesOpts{})})

		c, err := Coverage(container)
		if err != nil || c.Signatures != 1 || !slices.Equal(c.NotCoveredByAll(), []string{"b.txt"}) {
			t.Errorf("%s: Coverage = %+v, %v", name, c, err)
		}
		if _, signatures, _, err := Inspect(container); err != nil || len(signatures) != 1 || signatures[0].Path != name {
			t.Errorf("%s: Inspect = %+v, %v", name, signatures, err)
		}
		if files, err := ExtractSignatures(container); err != nil || len(files) != 1 {
			t.Errorf("%s: ExtractSignatures = %d files, %v", name, len(files), err)
		}
		merged, err := AddSignature(container, makeXAdES(t, []File{a, b}, xadesOpts{id: "S2"}))
		if err != nil {
			t.Errorf("%s: AddSignature: %v", name, err)
			continue
		}
		if _, signatures, _, err := Inspect(merged); err != nil || len(signatures) != 2 {
			t.Errorf("%s: after AddSignature: %+v, %v", name, signatures, err)
		}
	}
}

// What only the wider rule takes and holds no signature is left alone; a file
// named as signature files are is held to be one.
func TestOtherXMLUnderASignatureLikeName(t *testing.T) {
	docs := sampleDocs()
	signature := File{Name: "META-INF/signatures0.xml", Data: makeXAdES(t, docs, xadesOpts{})}
	other := File{Name: "META-INF/x/signature-policy.xml", Data: []byte(`<policy><rule/></policy>`)}
	container := withSignatures(t, docs, signature, other)

	if c, err := Coverage(container); err != nil || c.Signatures != 1 {
		t.Errorf("Coverage = %+v, %v", c, err)
	}
	if _, signatures, _, err := Inspect(container); err != nil || len(signatures) != 1 {
		t.Errorf("Inspect = %+v, %v", signatures, err)
	}
	files, err := ExtractSignatures(container)
	if err != nil || len(files) != 1 || files[0].Name != signature.Name {
		t.Errorf("ExtractSignatures = %+v, %v", files, err)
	}
	if _, err := ExtractSignatures(withSignatures(t, docs, other)); !errors.Is(err, ErrNoSignatures) {
		t.Errorf("ExtractSignatures of no signature: %v", err)
	}
	if _, err := CoSign(withSignatures(t, docs), container); err != nil {
		t.Errorf("CoSign: %v", err)
	}

	for _, broken := range []File{
		{Name: "META-INF/signatures1.xml", Data: []byte(`<policy/>`)},
		{Name: "META-INF/my-signature.xml", Data: []byte(`<policy>`)},
	} {
		if _, err := Coverage(withSignatures(t, docs, signature, broken)); !errors.Is(err, ErrMalformedXAdES) {
			t.Errorf("%s: %v", broken.Name, err)
		}
	}
}

func TestCoverageSignaturesOfAFormNotRead(t *testing.T) {
	docs := sampleDocs()
	c, err := Coverage(withSignatures(t, docs, File{Name: "META-INF/signature.p7s", Data: []byte{0x30, 0x80}}))
	want := ContainerCoverage{Unread: 1, Files: []FileCoverage{{Name: "doc1.txt"}, {Name: "report.pdf"}}}
	if err != nil || !reflect.DeepEqual(c, want) || c.NotCoveredByAll() != nil {
		t.Errorf("Coverage = %+v, %v; want %+v", c, err, want)
	}
}

// A changed file is not covered by the signature that names it.
func TestNotCoveredByAllListsAChangedFile(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("first")}
	b := File{Name: "b.txt", Data: []byte("second")}
	exchanged := []File{{Name: "a.txt", Data: b.Data}, {Name: "b.txt", Data: a.Data}}

	c, err := Coverage(withSignatures(t, exchanged, File{Name: "META-INF/signatures0.xml", Data: makeXAdES(t, []File{a, b}, xadesOpts{})}))
	if err != nil || !c.Altered() || !slices.Equal(c.NotCoveredByAll(), []string{"a.txt", "b.txt"}) {
		t.Errorf("Coverage = %+v, %v; NotCoveredByAll = %q", c, err, c.NotCoveredByAll())
	}
}
