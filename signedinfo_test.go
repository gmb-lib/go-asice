package asice

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Only what a verifier takes for the signed references counts: the references
// of the one ds:SignedInfo of a signature.
func TestReferencesAVerifierWouldNotRead(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("signed")}
	b := File{Name: "b.txt", Data: []byte("put in later")}
	genuine := string(makeXAdES(t, []File{a}, xadesOpts{}))

	refTo := func(prefix string, f File) string {
		return fmt.Sprintf(`<%[1]s:Reference URI="%[2]s"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
			`<ds:DigestValue>%[3]s</ds:DigestValue></%[1]s:Reference>`, prefix, f.Name, sha256b64(f.Data))
	}
	infoNaming := func(prefix string, f File) string {
		return `<` + prefix + `:SignedInfo xmlns:x="urn:example:other">` + refTo("ds", f) + `</` + prefix + `:SignedInfo>`
	}
	// edit puts add in front of the first mark in the genuine signature.
	edit := func(mark, add string) string {
		out := strings.Replace(genuine, mark, add+mark, 1)
		if out == genuine {
			t.Fatalf("no %q in the signature", mark)
		}

		return out
	}
	object := func(inner string) string { return edit(`</ds:Signature>`, `<ds:Object>`+inner+`</ds:Object>`) }
	nested := func(info string) string {
		return `<ds:Signature Id="N">` + info + `<ds:SignatureValue>Zm9v</ds:SignatureValue></ds:Signature>`
	}

	read := func(signature string) (ContainerCoverage, error) {
		return Coverage(withSignatures(t, []File{a, b}, File{Name: "META-INF/signatures0.xml", Data: []byte(signature)}))
	}
	onlyA := ContainerCoverage{Signatures: 1, Files: []FileCoverage{{Name: "a.txt", Covered: 1}, {Name: "b.txt"}}}

	for name, signature := range map[string]string{
		"a SignedInfo of another namespace": edit(`<ds:SignatureValue>`, `<x:SignedInfo xmlns:x="urn:example:other">`+refTo("ds", b)+`</x:SignedInfo>`),
		"a SignedInfo inside ds:Object":     object(infoNaming("ds", b)),
		"an attribute of another namespace": strings.Replace(genuine, `URI="a.txt"`, `URI="a.txt" xmlns:x="urn:example:other" x:URI="b.txt"`, 1),
		"a countersignature":                object(nested(`<ds:SignedInfo><ds:Reference URI="#value"><ds:DigestMethod Algorithm="x"/><ds:DigestValue>Zm9v</ds:DigestValue></ds:Reference></ds:SignedInfo>`)),
	} {
		got, err := read(signature)
		if err != nil || !reflect.DeepEqual(got, onlyA) {
			t.Errorf("%s: Coverage = %+v, %v; want %+v", name, got, err, onlyA)
		}
	}

	inReference := func(add string) string { return edit(`</ds:Reference>`, add) }
	for name, signature := range map[string]string{
		"a second SignedInfo after the first":          edit(`<ds:SignatureValue>`, infoNaming("ds", b)),
		"a second SignedInfo before the first":         edit(`<ds:SignedInfo>`, infoNaming("ds", b)),
		"no SignedInfo":                                strings.ReplaceAll(genuine, "ds:SignedInfo", "ds:Object"),
		"a Reference of another namespace":             edit(`</ds:SignedInfo>`, `<x:Reference xmlns:x="urn:example:other" URI="b.txt"/>`),
		"another element in SignedInfo":                edit(`</ds:SignedInfo>`, `<ds:Object>`+refTo("ds", b)+`</ds:Object>`),
		"a second DigestValue":                         inReference(`<ds:DigestValue>Zm9v</ds:DigestValue>`),
		"a second DigestMethod":                        inReference(`<ds:DigestMethod Algorithm="urn:example:unknown"/>`),
		"a DigestValue of another namespace":           inReference(`<x:DigestValue xmlns:x="urn:example:other">Zm9v</x:DigestValue>`),
		"an element inside DigestValue":                strings.Replace(genuine, `<ds:DigestValue>`, `<ds:DigestValue><ds:x/>`, 1),
		"a second URI":                                 strings.Replace(genuine, `URI="a.txt"`, `URI="a.txt" URI="b.txt"`, 1),
		"a signature inside another that names a file": object(nested(`<ds:SignedInfo>` + refTo("ds", b) + `</ds:SignedInfo>`)),
	} {
		if got, err := read(signature); !errors.Is(err, ErrMalformedXAdES) {
			t.Errorf("%s: Coverage = %+v, %v; want ErrMalformedXAdES", name, got, err)
		}
	}

	// One name twice in the signed references: one signature, and both digests
	// have to fit.
	twice := edit(`</ds:SignedInfo>`, strings.Replace(refTo("ds", a), sha256b64(a.Data), sha256b64(b.Data), 1))
	got, err := read(twice)
	if err != nil || got.Signatures != 1 || !got.Files[0].Changed || got.Files[0].Covered != 0 {
		t.Errorf("a name twice: Coverage = %+v, %v", got, err)
	}
}
