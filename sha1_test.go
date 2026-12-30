package asice

import (
	"crypto/sha1" //nolint:gosec // the tests make signatures of the kind that is refused
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	uriSHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
	uriSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	uriSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	uriSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// signatureBy is a signature file that names each document with the digest
// algorithm of the same place, the digest right.
func signatureBy(t *testing.T, name string, docs []File, algorithms ...string) File {
	t.Helper()
	data := string(makeXAdES(t, docs, xadesOpts{}))
	done := 0 // the references in front of it are already written
	for i, d := range docs {
		var digest []byte
		switch algorithms[i] {
		case uriSHA1:
			sum := sha1.Sum(d.Data) //nolint:gosec // see the import
			digest = sum[:]
		case uriSHA256:
			sum := sha256.Sum256(d.Data)
			digest = sum[:]
		case uriSHA384:
			sum := sha512.Sum384(d.Data)
			digest = sum[:]
		case uriSHA512:
			sum := sha512.Sum512(d.Data)
			digest = sum[:]
		}
		old := fmt.Sprintf(`<ds:DigestMethod Algorithm="%s"/><ds:DigestValue>%s</ds:DigestValue>`,
			uriSHA256, sha256b64(d.Data))
		with := fmt.Sprintf(`<ds:DigestMethod Algorithm="%s"/><ds:DigestValue>%s</ds:DigestValue>`,
			algorithms[i], base64.StdEncoding.EncodeToString(digest))
		at := strings.Index(data[done:], old)
		if at < 0 {
			t.Fatalf("no reference to %q in the fixture", d.Name)
		}
		data = data[:done] + data[done:done+at] + with + data[done+at+len(old):]
		done += at + len(with)
	}

	return File{Name: name, Data: []byte(data)}
}

// refusedForSHA1 checks that err is the refusal of a SHA-1 digest and that its
// text names the digest, the file and the signature.
func refusedForSHA1(t *testing.T, err error, file, signature string) {
	t.Helper()
	if !errors.Is(err, ErrSHA1Digest) || !errors.Is(err, ErrUnsupportedDigest) {
		t.Fatalf("got %v; want ErrSHA1Digest, which is also ErrUnsupportedDigest", err)
	}
	for _, part := range []string{"SHA-1", fmt.Sprintf("%q", file), fmt.Sprintf("%q", signature)} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%q does not name %s", err, part)
		}
	}
}

func TestReferenceCheckRefusesSHA1(t *testing.T) {
	docs := sampleDocs()
	good := signatureBy(t, "good.xml", docs, uriSHA256, uriSHA256)

	cases := []struct {
		name       string
		signatures []File
		file       string // the one the refusal names
	}{
		{"every reference", []File{signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1)}, "doc1.txt"},
		{"one reference of two", []File{signatureBy(t, "old.xml", docs, uriSHA256, uriSHA1)}, "report.pdf"},
		{"beside a good signature", []File{good, signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1)}, "doc1.txt"},
		{"in front of a good signature", []File{signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1), good}, "doc1.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refusedForSHA1(t, CheckReferences(docs, c.signatures), c.file, "old.xml")

			container, err := BuildContainer(docs, c.signatures, nil)
			refusedForSHA1(t, err, c.file, "old.xml")
			if container != nil {
				t.Errorf("a refused BuildContainer gave %d bytes", len(container))
			}
		})
	}
}

// A file named twice, once with SHA-256, is still named with SHA-1.
func TestReferenceCheckRefusesSHA1BesideSHA256ForOneFile(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("x")}
	signature := signatureBy(t, "old.xml", []File{a, a}, uriSHA256, uriSHA1)

	refusedForSHA1(t, CheckReferences([]File{a}, []File{signature}), "a.txt", "old.xml")
}

func TestReferenceCheckTakesSHA2(t *testing.T) {
	docs := sampleDocs()
	for _, algorithm := range []string{uriSHA256, uriSHA384, uriSHA512} {
		signature := signatureBy(t, "s.xml", docs, algorithm, algorithm)
		if err := CheckReferences(docs, []File{signature}); err != nil {
			t.Errorf("%s: CheckReferences: %v", algorithm, err)
		}
		if _, err := BuildContainer(docs, []File{signature}, nil); err != nil {
			t.Errorf("%s: BuildContainer: %v", algorithm, err)
		}
	}
}

// The reference of a signature to its own properties is not one to a file, and
// its digest is not looked at.
func TestReferenceCheckLooksAtReferencesToFilesOnly(t *testing.T) {
	docs := sampleDocs()
	signature := signatureBy(t, "s.xml", docs, uriSHA256, uriSHA256)
	data := string(signature.Data)
	at := strings.Index(data, `URI="#sp-`)
	if at < 0 {
		t.Fatal("no properties reference in the fixture")
	}
	signature.Data = []byte(data[:at] + strings.Replace(data[at:], uriSHA256, uriSHA1, 1))

	if err := CheckReferences(docs, []File{signature}); err != nil {
		t.Errorf("CheckReferences: %v", err)
	}
}

// Without the reference check the container is built.
func TestBuildContainerWithoutTheReferenceCheckTakesSHA1(t *testing.T) {
	docs := sampleDocs()
	signature := signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1)

	if _, err := BuildContainer(docs, []File{signature}, &BuildOptions{SkipReferenceCheck: true}); err != nil {
		t.Errorf("BuildContainer: %v", err)
	}
}

// oldContainer is a container that holds one signature made with SHA-1.
func oldContainer(t *testing.T, docs []File) []byte {
	t.Helper()
	signature := signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1)
	container, err := BuildContainer(docs, []File{signature}, &BuildOptions{SkipReferenceCheck: true})
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	return container
}

// A new signature that names a file by SHA-1 is added to no container.
func TestMergingRefusesANewSignatureMadeWithSHA1(t *testing.T) {
	docs := sampleDocs()
	unsigned, err := BuildUnsigned(docs)
	if err != nil {
		t.Fatalf("BuildUnsigned: %v", err)
	}
	good := signatureBy(t, "good.xml", docs, uriSHA256, uriSHA256)
	old := signatureBy(t, "old.xml", docs, uriSHA256, uriSHA1)
	fileless := func(signatures ...File) []byte {
		for i := range signatures {
			signatures[i].Name = fmt.Sprintf("META-INF/signatures%d.xml", i)
		}

		return withSignatures(t, nil, signatures...)
	}

	for name, container := range map[string][]byte{
		"unsigned": unsigned, "signed": signedContainer(t, docs, "S0"), "signed with SHA-1": oldContainer(t, docs),
	} {
		got, err := AddSignature(container, old.Data)
		if !errors.Is(err, ErrSHA1Digest) || !errors.Is(err, ErrUnsupportedDigest) || got != nil {
			t.Errorf("%s, AddSignature: %d bytes, %v", name, len(got), err)
		} else if !strings.Contains(err.Error(), "SHA-1") || !strings.Contains(err.Error(), `"report.pdf"`) {
			t.Errorf("%q does not name the digest and the file", err)
		}

		// The good signature in front of it is not added either.
		got, err = CoSign(container, fileless(good, old))
		if got != nil {
			t.Errorf("%s: a refused CoSign gave %d bytes", name, len(got))
		}
		refusedForSHA1(t, err, "report.pdf", "META-INF/signatures1.xml")
	}
}

// What stands in a container already is not judged.
func TestAnOldContainerTakesANewGoodSignature(t *testing.T) {
	docs := sampleDocs()
	old := oldContainer(t, docs)
	good := signatureBy(t, "good.xml", docs, uriSHA256, uriSHA256)

	added, err := AddSignature(old, good.Data)
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	merged, err := CoSign(old, withSignatures(t, nil, File{Name: "META-INF/signatures0.xml", Data: good.Data}))
	if err != nil {
		t.Fatalf("CoSign: %v", err)
	}
	for name, container := range map[string][]byte{"AddSignature": added, "CoSign": merged} {
		if got, err := ExtractSignatures(container); err != nil || len(got) != 2 {
			t.Errorf("%s: %d signatures, %v", name, len(got), err)
		}
	}
}

// A container signed with SHA-1 long ago is read and filled as any other.
func TestOldContainerSignedWithSHA1IsReadAndFilled(t *testing.T) {
	docs := sampleDocs()
	signature := signatureBy(t, "old.xml", docs, uriSHA1, uriSHA1)
	container, err := BuildContainer(docs, []File{signature}, &BuildOptions{SkipReferenceCheck: true})
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}

	_, signatures, _, err := Inspect(container)
	if err != nil || len(signatures) != 1 || signatures[0].References[0].Algorithm != uriSHA1 {
		t.Errorf("Inspect: %+v, %v", signatures, err)
	}
	coverage, err := Coverage(container)
	if err != nil || coverage.Signatures != 1 || len(coverage.Files) != len(docs) || coverage.Files[0].Covered != 1 || coverage.Files[1].Covered != 1 {
		t.Errorf("Coverage: %+v, %v", coverage, err)
	}
	if got, err := ExtractSignatures(container); err != nil || len(got) != 1 {
		t.Errorf("ExtractSignatures: %d, %v", len(got), err)
	}
	if got, err := DataObjects(container); err != nil || len(got) != len(docs) {
		t.Errorf("DataObjects: %d, %v", len(got), err)
	}
	filled, err := AddDocuments(makeFileless(t, container), docs)
	if err != nil {
		t.Fatalf("AddDocuments: %v", err)
	}
	if got, err := DataObjects(filled); err != nil || len(got) != len(docs) {
		t.Errorf("DataObjects of the filled container: %d, %v", len(got), err)
	}
}
