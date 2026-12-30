package asice

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// manyUnderOneNamespace is a signature file with one long namespace on its outer
// element and many small signatures of the given file inside it.
func manyUnderOneNamespace(f File, size, signatures int) []byte {
	one := `<ds:Signature><ds:SignedInfo><ds:Reference URI="` + f.Name + `">` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue>` + sha256b64(f.Data) + `</ds:DigestValue></ds:Reference></ds:SignedInfo></ds:Signature>`

	return []byte(`<w xmlns:ds="` + nsDSig + `" xmlns:q="` + strings.Repeat("q", size) + `">` +
		strings.Repeat(one, signatures) + `</w>`)
}

func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}

// Reading a signature file copies no namespace into its signatures: what it
// costs goes with the file's size.
func TestReadingDoesNotCopyNamespaces(t *testing.T) {
	const size, signatures = 64 << 10, 500 // copied, 32 MiB
	a := File{Name: "a.txt", Data: []byte("x")}
	container := withSignatures(t, []File{a}, File{Name: "META-INF/signatures0.xml", Data: manyUnderOneNamespace(a, size, signatures)})

	for name, read := range map[string]func() error{
		"Inspect":  func() error { _, _, _, err := Inspect(container); return err },
		"Coverage": func() error { _, err := Coverage(container); return err },
	} {
		var err error
		if got := allocated(func() { err = read() }); err != nil || got > 16<<20 {
			t.Errorf("%s: %d MiB allocated, %v", name, got>>20, err)
		}
	}
}

// A merged signature carries the namespaces it stood under, and what that makes
// is held to the Limits.
func TestMergingIsHeldToTheLimits(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("x")}
	container := withSignatures(t, []File{a})
	signature := manyUnderOneNamespace(a, 64<<10, 100)

	for name, c := range map[string]struct {
		limits Limits
		want   error
	}{
		"in all":   {Limits{MaxTotalBytes: 1 << 20}, ErrTooLarge},
		"each":     {Limits{MaxEntryBytes: 32 << 10}, ErrTooLarge},
		"how many": {Limits{MaxEntries: 50}, ErrTooManyEntries},
	} {
		var err error
		got := allocated(func() { _, err = AddSignature(container, signature, WithLimits(c.limits)) })
		if !errors.Is(err, c.want) || got > 16<<20 {
			t.Errorf("%s: %v, %d MiB allocated; want %v", name, err, got>>20, c.want)
		}
	}
	if _, err := AddSignature(container, signature); err != nil {
		t.Errorf("within the default limits: %v", err)
	}
	if _, err := BuildContainer([]File{a}, []File{{Name: "s.xml", Data: manyUnderOneNamespace(a, 400<<10, 400)}}, nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("BuildContainer: %v", err)
	}
}

func TestSignatureFileNestedTooDeep(t *testing.T) {
	deep := []byte(strings.Repeat("<a>", 100000) + strings.Repeat("</a>", 100000))
	if _, err := parseSignatures(deep); !errors.Is(err, ErrMalformedXAdES) || !strings.Contains(err.Error(), "deep") {
		t.Errorf("parseSignatures: %v", err)
	}
}

// However many references name a file, its digest is computed once.
func TestOneDigestForAFileAndAlgorithm(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("x")}
	refs := make([]File, 200)
	for i := range refs {
		refs[i] = a
	}
	signature := File{Name: "s.xml", Data: makeXAdES(t, refs, xadesOpts{})}

	calls := 0
	hashFile = func(algorithm string, data []byte) (string, error) { calls++; return digestBase64(algorithm, data) }
	defer func() { hashFile = digestBase64 }()

	for name, check := range map[string]func() error{
		"CheckReferences": func() error { return CheckReferences([]File{a}, []File{signature, signature}) },
		"AddSignature": func() error {
			_, err := AddSignature(withSignatures(t, []File{a}), signature.Data)
			return err
		},
		"AddDocuments": func() error {
			_, err := AddDocuments(withSignatures(t, nil, File{Name: "META-INF/signatures0.xml", Data: signature.Data}), []File{a})
			return err
		},
	} {
		calls = 0
		if err := check(); err != nil || calls != 1 {
			t.Errorf("%s: %d digests, %v", name, calls, fmt.Sprint(err))
		}
	}
}

// manifestOf is a manifest.xml with this many rows.
func manifestOf(rows int) File {
	return File{Name: manifestPath, Data: []byte("<manifest>" + strings.Repeat(`<file-entry full-path="a.txt"/>`, rows) + "</manifest>")}
}

// A manifest that lists more files than the archive may hold entries is refused
// while it is read, and its rows are not kept.
func TestManifestRowsAreBounded(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("x")}
	most := DefaultLimits.MaxEntries + 1 // and the row of the container itself

	if m, _, _, err := Inspect(withSignatures(t, []File{a}, manifestOf(most))); err != nil || len(m.Entries) != most {
		t.Errorf("as many rows as there may be: %d rows, %v", len(m.Entries), err)
	}
	over := withSignatures(t, []File{a}, manifestOf(most+1))
	for name, read := range map[string]func() error{
		"Inspect":  func() error { _, _, _, err := Inspect(over); return err },
		"Coverage": func() error { _, err := Coverage(over); return err },
		"AddDocuments": func() error {
			_, err := AddDocuments(withSignatures(t, nil, signed(a), manifestOf(most+1)), []File{a})
			return err
		},
	} {
		if err := read(); !errors.Is(err, ErrTooManyEntries) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, _, err := Inspect(over, WithLimits(Limits{MaxEntries: 2 * most})); err != nil {
		t.Errorf("under a higher limit: %v", err)
	}

	huge := withSignatures(t, []File{a}, manifestOf(40_000)) // under the bound on XML
	var err error
	if got := allocated(func() { _, _, _, err = Inspect(huge) }); !errors.Is(err, ErrTooManyEntries) || got > 24<<20 {
		t.Errorf("a long manifest: %d MiB allocated, %v", got>>20, err)
	}
}

// signed is a signature file with one signature over the file.
func signed(f File) File {
	return File{Name: "META-INF/signatures0.xml", Data: manyUnderOneNamespace(f, 1, 1)}
}

// The signatures of a container are counted over all its signature files, those
// inside another signature too, and refused past the limit while they are read.
func TestSignaturesAreBounded(t *testing.T) {
	a := File{Name: "a.txt", Data: []byte("x")}
	most := DefaultLimits.MaxSignatures
	file := func(name string, n int) File {
		return File{Name: "META-INF/" + name, Data: manyUnderOneNamespace(a, 1, n)}
	}
	nested := File{Name: "META-INF/signatures0.xml", Data: []byte(`<ds:Signature xmlns:ds="` + nsDSig + `"><ds:SignedInfo/>` +
		strings.Repeat(`<ds:Signature><ds:SignedInfo/></ds:Signature>`, most) + `</ds:Signature>`)}

	if _, got, _, err := Inspect(withSignatures(t, []File{a}, file("signatures0.xml", most))); err != nil || len(got) != most {
		t.Errorf("as many signatures as there may be: %d, %v", len(got), err)
	}

	for name, container := range map[string][]byte{
		"in one file":    withSignatures(t, []File{a}, file("signatures0.xml", most+1)),
		"in two files":   withSignatures(t, []File{a}, file("signatures0.xml", most/2+1), file("signatures1.xml", most/2)),
		"inside another": withSignatures(t, []File{a}, nested),
	} {
		if _, _, _, err := Inspect(container); !errors.Is(err, ErrTooManySignatures) {
			t.Errorf("Inspect, %s: %v", name, err)
		}
		if _, err := Coverage(container); !errors.Is(err, ErrTooManySignatures) {
			t.Errorf("Coverage, %s: %v", name, err)
		}
		if _, _, _, err := Inspect(container, WithLimits(Limits{MaxSignatures: 2 * most})); err != nil {
			t.Errorf("Inspect under a higher limit, %s: %v", name, err)
		}
	}

	over := file("signatures0.xml", most+1)
	plain := withSignatures(t, []File{a})
	for name, call := range map[string]func() error{
		"AddSignature":   func() error { _, err := AddSignature(plain, nested.Data); return err },
		"BuildContainer": func() error { _, err := BuildContainer([]File{a}, []File{nested}, nil); return err },
		"CheckReferences": func() error {
			return CheckReferences([]File{a}, []File{file("s1.xml", most/2+1), file("s2.xml", most/2)})
		},
		"AddDocuments": func() error { _, err := AddDocuments(withSignatures(t, nil, over), []File{a}); return err },
		"ExtractSignatures": func() error {
			_, err := ExtractSignatures(withSignatures(t, nil, file("my-signature.xml", most+1)))
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrTooManySignatures) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
