package asice

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// padded is a signature over the documents with fill inside an element that is
// signed over by nothing.
func padded(t *testing.T, docs []File, fill string) []byte {
	t.Helper()
	s := string(makeXAdES(t, docs, xadesOpts{}))
	if !strings.Contains(s, "<ds:SignatureValue>") {
		t.Fatal("no SignatureValue in the fixture")
	}

	return []byte(strings.Replace(s, "<ds:SignatureValue>", "<ds:Object>"+fill+"</ds:Object><ds:SignatureValue>", 1))
}

// nodesIn is the elements and attributes of a fixture, as a decoder has them.
func nodesIn(t *testing.T, data []byte) int {
	t.Helper()
	n, whole := decoded(data)
	if !whole {
		t.Fatal("the fixture is not well-formed")
	}

	return n
}

// writers hold what they write to the bounds too, which is more than they read.
var writers = []string{"AddSignature", "CoSign"}

// readRoads are the roads that read XML, each given a container or signature
// files of its own kind.
func readRoads(t *testing.T, docs []File, signatures []File, manifest []byte) map[string]func(...Option) error {
	t.Helper()
	entries := append([]File{}, signatures...)
	if manifest != nil {
		entries = append(entries, File{Name: manifestPath, Data: manifest})
	}
	full := withSignatures(t, docs, entries...)
	fileless := withSignatures(t, nil, entries...)
	unsigned := withSignatures(t, docs)

	roads := map[string]func(...Option) error{
		"Inspect": func(o ...Option) error { _, _, _, err := Inspect(full, o...); return err },
		"Coverage": func(o ...Option) error {
			_, err := Coverage(full, o...)
			return err
		},
		"ExtractSignatures": func(o ...Option) error { _, err := ExtractSignatures(full, o...); return err },
		"CoSign":            func(o ...Option) error { _, err := CoSign(unsigned, fileless, o...); return err },
		"AddDocuments":      func(o ...Option) error { _, err := AddDocuments(fileless, docs, o...); return err },
	}
	// These take no container, or read no manifest.
	if manifest == nil && len(signatures) == 1 {
		roads["AddSignature"] = func(o ...Option) error {
			_, err := AddSignature(unsigned, signatures[0].Data, o...)
			return err
		}
	}

	return roads
}

// all the XML of one operation is counted together, to the last element and byte.
func TestXMLIsBoundedOverAllFilesOfOneOperation(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	one := padded(t, docs, strings.Repeat("<a/>", 100))
	signatures := []File{
		{Name: "META-INF/signatures0.xml", Data: one},
		{Name: "META-INF/signatures1.xml", Data: one},
		{Name: "META-INF/signatures2.xml", Data: one},
	}
	elements, size := 3*nodesIn(t, one), int64(3*len(one))

	roads := readRoads(t, docs, signatures, nil)
	for _, name := range writers {
		delete(roads, name)
	}
	for name, road := range roads {
		for what, c := range map[string]struct {
			limits Limits
			want   error
		}{
			"elements just fit": {Limits{MaxXMLElements: elements}, nil},
			"one element over":  {Limits{MaxXMLElements: elements - 1}, ErrTooLarge},
			"bytes just fit":    {Limits{MaxXMLBytes: size}, nil},
			"one byte over":     {Limits{MaxXMLBytes: size - 1}, ErrTooLarge},
		} {
			if err := road(WithLimits(c.limits)); !errors.Is(err, c.want) {
				t.Errorf("%s, %s: %v; want %v", name, what, err, c.want)
			}
		}
	}

	roads = readRoads(t, docs, signatures[:1], nil)
	for _, name := range writers {
		delete(roads, name)
	}
	for name, road := range roads {
		if err := road(WithLimits(Limits{MaxXMLElements: nodesIn(t, one)})); err != nil {
			t.Errorf("%s, one file, elements just fit: %v", name, err)
		}
		if err := road(WithLimits(Limits{MaxXMLElements: nodesIn(t, one) - 1})); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s, one file, one element over: %v", name, err)
		}
	}
}

// The manifest is counted with the signature files.
func TestXMLBoundCountsTheManifest(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	signature := File{Name: "META-INF/signatures0.xml", Data: padded(t, docs, "")}
	manifest := manifestOf(20).Data
	elements := nodesIn(t, signature.Data) + nodesIn(t, manifest)
	size := int64(len(signature.Data) + len(manifest))

	roads := readRoads(t, docs, []File{signature}, manifest)
	for _, name := range []string{"Inspect", "Coverage", "AddDocuments"} {
		for what, c := range map[string]struct {
			limits Limits
			want   error
		}{
			"elements just fit": {Limits{MaxXMLElements: elements}, nil},
			"one element over":  {Limits{MaxXMLElements: elements - 1}, ErrTooLarge},
			"bytes just fit":    {Limits{MaxXMLBytes: size}, nil},
			"one byte over":     {Limits{MaxXMLBytes: size - 1}, ErrTooLarge},
		} {
			err := roads[name](WithLimits(c.limits))
			if !errors.Is(err, c.want) || errors.Is(err, ErrInvalidContainer) {
				t.Errorf("%s, %s: %v; want %v", name, what, err, c.want)
			}
		}
	}
}

// With no option given, and with other fields set only, the defaults hold.
func TestXMLBoundsByDefault(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	many := padded(t, docs, strings.Repeat("<a/>", 100_000))
	long := padded(t, docs, strings.Repeat(" ", 48<<20))
	attributes := padded(t, docs, "<a"+strings.Repeat(` b=""`, 100_000)+"/>")

	for what, data := range map[string][]byte{"elements": many, "bytes": long, "attributes": attributes} {
		signatures := []File{{Name: "META-INF/signatures0.xml", Data: data}}
		roads := readRoads(t, docs, signatures, nil)
		roads["CheckReferences"] = func(...Option) error { return CheckReferences(docs, signatures) }
		roads["BuildContainer"] = func(...Option) error { _, err := BuildContainer(docs, signatures, nil); return err }
		roads["BuildContainer unchecked"] = func(...Option) error {
			_, err := BuildContainer(docs, signatures, &BuildOptions{SkipReferenceCheck: true})
			return err
		}
		for name, road := range roads {
			if err := road(WithLimits(Limits{MaxEntries: 100})); !errors.Is(err, ErrTooLarge) {
				t.Errorf("%s, %s: %v; want ErrTooLarge", name, what, err)
			}
		}
	}
}

// A signature may carry the revocation list its signer's certificate was checked
// against, and a real one of 34 MB is known: the defaults take it.
func TestASignatureWithALargeRevocationListIsRead(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	list := "<CRLValues>" + strings.Repeat("MIIB", 34<<20/4) + "</CRLValues>"
	signature := File{Name: "META-INF/signatures0.xml", Data: padded(t, docs, list)}

	container, err := BuildContainer(docs, []File{signature}, nil)
	if err != nil {
		t.Fatalf("BuildContainer: %v", err)
	}
	if _, signatures, _, err := Inspect(container); err != nil || len(signatures) != 1 {
		t.Fatalf("Inspect: %d signatures, %v", len(signatures), err)
	}
}

// A signature file that goes past the bound is not read to its end: nothing of
// what follows is looked at.
func TestXMLElementsAreCountedWhileReading(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	broken := padded(t, docs, strings.Repeat("<a/>", 200)+"<not closed>")
	signature := File{Name: "META-INF/signatures0.xml", Data: broken}

	for name, road := range readRoads(t, docs, []File{signature}, nil) {
		if err := road(WithLimits(Limits{MaxXMLElements: 50})); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v; want ErrTooLarge", name, err)
		}
	}
}

// A merge writes no container that a reader under the same limits refuses: what
// stands in it already counts with what is added.
func TestNothingIsWrittenThatCannotBeReadAgain(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	signature := padded(t, docs, strings.Repeat("<a/>", 100))
	manifest := File{Name: manifestPath, Data: manifestOf(5).Data}
	container := withSignatures(t, docs, manifest,
		File{Name: "META-INF/signatures0.xml", Data: signature},
		File{Name: "META-INF/signatures1.xml", Data: signature})
	fileless := withSignatures(t, nil, File{Name: "META-INF/signatures0.xml", Data: signature})

	for name, add := range map[string]func(...Option) ([]byte, error){
		"AddSignature": func(o ...Option) ([]byte, error) { return AddSignature(container, signature, o...) },
		"CoSign":       func(o ...Option) ([]byte, error) { return CoSign(container, fileless, o...) },
	} {
		result, err := add()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var nodes int
		var size int64
		written, err := ExtractSignatures(result)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, f := range append(written, manifest) {
			nodes += nodesIn(t, f.Data)
			size += int64(len(f.Data))
		}

		for what, c := range map[string]struct {
			limits Limits
			want   error
		}{
			"elements just fit": {Limits{MaxXMLElements: nodes}, nil},
			"one element over":  {Limits{MaxXMLElements: nodes - 1}, ErrTooLarge},
			"bytes just fit":    {Limits{MaxXMLBytes: size}, nil},
			"one byte over":     {Limits{MaxXMLBytes: size - 1}, ErrTooLarge},
		} {
			got, err := add(WithLimits(c.limits))
			if !errors.Is(err, c.want) || (c.want != nil) != (got == nil) {
				t.Errorf("%s, %s: %d bytes, %v; want %v", name, what, len(got), err, c.want)

				continue
			}
			if got != nil {
				if _, _, _, err := Inspect(got, WithLimits(c.limits)); err != nil {
					t.Errorf("%s, %s: the result is not read again: %v", name, what, err)
				}
			}
		}
	}
}

// Nor does BuildContainer write one that the defaults refuse.
func TestBuildContainerWritesNothingThatCannotBeReadAgain(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	empty := padded(t, docs, "")
	// As many as the signature file may hold, with nothing left for what a
	// container adds around it.
	full := padded(t, docs, strings.Repeat("<a/>", DefaultLimits.MaxXMLElements-nodesIn(t, empty)))
	signatures := []File{{Name: "s.xml", Data: full}}

	if err := CheckReferences(docs, signatures); err != nil {
		t.Fatalf("the signature alone: %v", err)
	}
	got, err := BuildContainer(docs, signatures, nil)
	if !errors.Is(err, ErrTooLarge) || got != nil {
		t.Errorf("BuildContainer: %d bytes, %v; want ErrTooLarge", len(got), err)
	}
}

// Limits set as high as they go refuse nothing.
func TestLimitsAtTheirHighest(t *testing.T) {
	docs := []File{{Name: "a.txt", Data: []byte("x")}}
	signature := File{Name: "META-INF/signatures0.xml", Data: padded(t, docs, "")}
	highest := WithLimits(Limits{
		MaxEntryBytes: math.MaxInt64, MaxTotalBytes: math.MaxInt64, MaxXMLBytes: math.MaxInt64,
		MaxEntries: math.MaxInt, MaxSignatures: math.MaxInt, MaxXMLElements: math.MaxInt,
	})

	for name, road := range readRoads(t, docs, []File{signature}, manifestOf(1).Data) {
		if err := road(highest); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	got, err := DataObjects(withSignatures(t, docs), highest)
	if err != nil || len(got) != 1 || string(got[0].Data) != "x" {
		t.Errorf("DataObjects: %v, %v", got, err)
	}
}
