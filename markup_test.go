package asice

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"testing"
)

// decoded counts the elements and attributes a decoder reads, and tells whether
// it read the data to its end.
func decoded(data []byte) (int, bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	n := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return n, errors.Is(err, io.EOF)
		}
		if start, ok := tok.(xml.StartElement); ok {
			n += 1 + len(start.Attr)
		}
	}
}

// markupCases are XML the count has to see through; same says that it is the
// decoder's own count, not only no less than it.
var markupCases = []struct {
	data string
	same bool
}{
	{`<a/>`, true},
	{`<a b="1" c='2'><d e = "3"/></a>`, true},
	{`<a b="x>y" c="=" d="<" e='"' f="'"><g/></a>`, false}, // "<" in a value is refused
	{`<a b="x>y=z" e='">=' f="'="><g/></a>`, true},
	{`<a
	b="1"
	></a >`, true},
	{`<?xml version="1.0" encoding="UTF-8"?><?p q="<r s='?>"?><a/>`, true},
	{`<a><!-- <b c="1" --><d/></a>`, true},
	{`<a><!----><!--->--><d/></a>`, true},
	{`<a><![CDATA[<b c="1">]] >]]><d/></a>`, true},
	{`<a>x = y &lt;b c="1"> "</a>`, true},
	{`<ns:a xmlns:ns="urn:n" ns:b="1"/>`, true},
	{`<?a?><a/>`, true},
	{`<a><!-- > <b c="1"/> --><![CDATA[ > <b/> ]]></a>`, true},
	{`<!DOCTYPE a><a b="1"/>`, false},
	{`<!DOCTYPE a [<!ENTITY q "<!--">]><a b="1"><c/><c/></a><!-- -->`, false},
	{`<!DOCTYPE a "<x y='"><a b="1"><c/><c/></a>`, false},
	{`<a b="1" c="never ends`, false},
	{`<a b="1" c=2 d="3"/>`, false},
	{`<a b="1"<c d="2"/>`, false},
	{`<a b="1" b="2" b="3"/>`, true},
	{`<a/><!-- never ends <b/>`, false},
	{`</a><b c="1"/>`, false},
	{`<`, false},
}

func TestMarkupCountAgainstTheDecoder(t *testing.T) {
	for _, c := range markupCases {
		want, whole := decoded([]byte(c.data))
		got := countMarkup([]byte(c.data), math.MaxInt-1)
		if got < want || c.same && (got != want || !whole) {
			t.Errorf("%q: counted %d, the decoder reads %d (to the end: %t)", c.data, got, want, whole)
		}
	}
}

// Counting stops past the bound, inside a tag too.
func TestMarkupCountStops(t *testing.T) {
	for _, data := range []string{"<a/><a/><a/><a/><a/>", `<a b="" c="" d="" e="" f=""/>`} {
		if got := countMarkup([]byte(data), 2); got != 3 {
			t.Errorf("%q: %d, want 3", data, got)
		}
	}
}

// The count is never less than the decoder's, whatever the bytes.
func FuzzCountMarkup(f *testing.F) {
	for _, c := range markupCases {
		f.Add([]byte(c.data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		want, _ := decoded(data)
		if got := countMarkup(data, math.MaxInt-1); got < want {
			t.Errorf("%q: counted %d, the decoder reads %d", data, got, want)
		}
	})
}
