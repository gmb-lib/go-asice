package asice

import "bytes"

// countMarkup counts the elements and attributes of XML from its bytes, before a
// decoder sees them: a decoder builds a start tag with all its attributes before
// it hands it out, so one tag alone could cost more than any bound on what has
// been read allows.
//
// For well-formed XML without a document type declaration the count is the
// decoder's own. Elsewhere it is never less than what a decoder reads: of what
// the two could take differently, more is counted. Counting stops once the
// count is past most.
func countMarkup(data []byte, most int) int {
	n := 0
	for i := 0; n <= most; {
		k := bytes.IndexByte(data[i:], '<')
		if k < 0 {
			break
		}
		i += k + 1
		switch rest := data[i:]; {
		case len(rest) == 0, rest[0] == '/':
		case rest[0] == '?':
			i = behind(data, i+1, "?>")
		case bytes.HasPrefix(rest, []byte("!--")):
			i = behind(data, i+3, "-->")
		case bytes.HasPrefix(rest, []byte("![CDATA[")):
			i = behind(data, i+8, "]]>")
		case rest[0] == '!':
			// A declaration has quotes and comments of its own, and what one
			// holds is not told apart here: from it on every "<" and "=" counts.
			return n + bytes.Count(rest, []byte("<")) + bytes.Count(rest, []byte("="))
		default:
			n++
			i = countTag(data, i, &n, most)
		}
	}

	return n
}

// behind is where the first end at or after from has passed, the end of data when
// there is none.
func behind(data []byte, from int, end string) int {
	k := bytes.Index(data[from:], []byte(end))
	if k < 0 {
		return len(data)
	}

	return from + k + len(end)
}

// countTag walks a start tag from behind its "<", adds one to n for every "="
// outside quotes, and returns where the tag has ended.
func countTag(data []byte, i int, n *int, most int) int {
	for ; i < len(data) && *n <= most; i++ {
		switch c := data[i]; c {
		case '>':
			return i + 1
		case '<':
			return i // not allowed in a tag; looked at again as a start
		case '=':
			*n++
		case '"', '\'':
			k := bytes.IndexByte(data[i+1:], c)
			if k < 0 {
				return len(data)
			}
			i += k + 1
		}
	}

	return i
}
