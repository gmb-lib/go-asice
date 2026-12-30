package asice

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"slices"
	"strings"
	"testing"
)

// record is one file of a ZIP written byte by byte: what stands in front of the
// data, the data, and what the directory says of it.
type record struct {
	name       string
	data       []byte
	packed     []byte // as it stands in the archive; data when nil
	method     uint16
	descriptor int    // length of the sizes behind the data: 0, 12, 16, 20 or 24
	zip64      bool   // the record's sizes stand in the 64-bit extra field
	frontName  string // the name in the record, when it is another one
	frontSize  uint32 // the packed size in the record, when it is another one
	frontAs    uint16 // the method in the record, when unlike
	hidden     bool   // left out of the directory
	before     []byte // bytes in front of the record
	flags      uint16 // more flags, in both places
	extra      []byte // the record's extra field
}

// writeRecords puts the archive together.
func writeRecords(t *testing.T, records ...record) []byte {
	t.Helper()
	files, directory := writeParts(t, records...)
	return slices.Concat(files, directory, endOf(len(files), directory))
}

// endOf is the end of an archive for a directory that starts at a place.
func endOf(at int, directory []byte) []byte {
	le := binary.LittleEndian
	count := 0
	for rest := directory; len(rest) > 0; count++ {
		rest = rest[46+int(le.Uint16(rest[28:]))+int(le.Uint16(rest[30:]))+int(le.Uint16(rest[32:])):]
	}
	end := make([]byte, 22)
	copy(end, "PK\x05\x06")
	le.PutUint16(end[8:], uint16(count))
	le.PutUint16(end[10:], uint16(count))
	le.PutUint32(end[12:], uint32(len(directory)))
	le.PutUint32(end[16:], uint32(at))
	return end
}

// writeParts writes the files with their records, and the directory.
func writeParts(t *testing.T, records ...record) (files, list []byte) {
	t.Helper()
	var out, directory bytes.Buffer
	le := binary.LittleEndian
	for _, r := range records {
		out.Write(r.before)
		at := out.Len()
		packed := r.packed
		if packed == nil {
			packed = r.data
		}
		crc, size := crc32.ChecksumIEEE(r.data), len(r.data)

		name, method, extra := r.name, r.method, r.extra
		if r.frontName != "" {
			name = r.frontName
		}
		if r.frontAs != 0 {
			method = r.frontAs
		}
		h := make([]byte, 30)
		copy(h, "PK\x03\x04")
		le.PutUint16(h[8:], method)
		if r.zip64 {
			le.PutUint32(h[18:], 0xFFFFFFFF)
			le.PutUint32(h[22:], 0xFFFFFFFF)
			extra = le.AppendUint16(le.AppendUint16(slices.Clone(extra), 0x0001), 16)
			extra = le.AppendUint64(le.AppendUint64(extra, uint64(size)), uint64(len(packed)))
		}
		switch {
		case r.descriptor > 0:
			le.PutUint16(h[6:], 0x08|r.flags)
		case r.zip64:
			le.PutUint16(h[6:], r.flags)
			le.PutUint32(h[14:], crc)
		default:
			le.PutUint16(h[6:], r.flags)
			le.PutUint32(h[14:], crc)
			le.PutUint32(h[18:], uint32(len(packed)))
			if r.frontSize > 0 {
				le.PutUint32(h[18:], r.frontSize)
			}
			le.PutUint32(h[22:], uint32(size))
		}
		le.PutUint16(h[26:], uint16(len(name)))
		le.PutUint16(h[28:], uint16(len(extra)))
		out.Write(h)
		out.WriteString(name)
		out.Write(extra)
		out.Write(packed)
		if r.descriptor > 0 {
			var d []byte
			if r.descriptor%10 == 6 || r.descriptor == 24 {
				d = append(d, "PK\x07\x08"...)
			}
			d = le.AppendUint32(d, crc)
			if r.descriptor >= 20 {
				d = le.AppendUint64(le.AppendUint64(d, uint64(len(packed))), uint64(size))
			} else {
				d = le.AppendUint32(le.AppendUint32(d, uint32(len(packed))), uint32(size))
			}
			if len(d) != r.descriptor {
				t.Fatalf("descriptor of %d bytes, want %d", len(d), r.descriptor)
			}
			out.Write(d)
		}
		if r.hidden {
			continue
		}

		c := make([]byte, 46)
		copy(c, "PK\x01\x02")
		if r.descriptor > 0 {
			le.PutUint16(c[8:], 0x08)
		}
		le.PutUint16(c[8:], le.Uint16(c[8:])|r.flags)
		le.PutUint16(c[10:], r.method)
		le.PutUint32(c[16:], crc)
		le.PutUint32(c[20:], uint32(len(packed)))
		le.PutUint32(c[24:], uint32(size))
		le.PutUint16(c[28:], uint16(len(r.name)))
		le.PutUint32(c[42:], uint32(at))
		directory.Write(c)
		directory.WriteString(r.name)
	}
	return out.Bytes(), directory.Bytes()
}

// deflated is the packed form of data.
func deflated(t *testing.T, data []byte) []byte {
	t.Helper()
	z := buildZip(t, []zipEntry{{name: "x", content: data, method: zip.Deflate}})
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	at, err := zr.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	return z[at : at+int64(zr.File[0].CompressedSize64)]
}

// A made archive shows a validator the signed contract and this package a false
// one. Every such archive is in order by its directory alone.
func TestReadersRefuseAnArchiveWithTwoReadings(t *testing.T) {
	genuine := contractDocs()[0]
	forged := []byte("%PDF-1.4 a false contract")
	mime := record{name: mimetypePath, data: []byte(MimeType)}
	signature := record{name: "META-INF/signatures0.xml", data: makeXAdES(t, contractDocs(), xadesOpts{id: "FIRST"})}
	contract := record{name: genuine.Name, data: genuine.Data}
	forgery := record{name: genuine.Name, data: forged}

	hiddenContract := contract
	hiddenContract.hidden = true
	// The genuine contract's record as bytes, with a stop behind it, to be hidden
	// inside another file.
	inside, _ := writeParts(t, contract)
	inside = append(inside, "STOP"...)

	note := []byte("a note")
	covering := record{name: "META-INF/note.txt", data: note, method: zip.Deflate, descriptor: 16}
	covering.packed = slices.Concat(deflated(t, note), []byte("PK\x07\x08"), make([]byte, 12), inside)
	binary.LittleEndian.PutUint32(covering.packed[len(deflated(t, note))+4:], crc32.ChecksumIEEE(note))

	secondSize := make([]byte, 20)
	binary.LittleEndian.PutUint16(secondSize, extraZip64)
	binary.LittleEndian.PutUint16(secondSize[2:], 16)

	secondName := func(name string) []byte {
		out := binary.LittleEndian.AppendUint16(nil, extraName)
		out = append(binary.LittleEndian.AppendUint16(out, uint16(5+len(name))), 1)
		return append(append(out, 0, 0, 0, 0), name...)
	}

	for _, tt := range []struct {
		name    string
		records []record
	}{
		{"a second name", []record{mime, {name: "META-INF/x", data: genuine.Data, extra: secondName(genuine.Name)}, forgery, signature}},
		{"the signed file is not in the directory", []record{mime, hiddenContract, signature, {name: genuine.Name, data: forged, before: []byte("STOP")}}},
		{"a file besides those in the directory", []record{mime, {name: "other.pdf", data: genuine.Data, hidden: true}, contract, signature}},
		{"inside packed data, behind its end", []record{mime, signature, covering, forgery}},
		{"inside a file that says it is encrypted", []record{mime, {name: "META-INF/x", data: inside, flags: 0x0001}, forgery, signature}},
		{"inside a stored file with its size behind it", []record{mime, {name: "META-INF/x", data: inside, descriptor: 16}, forgery, signature}},
		{"inside a file whose name is not UTF-8", []record{mime, {name: "META-INF/x\xff", data: inside}, forgery, signature}},
		{"inside a file with a second, shorter size", []record{mime, {name: "META-INF/x", data: inside, extra: secondSize}, forgery, signature}},
		{"inside an extra field", []record{mime, {name: "META-INF/x", extra: inside}, forgery, signature}},
		{"another name in front", []record{mime, {name: genuine.Name, frontName: "agreement.pdf", data: forged}, signature}},
		{"another method in front", []record{mime, {name: genuine.Name, data: forged, packed: deflated(t, forged), method: zip.Deflate, frontAs: 99}, signature}},
		{"packed in front, not in the directory", []record{mime, {name: genuine.Name, data: forged, frontAs: zip.Deflate}, signature}},
		{"two long sizes", []record{mime, {name: genuine.Name, data: forged, zip64: true, extra: secondSize}, signature}},
		{"a method nobody has to know", []record{mime, {name: "META-INF/x", data: inside, method: 99}, contract, signature}},
		{"another size in front", []record{mime, {name: genuine.Name, data: forged, frontSize: 5}, signature}},
		{"a shorter size in front of the last file", []record{mime, signature, {name: genuine.Name, data: append(slices.Clone(genuine.Data), " and more"...), frontSize: uint32(len(genuine.Data))}}},
		{"long sizes in front and sizes behind the data", []record{mime, {name: genuine.Name, data: genuine.Data, packed: deflated(t, genuine.Data), method: zip.Deflate, zip64: true, descriptor: 16}, signature}},
		{"long sizes behind the data", []record{mime, {name: genuine.Name, data: genuine.Data, packed: deflated(t, genuine.Data), method: zip.Deflate, descriptor: 24}, signature}},
		{"bytes between the files", []record{mime, {name: genuine.Name, data: genuine.Data, before: []byte("gap")}, signature}},
		{"bytes in front of the archive", []record{{name: mimetypePath, data: []byte(MimeType), before: []byte("<html>")}, contract, signature}},
	} {
		t.Run(tt.name, func(t *testing.T) { refusedAsAmbiguous(t, writeRecords(t, tt.records...)) })
	}

	// Two archives in one, and two directories: which one counts depends on where
	// the reader looks.
	good := []record{mime, contract, signature}
	files, directory := writeParts(t, good...)
	falseFiles, falseDirectory := writeParts(t, mime, forgery, signature)
	end := endOf(len(files), directory)
	whole := slices.Concat(files, directory, end)
	comment := func(end []byte, text ...byte) []byte {
		out := append(slices.Clone(end), text...)
		binary.LittleEndian.PutUint16(out[20:], uint16(len(text)))
		return out
	}
	severalDisks := slices.Clone(whole)
	severalDisks[len(files)+len(directory)+4] = 1
	for name, archive := range map[string][]byte{
		"an end that speaks of several disks":   severalDisks,
		"a false archive behind the signed one": slices.Concat(whole, falseFiles, falseDirectory, endOf(len(falseFiles), falseDirectory)),
		"another end in the comment":            slices.Concat(files, directory, comment(end, endOf(len(files), directory)...)),
		"bytes behind the end":                  slices.Concat(whole, []byte("more")),
		"bytes between the directory and its end": slices.Concat(files, directory, []byte("more"),
			endOf(len(files), directory)),
	} {
		t.Run(name, func(t *testing.T) { refusedAsAmbiguous(t, archive) })
	}

	t.Run("the same name twice for one file is taken", func(t *testing.T) {
		named := contract
		named.extra = secondName(named.name)
		if _, err := DataObjects(writeRecords(t, mime, named, signature)); err != nil {
			t.Errorf("DataObjects: %v", err)
		}
	})
	t.Run("a comment is taken", func(t *testing.T) {
		if _, err := DataObjects(slices.Concat(files, directory, comment(end, []byte("mimetype="+MimeType)...))); err != nil {
			t.Errorf("DataObjects: %v", err)
		}
	})
}

// refusedAsAmbiguous asserts that an archive that opens is refused by a reader
// that unpacks the documents and by one that does not.
func refusedAsAmbiguous(t *testing.T, archive []byte) {
	t.Helper()
	if _, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive))); err != nil {
		t.Fatalf("the archive does not open: %v", err)
	}
	_, err := DataObjects(archive)
	_, _, _, inspectErr := Inspect(archive)
	for name, err := range map[string]error{"DataObjects": err, "Inspect": inspectErr} {
		if !errors.Is(err, ErrInvalidContainer) || !errors.Is(err, ErrAmbiguousArchive) {
			t.Errorf("%s: want ErrInvalidContainer and ErrAmbiguousArchive, got %v", name, err)
		}
	}
}

// A file that does not fit its checksum is damaged, not ambiguous.
func TestReadersRefuseADamagedFile(t *testing.T) {
	for name, method := range map[string]uint16{"stored": zip.Store, "packed": zip.Deflate} {
		z := buildZip(t, []zipEntry{{name: mimetypePath, content: []byte(MimeType), method: zip.Store},
			{name: "a.txt", content: []byte("aaaaaaaaaaaa"), method: method}, {name: "META-INF/x", content: []byte("x"), method: zip.Store}})
		zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
		if err != nil {
			t.Fatal(err)
		}
		at, err := zr.File[1].DataOffset()
		if err != nil {
			t.Fatal(err)
		}
		z[at+1] ^= 0x01
		if _, _, _, err := Inspect(z); !errors.Is(err, ErrInvalidContainer) || errors.Is(err, ErrAmbiguousArchive) {
			t.Errorf("%s: want ErrInvalidContainer alone, got %v", name, err)
		}
	}
}

// The ways in which programs write sizes are all read.
func TestReadersTakeEveryWayOfWritingSizes(t *testing.T) {
	doc := contractDocs()[0]
	rest := []record{
		{name: mimetypePath, data: []byte(MimeType)},
		{name: "META-INF/signatures0.xml", data: makeXAdES(t, contractDocs(), xadesOpts{id: "FIRST"})},
	}
	packed := deflated(t, doc.Data)
	for name, r := range map[string]record{
		"in the record":             {method: zip.Deflate, packed: packed},
		"in the 64-bit field":       {method: zip.Deflate, packed: packed, zip64: true},
		"behind the data":           {method: zip.Deflate, packed: packed, descriptor: 16},
		"behind the data, unmarked": {method: zip.Deflate, packed: packed, descriptor: 12},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			r.name, r.data = doc.Name, doc.Data
			objects, err := DataObjects(writeRecords(t, rest[0], r, rest[1]))
			if err != nil {
				t.Fatalf("DataObjects: %v", err)
			}
			if len(objects) != 1 || !bytes.Equal(objects[0].Data, doc.Data) {
				t.Fatalf("objects = %+v", objects)
			}
		})
	}
}

// What is unpacked to see where the files end is bounded.
func TestCheckOneReadingStopsAtItsLimit(t *testing.T) {
	z := buildZip(t, []zipEntry{
		{name: "one.bin", content: make([]byte, 2048), method: zip.Deflate},
		{name: "two.bin", content: make([]byte, 2048), method: zip.Deflate},
	})
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOneReading(z, zr, 4096); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := checkOneReading(z, zr, 4095); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: want ErrTooLarge, got %v", err)
	}
}
