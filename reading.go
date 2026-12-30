package asice

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"unicode/utf8"
)

// A ZIP says what it holds more than once: in a record in front of each file and
// in the directory at the end, with sizes that may stand in several places. In a
// made archive these differ, and two readers then find different files: a
// validator that goes through the records from the front checks one document, and
// this package, which goes by the directory, hands out another. Some readers also
// step over a record they cannot read and go on inside it.
//
// So a container is taken only in the plain form that every reader reads alike:
// records from the first byte on, one behind the other, each as the directory
// says; then the directory; then its end, once. Nothing may stand between them.

const (
	recordMagic     = "PK\x03\x04"
	descriptorMagic = "PK\x07\x08"
	directoryMagic  = "PK\x01\x02"
	endMagic        = "PK\x05\x06"

	recordLen    = 30 // the fixed part of a record
	directoryLen = 46 // the fixed part of a directory entry
	endLen       = 22 // the fixed part of the directory's end

	flagDescriptor = 0x0008 // the checksum and the sizes follow the data
	// flagsRead are the flags that change nothing for a reader, or that are read
	// here: how hard the data was packed, sizes behind the data, a UTF-8 name.
	flagsRead = 0x0006 | flagDescriptor | 0x0800

	extraZip64 = 0x0001 // the extra field that holds 64-bit sizes
	extraName  = 0x7075 // the extra field that some programs take the name from
	onesOnly   = 0xFFFFFFFF
)

// maxUnpacked bounds what is unpacked to see where files end. Nothing of it is
// held, so this bounds time, not memory.
const maxUnpacked = 1 << 30

// ambiguous reports an archive that two readers could read differently.
func ambiguous(why string) error {
	return fmt.Errorf("%w: %w: %s", ErrInvalidContainer, ErrAmbiguousArchive, why)
}

// checkOneReading refuses an archive that is not in the plain form. zr is the
// archive as opened by its directory; at most left bytes are unpacked.
func checkOneReading(archive []byte, zr *zip.Reader, left int64) error {
	listed := make(map[int64]*zip.File, len(zr.File)) // by where the data starts
	for _, f := range zr.File {
		at, err := f.DataOffset()
		if err != nil {
			return fmt.Errorf("%w: %q: %w", ErrInvalidContainer, f.Name, err)
		}
		listed[at] = f
	}

	rest := archive
	starts := make(map[int64]*zip.File, len(zr.File)) // by where the record starts
	for bytes.HasPrefix(rest, []byte(recordMagic)) {
		pos := int64(len(archive) - len(rest))
		if len(rest) < recordLen {
			return ambiguous("a record is cut off")
		}
		nameLen, extraLen := u16(rest, 26), u16(rest, 28)
		f := listed[pos+recordLen+int64(nameLen)+int64(extraLen)]
		if f == nil || len(rest) < recordLen+nameLen+extraLen {
			return ambiguous("a file is not in the directory")
		}
		record, data := rest[:recordLen+nameLen+extraLen], rest[recordLen+nameLen+extraLen:]
		if err := checkRecord(record, nameLen, f); err != nil {
			return err
		}
		n, err := checkData(data, u16(record, 6), f, &left)
		if err != nil {
			return err
		}
		rest = data[n:]
		starts[pos] = f
	}
	return checkDirectory(rest, int64(len(archive)-len(rest)), starts)
}

// checkRecord compares the record in front of a file with the directory.
func checkRecord(record []byte, nameLen int, f *zip.File) error {
	flags, method := u16(record, 6), uint16(u16(record, 8)) //nolint:gosec // read from two bytes
	name := record[recordLen : recordLen+nameLen]
	switch {
	case flags&^flagsRead != 0:
		return ambiguous("a file is encrypted or packed in an unknown way")
	case method != f.Method || method != zip.Store && method != zip.Deflate:
		return ambiguous("a file is packed in another way than the directory says")
	case method == zip.Store && flags&flagDescriptor != 0:
		return ambiguous("a file that is not packed has its size behind it")
	case string(name) != f.Name:
		return ambiguous("a file has another name than in the directory")
	case !utf8.Valid(name):
		return ambiguous("a file name is not UTF-8")
	}

	packed, unpacked, long, err := statedSizes(u32(record, 18), u32(record, 22), record[recordLen+nameLen:], f.Name)
	if err != nil {
		return err
	}
	if long && flags&flagDescriptor != 0 {
		return ambiguous("a file has a second size")
	}
	stated := [3]uint64{u32(record, 14), packed, unpacked}
	actual := [3]uint64{uint64(f.CRC32), f.CompressedSize64, f.UncompressedSize64}
	for i := range stated {
		// With the sizes behind the data, the record may leave them out.
		if stated[i] != actual[i] && (stated[i] != 0 || flags&flagDescriptor == 0) {
			return ambiguous("a file has another size than the directory says")
		}
	}
	return nil
}

// statedSizes are the sizes that a record or a directory entry gives. Some
// programs write them in 64 bits whatever the file's length: then the short
// fields hold ones only, and the long ones stand in the extra field, once. A
// second name in the extra field has to be the file's own.
func statedSizes(shortPacked, shortUnpacked uint64, extra []byte, name string) (packed, unpacked uint64, long bool, err error) {
	var sizes []byte
	for len(extra) >= 4 {
		id, n := u16(extra, 0), u16(extra, 2)
		if n > len(extra)-4 {
			return 0, 0, false, ambiguous("the extra field of a file is cut off")
		}
		// A version and a checksum of five bytes stand in front of the name.
		if id == extraName && (n < 5 || string(extra[4+5:4+n]) != name) {
			return 0, 0, false, ambiguous("a file has a second name")
		}
		if id == extraZip64 {
			if sizes != nil || n != 16 || shortPacked != onesOnly || shortUnpacked != onesOnly {
				return 0, 0, false, ambiguous("a file has a second size")
			}
			sizes = extra[4 : 4+n]
		}
		extra = extra[4+n:]
	}
	if sizes == nil {
		return shortPacked, shortUnpacked, false, nil
	}
	return binary.LittleEndian.Uint64(sizes[8:]), binary.LittleEndian.Uint64(sizes), true, nil
}

// checkData reads a file's data to its own end and returns how many bytes it
// takes, with the sizes behind it.
func checkData(data []byte, flags int, f *zip.File, left *int64) (int, error) {
	if f.CompressedSize64 > uint64(len(data)) {
		return 0, ambiguous("a file is cut off")
	}
	size := int(f.CompressedSize64) //nolint:gosec // not longer than data
	sum := crc32.NewIEEE()
	unpacked := uint64(size) //nolint:gosec // not negative
	if f.Method == zip.Store {
		_, _ = sum.Write(data[:size])
	} else {
		taken, n, err := unpack(sum, data, *left)
		if err != nil {
			return 0, fmt.Errorf("%w: read %q: %w", ErrInvalidContainer, f.Name, err)
		}
		if n > *left {
			return 0, fmt.Errorf("%w: entry %q", ErrTooLarge, f.Name)
		}
		*left -= n
		if taken != size {
			return 0, ambiguous("a file ends elsewhere than the directory says")
		}
		unpacked = uint64(n) //nolint:gosec // not negative
	}
	if unpacked != f.UncompressedSize64 || sum.Sum32() != f.CRC32 {
		return 0, fmt.Errorf("%w: %q does not fit its checksum", ErrInvalidContainer, f.Name)
	}
	if flags&flagDescriptor == 0 {
		return size, nil
	}

	behind := binary.LittleEndian.AppendUint32(nil, f.CRC32)
	behind = binary.LittleEndian.AppendUint32(behind, uint32(size))     //nolint:gosec // an archive in memory
	behind = binary.LittleEndian.AppendUint32(behind, uint32(unpacked)) //nolint:gosec // bounded by left
	for _, form := range [][]byte{append([]byte(descriptorMagic), behind...), behind} {
		if bytes.HasPrefix(data[size:], form) {
			return size + len(form), nil
		}
	}
	return 0, ambiguous("the size behind a file is not the one the directory says")
}

// unpack writes the unpacked data to sum, at most one byte more than left, and
// returns how many bytes of data it took and how many it wrote.
func unpack(sum hash.Hash32, data []byte, left int64) (taken int, n int64, err error) {
	// flate takes no byte past the end of the packed data from a ByteReader.
	in := &countingReader{r: bufio.NewReader(bytes.NewReader(data))}
	n, err = io.Copy(sum, io.LimitReader(flate.NewReader(in), left+1))
	return in.n, n, err
}

// checkDirectory reads the directory and its end, which close the archive. at is
// where the directory starts, starts are the files by where their records start.
func checkDirectory(rest []byte, at int64, starts map[int64]*zip.File) error {
	files, length := len(starts), 0 // its end has to give the same number
	for range files {
		entry := rest[length:]
		if len(entry) < directoryLen || !bytes.HasPrefix(entry, []byte(directoryMagic)) {
			return ambiguous("the directory does not follow the files")
		}
		nameLen, extraLen := u16(entry, 28), u16(entry, 30)
		entryLen := directoryLen + nameLen + extraLen + u16(entry, 32)
		if entryLen > len(entry) {
			return ambiguous("the directory is cut off")
		}
		packed, unpacked, _, err := statedSizes(u32(entry, 20), u32(entry, 24),
			entry[directoryLen+nameLen:directoryLen+nameLen+extraLen], string(entry[directoryLen:directoryLen+nameLen]))
		if err != nil {
			return err
		}
		start := int64(u32(entry, 42)) //nolint:gosec // read from four bytes
		f := starts[start]
		if f == nil || packed != f.CompressedSize64 || unpacked != f.UncompressedSize64 {
			return ambiguous("the directory names a place or a size twice")
		}
		delete(starts, start)
		length += entryLen
	}

	end := rest[length:]
	switch {
	case len(end) < endLen || !bytes.HasPrefix(end, []byte(endMagic)):
		return ambiguous("the end does not follow the directory")
	case u32(end, 4) != 0 || u16(end, 8) != files || u16(end, 10) != files ||
		u32(end, 12) != uint64(length) || u32(end, 16) != uint64(at): //nolint:gosec // not negative
		return ambiguous("the end names another directory")
	case len(end) != endLen+u16(end, 20) || bytes.Contains(end[endLen:], []byte(endMagic)):
		return ambiguous("something follows the end")
	}
	return nil
}

func u16(b []byte, at int) int { return int(binary.LittleEndian.Uint16(b[at:])) }

func u32(b []byte, at int) uint64 { return uint64(binary.LittleEndian.Uint32(b[at:])) }

// countingReader counts the bytes taken from r. It has ReadByte, so that flate
// takes no byte past the end of the packed data.
type countingReader struct {
	r *bufio.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func (c *countingReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}
