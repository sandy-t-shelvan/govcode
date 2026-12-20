package modelpin

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var splitGGUFName = regexp.MustCompile(`(?i)-[0-9]+-of-[0-9]+\.gguf$`)

// CheckSingleFileGGUF applies the llama.cpp launcher's single-file restriction
// to a weight file that already passed the signed-lock checks. It does not
// validate tensors or replace those checks.
func CheckSingleFileGGUF(path string) error {
	if splitGGUFName.MatchString(filepath.Base(path)) {
		return fmt.Errorf("split GGUF filenames are unsupported; use a single, unsplit GGUF")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return checkSingleFileGGUF(f)
}

const maxGGUFMetadata = 64 << 20

func checkSingleFileGGUF(src io.Reader) error {
	// Bound the amount read and avoid allocating based on file-provided sizes.
	r := ggufMetadata{bufio.NewReader(io.LimitReader(src, maxGGUFMetadata))}
	var header [24]byte // magic, version, tensor count, metadata entry count
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return fmt.Errorf("read GGUF header: %w", err)
	}
	if string(header[:4]) != "GGUF" {
		return fmt.Errorf("invalid GGUF magic")
	}
	if version := binary.LittleEndian.Uint32(header[4:8]); version != 2 && version != 3 {
		return fmt.Errorf("unsupported GGUF version or byte order; use little-endian GGUF v2 or v3")
	}
	for n := binary.LittleEndian.Uint64(header[16:]); n > 0; n-- {
		split, err := r.splitKey()
		if err != nil {
			return fmt.Errorf("read GGUF metadata (limit %d bytes): %w", maxGGUFMetadata, err)
		}
		if split {
			return fmt.Errorf("split GGUF metadata is unsupported; use a single, unsplit GGUF")
		}
		if err := r.skipValue(); err != nil {
			return fmt.Errorf("read GGUF metadata (limit %d bytes): %w", maxGGUFMetadata, err)
		}
	}
	return nil
}

type ggufMetadata struct{ io.Reader }

func (r ggufMetadata) skip(n uint64) error {
	if n > maxGGUFMetadata {
		return fmt.Errorf("GGUF metadata value too large")
	}
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

func (r ggufMetadata) splitKey() (bool, error) {
	var n uint64
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return false, err
	}
	const splitPrefix = "split."
	if n < uint64(len(splitPrefix)) {
		return false, r.skip(n)
	}
	var prefix [len(splitPrefix)]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return false, err
	}
	if string(prefix[:]) == splitPrefix {
		return true, nil
	}
	return false, r.skip(n - uint64(len(prefix)))
}

const (
	ggufString = 8
	ggufArray  = 9
)

func (r ggufMetadata) skipValue() error {
	var kind uint32
	if err := binary.Read(r, binary.LittleEndian, &kind); err != nil {
		return err
	}
	count := uint64(1)
	if kind == ggufArray {
		if err := binary.Read(r, binary.LittleEndian, &kind); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
			return err
		}
	}
	if kind == ggufString {
		if count > maxGGUFMetadata/8 { // each string has at least its length field
			return fmt.Errorf("too many GGUF metadata strings")
		}
		for range count {
			var n uint64
			if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
				return err
			}
			if err := r.skip(n); err != nil {
				return err
			}
		}
		return nil
	}
	// GGUF scalar IDs 0–12. Strings and arrays are variable width.
	widths := [...]uint64{1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8}
	if kind >= uint32(len(widths)) || widths[kind] == 0 {
		return fmt.Errorf("unsupported GGUF metadata type %d", kind)
	}
	if count > maxGGUFMetadata/widths[kind] {
		return fmt.Errorf("GGUF metadata array too large")
	}
	return r.skip(count * widths[kind])
}
