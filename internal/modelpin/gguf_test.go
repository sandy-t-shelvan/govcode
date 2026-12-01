package modelpin

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestCheckSingleFileGGUF(t *testing.T) {
	write := func(b *bytes.Buffer, value any) {
		t.Helper()
		if err := binary.Write(b, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	str := func(b *bytes.Buffer, s string) {
		write(b, uint64(len(s)))
		b.WriteString(s)
	}
	for _, tc := range []struct {
		name    string
		version uint32
		count   uint64
		entries func(*bytes.Buffer)
		wantErr string
	}{
		{"v2 header", 2, 0, nil, ""},
		{"v3 header", 3, 0, nil, ""},
		{"ordinary metadata", 3, 3, func(b *bytes.Buffer) {
			str(b, "general.name")
			write(b, uint32(8)) // string
			str(b, "Test model")
			str(b, "tokenizer.ggml.tokens")
			write(b, uint32(9)) // array
			write(b, uint32(8)) // string elements
			write(b, uint64(2))
			str(b, "one")
			str(b, "two")
			str(b, "tokenizer.ggml.token_type")
			write(b, uint32(9)) // array
			write(b, uint32(5)) // int32 elements
			write(b, uint64(2))
			write(b, []int32{1, 2})
		}, ""},
		{"split metadata", 3, 1, func(b *bytes.Buffer) {
			str(b, "split.count")
			write(b, uint32(2)) // uint16
			write(b, uint16(2))
		}, "split GGUF"},
		{"unsupported version", 1, 0, nil, "unsupported GGUF version"},
		{"incomplete metadata", 3, 1, nil, "read GGUF metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			b.WriteString("GGUF")
			write(&b, tc.version)
			write(&b, uint64(0)) // tensors
			write(&b, tc.count)
			if tc.entries != nil {
				tc.entries(&b)
			}
			err := checkSingleFileGGUF(&b)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("checkSingleFileGGUF = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
