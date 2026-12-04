// Copyright (c) 2015-2024 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package csv

import (
	"bytes"
	"io"
	"testing"
)

// shortReader returns at most max bytes per Read, so the caller's buffer is
// only partly filled and its tail keeps whatever it held before.
type shortReader struct {
	r   io.Reader
	max int
}

func (s *shortReader) Read(p []byte) (int, error) {
	if len(p) > s.max {
		p = p[:s.max]
	}
	return s.r.Read(p)
}

// TestRecordTransformTwoByteDelimiterStaleBuffer reuses a buffer whose tail
// still holds two-byte delimiters from an earlier read. Only the bytes actually
// read may be scanned: scanning the whole buffer would count the stale
// delimiters, shrink n below the real length (or below zero, which panics) and
// corrupt the record.
func TestRecordTransformTwoByteDelimiterStaleBuffer(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		// One byte read, no delimiter in it: the stale "\r\n" pairs in the
		// tail must not be touched or counted.
		{name: "short read without delimiter", input: "a", want: "a"},
		// A real delimiter inside the read bytes is still converted.
		{name: "short read with delimiter", input: "a\r\nb", want: "a\nb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr := &recordTransform{
				reader:          &shortReader{r: bytes.NewReader([]byte(tt.input)), max: len(tt.input)},
				recordDelimiter: []byte("\r\n"),
				oneByte:         []byte{0},
			}
			// The buffer is reused, and its tail still holds delimiters.
			p := bytes.Repeat([]byte("\r\n"), 16)

			var (
				n   int
				err error
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("Read panicked: %v", r)
					}
				}()
				n, err = rr.Read(p)
			}()
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if got := string(p[:n]); got != tt.want {
				t.Fatalf("Read returned %q (n=%d), want %q", got, n, tt.want)
			}
		})
	}
}

// TestRecordTransformTwoByteDelimiterEmptyRead covers a Read that returns no
// bytes and no error, which io.Reader allows. There is no last byte to inspect,
// so the transform must return n == 0 rather than index p[-1].
func TestRecordTransformTwoByteDelimiterEmptyRead(t *testing.T) {
	rr := &recordTransform{
		reader:          &shortReader{r: bytes.NewReader([]byte("x")), max: 0},
		recordDelimiter: []byte("\r\n"),
		oneByte:         []byte{0},
	}
	p := make([]byte, 8)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Read panicked on an empty read: %v", r)
		}
	}()
	n, err := rr.Read(p)
	if err != nil || n != 0 {
		t.Fatalf("Read = %d, %v; want 0, nil", n, err)
	}
}
