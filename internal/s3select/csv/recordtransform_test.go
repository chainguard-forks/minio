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
	"errors"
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
// so the transform must return n == 0 rather than index p[-1]. The early
// "n <= 0" return in Read is what handles this: without it, the two-byte
// look-ahead check reads p[n-1] and panics.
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

// chunk is one scripted result of a Read call.
type chunk struct {
	data string
	err  error
}

// scriptedReader returns its chunks one per Read, each with its error, and
// io.EOF once they run out. It lets a test return data and io.EOF from the
// same call, which io.Reader allows.
type scriptedReader struct {
	chunks []chunk
}

func (s *scriptedReader) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, io.EOF
	}
	c := s.chunks[0]
	if len(c.data) > len(p) {
		panic("scriptedReader: chunk larger than the read buffer")
	}
	s.chunks = s.chunks[1:]
	return copy(p, c.data), c.err
}

// readAllTransformed reads rr to the end with a fresh buffer per call and
// returns everything it produced.
func readAllTransformed(t *testing.T, rr *recordTransform) string {
	t.Helper()
	var out []byte
	for range 100 {
		p := make([]byte, 64)
		n, err := rr.Read(p)
		out = append(out, p[:n]...)
		if err == io.EOF {
			return string(out)
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	}
	t.Fatal("Read never returned io.EOF")
	return ""
}

// TestRecordTransformDataWithEOF covers a reader that returns its last bytes
// together with io.EOF. Those bytes are data and their delimiters must be
// converted like any other; returning early on the error left the final chunk
// with "\r\n" or the custom delimiter.
func TestRecordTransformDataWithEOF(t *testing.T) {
	tests := []struct {
		name      string
		delimiter string
		chunks    []chunk
		want      string
	}{
		{
			name:      "one-byte delimiter",
			delimiter: ";",
			chunks:    []chunk{{"a;b;", io.EOF}},
			want:      "a\nb\n",
		},
		{
			name:      "two-byte delimiter",
			delimiter: "\r\n",
			chunks:    []chunk{{"a\r\nb\r\n", io.EOF}},
			want:      "a\nb\n",
		},
		{
			// The chunk ends on the first delimiter byte and the byte that
			// completes it arrives with io.EOF from the look-ahead read.
			name:      "two-byte delimiter split before EOF",
			delimiter: "\r\n",
			chunks:    []chunk{{"a\r", nil}, {"\n", io.EOF}},
			want:      "a\n",
		},
		{
			// As above, but the look-ahead byte does not complete the
			// delimiter: it must still be returned, followed by io.EOF.
			name:      "two-byte delimiter look-ahead byte kept before EOF",
			delimiter: "\r\n",
			chunks:    []chunk{{"a\r", nil}, {"b", io.EOF}},
			want:      "a\rb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr := &recordTransform{
				reader:          &scriptedReader{chunks: tt.chunks},
				recordDelimiter: []byte(tt.delimiter),
				oneByte:         []byte{0},
			}
			if got := readAllTransformed(t, rr); got != tt.want {
				t.Fatalf("transformed %q, want %q", got, tt.want)
			}
		})
	}
}

// TestRecordTransformOneByteDelimiterLeavesTail checks that the one-byte
// delimiter conversion touches only the bytes read (p[:n]). The rest of the
// buffer is not part of the read and must come back unchanged.
func TestRecordTransformOneByteDelimiterLeavesTail(t *testing.T) {
	rr := &recordTransform{
		reader:          &scriptedReader{chunks: []chunk{{"a;b", nil}}},
		recordDelimiter: []byte(";"),
		oneByte:         []byte{0},
	}
	p := bytes.Repeat([]byte(";"), 16)
	n, err := rr.Read(p)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(p[:n]); got != "a\nb" {
		t.Fatalf("Read returned %q, want %q", got, "a\nb")
	}
	if tail := p[n:]; !bytes.Equal(tail, bytes.Repeat([]byte(";"), len(tail))) {
		t.Fatalf("bytes past n were changed: %q", tail)
	}
}

// TestRecordTransformLookAheadKeepsError checks that an error returned with
// the look-ahead byte is reported once that byte has been handed out, rather
// than lost by reading on past it.
func TestRecordTransformLookAheadKeepsError(t *testing.T) {
	errBoom := errors.New("boom")
	rr := &recordTransform{
		reader:          &scriptedReader{chunks: []chunk{{"a\r", nil}, {"b", errBoom}, {"zzz", io.EOF}}},
		recordDelimiter: []byte("\r\n"),
		oneByte:         []byte{0},
	}
	var out []byte
	for range 10 {
		p := make([]byte, 64)
		n, err := rr.Read(p)
		out = append(out, p[:n]...)
		if err == nil {
			continue
		}
		if !errors.Is(err, errBoom) {
			t.Fatalf("Read returned %v after %q, want %v", err, out, errBoom)
		}
		if string(out) != "a\rb" {
			t.Fatalf("read %q before the error, want %q", out, "a\rb")
		}
		return
	}
	t.Fatal("Read never returned the error")
}

// TestRecordTransformEmptyBufferKeepsLookAhead calls Read with an empty buffer
// while a look-ahead byte (and the io.EOF that came with it) is held back.
// io.Reader allows an empty p, so Read must return 0, nil without writing p[0],
// and the held-back byte and error must still come out on the next Read.
func TestRecordTransformEmptyBufferKeepsLookAhead(t *testing.T) {
	rr := &recordTransform{
		reader:          &scriptedReader{chunks: []chunk{{"a\r", nil}, {"b", io.EOF}}},
		recordDelimiter: []byte("\r\n"),
		oneByte:         []byte{0},
	}
	p := make([]byte, 64)
	n, err := rr.Read(p)
	if err != nil || string(p[:n]) != "a\r" {
		t.Fatalf("first Read = %q, %v; want %q, nil", p[:n], err, "a\r")
	}
	if !rr.useOneByte {
		t.Fatal("first Read did not hold back a look-ahead byte; the test setup is wrong")
	}

	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Read panicked on an empty buffer: %v", r)
			}
		}()
		n, err = rr.Read(p[:0])
	}()
	if n != 0 || err != nil {
		t.Fatalf("Read on an empty buffer = %d, %v; want 0, nil", n, err)
	}

	n, err = rr.Read(p)
	if string(p[:n]) != "b" || err != io.EOF {
		t.Fatalf("Read after the empty buffer = %q, %v; want %q, %v", p[:n], err, "b", io.EOF)
	}
}
