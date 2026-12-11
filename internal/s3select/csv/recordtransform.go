// Copyright (c) 2015-2021 MinIO, Inc.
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
)

// recordTransform will convert records to always have newline records.
type recordTransform struct {
	reader io.Reader
	// recordDelimiter can be up to 2 characters.
	recordDelimiter []byte
	oneByte         []byte
	useOneByte      bool
	// oneByteErr is the error, if any, that the reader returned together
	// with the held-back oneByte. It is returned once that byte is handed out.
	oneByteErr error
}

func (rr *recordTransform) Read(p []byte) (n int, err error) {
	// io.Reader allows an empty p. There is no room for a held-back byte, so
	// return at once and keep that byte, and any error that came with it,
	// for the next Read.
	if len(p) == 0 {
		return 0, nil
	}
	if rr.useOneByte {
		p[0] = rr.oneByte[0]
		rr.useOneByte = false
		if rr.oneByteErr != nil {
			// The reader already reported the end of the data (or a
			// failure) when the byte was read: do not read past it.
			n, err = 1, rr.oneByteErr
			rr.oneByteErr = nil
		} else {
			n, err = rr.reader.Read(p[1:])
			n++
		}
	} else {
		n, err = rr.reader.Read(p)
	}

	// io.Reader may return n > 0 bytes together with an error (io.EOF in
	// particular). Those bytes are still data, so convert them before
	// handing the error back; returning early here left the last chunk of
	// the input with its original delimiters.

	// Do nothing if there is nothing to convert or the record-delimiter is
	// already newline. This is the only guard for an empty read: the
	// two-byte path below reads p[n-1] and relies on n being at least 1.
	if n <= 0 || string(rr.recordDelimiter) == "\n" {
		return n, err
	}

	// Change record delimiters to newline.
	if len(rr.recordDelimiter) == 1 {
		// Scan only the bytes actually read (p[:n]): the rest of p is not
		// part of this read and must be left as it is.
		for idx := 0; idx < n; {
			i := bytes.Index(p[idx:n], rr.recordDelimiter)
			if i < 0 {
				break
			}
			idx += i
			p[idx] = '\n'
		}
		return n, err
	}

	// 2 characters...
	// Scan only the bytes actually read (p[:n]); scanning the full buffer
	// (len(p)) can match stale tail bytes in a reused buffer and drive n below
	// zero, panicking at the p[n-1] access below.
	for idx := 0; idx < n; {
		i := bytes.Index(p[idx:n], rr.recordDelimiter)
		if i < 0 {
			break
		}
		idx += i

		p[idx] = '\n'
		p = append(p[:idx+1], p[idx+2:]...)
		n--
	}

	// A read that ended with an error has no next byte to look ahead to.
	// n is at least 1 here: the early return above handles an empty read,
	// and each delimiter removed above drops two bytes for one newline, so
	// the loop cannot bring n down to zero.
	if err != nil || p[n-1] != rr.recordDelimiter[0] {
		return n, err
	}

	// The read ended on the first delimiter byte: look at the next byte to see
	// whether it completes the delimiter. As above, a byte returned together
	// with an error is still data.
	nb, err := rr.reader.Read(rr.oneByte)
	if nb == 0 {
		return n, err
	}

	if rr.oneByte[0] == rr.recordDelimiter[1] {
		p[n-1] = '\n'
		return n, err
	}

	// Keep the byte, and any error that came with it, for the next Read.
	rr.useOneByte = true
	rr.oneByteErr = err
	return n, nil
}
