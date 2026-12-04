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

package cmd

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/chainguard-forks/minio/internal/s3select"
)

const restoreSelectCSVRequest = `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * FROM S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>%s</CompressionType>
        <CSV>
            <FileHeaderInfo>NONE</FileHeaderInfo>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`

func newRestoreSelect(t *testing.T, compression string) *s3select.S3Select {
	t.Helper()
	sp, err := s3select.NewS3Select(strings.NewReader(fmt.Sprintf(restoreSelectCSVRequest, compression)))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func bytesRSC(b []byte) io.ReadSeekCloser {
	return s3select.NewObjectReadSeekCloser(func(offset int64) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b[offset:])), nil
	}, int64(len(b)))
}

// TestRunSelectRestoreDrainsWithoutBuffering asserts that the SELECT output of
// a background restore?select is evaluated in full but not kept in memory: all
// of it passes through the recorder, none of it is retained. The old code
// collected it in an httptest.ResponseRecorder with body logging on, which held
// up to the whole result set.
func TestRunSelectRestoreDrainsWithoutBuffering(t *testing.T) {
	var in bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&in, "%d,%s\n", i, strings.Repeat("x", 64))
	}

	rw, err := runSelectRestore(newRestoreSelect(t, "NONE"), bytesRSC(in.Bytes()))
	if err != nil {
		t.Fatalf("runSelectRestore: %v", err)
	}
	if rw.Size() < in.Len() {
		t.Fatalf("drained %d bytes of output, want at least the %d input bytes", rw.Size(), in.Len())
	}
	if _, ok := rw.ResponseWriter.(*discardResponseWriter); !ok {
		t.Fatalf("output is written to %T, want *discardResponseWriter", rw.ResponseWriter)
	}
	if rw.LogAllBody || rw.LogErrBody {
		t.Fatal("body logging is on, so the recorder keeps a copy of the output")
	}
	if body := rw.Body(); !bytes.Equal(body, []byte("<BLOB>")) {
		t.Fatalf("recorder retained %d bytes of output, want none", len(body))
	}
}

// TestRunSelectRestoreReturnsOpenError asserts that a failure to open the
// object (here, input that is not the gzip the request declares) is returned
// for the caller to log, not written to a response: the handler has already
// answered the client when the background restore runs.
func TestRunSelectRestoreReturnsOpenError(t *testing.T) {
	rw, err := runSelectRestore(newRestoreSelect(t, "GZIP"), bytesRSC([]byte("1,not gzip\n")))
	if err == nil {
		t.Fatal("runSelectRestore succeeded, want the open error")
	}
	if rw != nil {
		t.Fatal("runSelectRestore returned a recorder for a failed open")
	}
}
