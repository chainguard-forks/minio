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
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/chainguard-forks/minio/internal/s3select"
)

const restoreSelectCSVRequest = `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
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

func newRestoreSelect(t *testing.T, query, compression string) *s3select.S3Select {
	t.Helper()
	sp, err := s3select.NewS3Select(strings.NewReader(fmt.Sprintf(restoreSelectCSVRequest, query, compression)))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

// restoreObject returns the ObjectInfo and reader function of an object holding
// b, as runSelectRestore gets them from the handler.
func restoreObject(b []byte) (ObjectInfo, func(offset int64) (io.ReadCloser, error)) {
	size := int64(len(b))
	return ObjectInfo{Bucket: "bucket", Name: "object", Size: size, ActualSize: &size},
		func(offset int64) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(b[offset:])), nil
		}
}

// captureSelectRestoreLog replaces selectRestoreLogIf for the test and returns
// the errors logged through it.
func captureSelectRestoreLog(t *testing.T) *[]error {
	t.Helper()
	var logged []error
	orig := selectRestoreLogIf
	selectRestoreLogIf = func(_ context.Context, err error, _ ...any) {
		if err != nil {
			logged = append(logged, err)
		}
	}
	t.Cleanup(func() { selectRestoreLogIf = orig })
	return &logged
}

// TestRunSelectRestoreDrainsWithoutBuffering asserts that the SELECT output of
// a background restore?select is evaluated in full but not kept in memory: all
// of it passes through the recorder, none of it is retained. The old code
// collected it in an httptest.ResponseRecorder with body logging on, which held
// up to the whole result set.
func TestRunSelectRestoreDrainsWithoutBuffering(t *testing.T) {
	logged := captureSelectRestoreLog(t)
	var in bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&in, "%d,%s\n", i, strings.Repeat("x", 64))
	}
	objInfo, getObject := restoreObject(in.Bytes())

	rw := runSelectRestore(t.Context(), newRestoreSelect(t, "SELECT * FROM S3Object", "NONE"), "bucket", "object", objInfo, getObject)
	if len(*logged) != 0 {
		t.Fatalf("runSelectRestore logged %v, want no errors", *logged)
	}
	if rw == nil {
		t.Fatal("runSelectRestore returned no recorder, want the one it drained into")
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

// TestRunSelectRestoreLogsSizeError asserts that an object whose size cannot
// be worked out is logged and not read: the handler has already answered the
// client, so there is no response to write the error to.
func TestRunSelectRestoreLogsSizeError(t *testing.T) {
	logged := captureSelectRestoreLog(t)
	objInfo := ObjectInfo{
		Bucket: "bucket",
		Name:   "object",
		Size:   10,
		UserDefined: map[string]string{
			ReservedMetadataPrefix + "compression": compressionAlgorithmV2,
			ReservedMetadataPrefix + "actual-size": "not a number",
		},
	}
	getObject := func(int64) (io.ReadCloser, error) {
		t.Error("the object was read although its size is unknown")
		return nil, errors.New("unexpected read")
	}

	rw := runSelectRestore(t.Context(), newRestoreSelect(t, "SELECT * FROM S3Object", "NONE"), "bucket", "object", objInfo, getObject)
	if rw != nil {
		t.Fatal("runSelectRestore returned a recorder although the SELECT did not run")
	}
	if len(*logged) != 1 || !errors.Is((*logged)[0], errInvalidDecompressedSize) {
		t.Fatalf("logged %v, want one error wrapping %v", *logged, errInvalidDecompressedSize)
	}
}

// TestRunSelectRestoreLogsOpenError asserts that a failure to open the object
// (here, input that is not the gzip the request declares) is logged.
func TestRunSelectRestoreLogsOpenError(t *testing.T) {
	logged := captureSelectRestoreLog(t)
	objInfo, getObject := restoreObject([]byte("1,not gzip\n"))

	rw := runSelectRestore(t.Context(), newRestoreSelect(t, "SELECT * FROM S3Object", "GZIP"), "bucket", "object", objInfo, getObject)
	if rw != nil {
		t.Fatal("runSelectRestore returned a recorder for a failed open")
	}
	if len(*logged) != 1 || !strings.Contains((*logged)[0].Error(), "unable to open") {
		t.Fatalf("logged %v, want one open error", *logged)
	}
}

// TestRunSelectRestoreLogsEvaluateError asserts that a SELECT that fails part
// way through (here, a CAST that the second row cannot satisfy) is logged. The
// error event goes into the discarded output, so the log is the only place it
// can be seen.
func TestRunSelectRestoreLogsEvaluateError(t *testing.T) {
	logged := captureSelectRestoreLog(t)
	objInfo, getObject := restoreObject([]byte("1\nnot a number\n"))

	rw := runSelectRestore(t.Context(), newRestoreSelect(t, "SELECT CAST(_1 AS INT) FROM S3Object", "NONE"), "bucket", "object", objInfo, getObject)
	if rw == nil {
		t.Fatal("runSelectRestore returned no recorder, want the one it drained into")
	}
	if len(*logged) != 1 || !strings.Contains((*logged)[0].Error(), "unable to evaluate") {
		t.Fatalf("logged %v, want one evaluation error", *logged)
	}
}
