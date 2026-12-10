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

package crypto

import (
	"crypto/rand"
	"strings"
	"testing"
)

// TestUnsealKeyParsedMetadata unseals a sealed key that went through the
// object metadata, as it does when read back from disk. The Algorithm
// string of such a SealedKey is heap allocated, unlike the SealAlgorithm
// constant used by TestSealUnsealKey. With a cgo-backed crypto backend
// (e.g. OpenSSL in FIPS builds) Unseal used to panic for such keys with
// "cgo argument has Go pointer to unpinned Go pointer".
func TestUnsealKeyParsedMetadata(t *testing.T) {
	const bucket, object = "bucket", "object"

	extKey := make([]byte, 32)
	if _, err := rand.Read(extKey); err != nil {
		t.Fatalf("Failed to generate external key: %v", err)
	}
	key := GenerateKey(extKey, rand.Reader)
	sealedKey := key.Seal(extKey, GenerateIV(rand.Reader), S3.String(), bucket, object)

	metadata := S3.CreateMetadata(nil, "", nil, sealedKey)
	for k, v := range metadata {
		metadata[k] = strings.Clone(v) // heap allocated, as if decoded from storage
	}
	_, _, parsedKey, err := S3.ParseMetadata(metadata)
	if err != nil {
		t.Fatalf("Failed to parse metadata: %v", err)
	}

	var unsealedKey ObjectKey
	if err = unsealedKey.Unseal(extKey, parsedKey, S3.String(), bucket, object); err != nil {
		t.Fatalf("Failed to unseal key: %v", err)
	}
	if unsealedKey != key {
		t.Fatal("Unsealed key does not match the original key")
	}
}
