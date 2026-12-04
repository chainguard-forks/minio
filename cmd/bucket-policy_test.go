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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/chainguard-forks/minio/internal/auth"
)

// resolveConditionValue mirrors how the policy condition engine looks up a
// condition value: it canonicalizes the key first (net/http header
// canonicalization) and only falls back to the exact key. A `jwt:email`
// condition therefore resolves "email" -> "Email" before "email".
func resolveConditionValue(args map[string][]string, name string) []string {
	if v, ok := args[http.CanonicalHeaderKey(name)]; ok {
		return v
	}
	return args[name]
}

// TestGetConditionValuesClaimSpoofing asserts that attacker-controlled request
// headers and query parameters cannot shadow identity values derived from the
// authenticated credential's claims (jwt:*, ldap:*) or group membership.
func TestGetConditionValuesClaimSpoofing(t *testing.T) {
	const (
		trustedEmail = "trusted@corp.example"
		trustedUser  = "cn=trusted,dc=corp"
		attacker     = "admin@corp.example"
	)

	tests := []struct {
		name       string
		headerKey  string
		queryKey   string
		conditionK string // policy condition key name (post prefix-strip)
		claims     map[string]any
		groups     []string
		want       string
	}{
		{
			name:       "header cannot shadow jwt:email claim",
			headerKey:  "Email",
			conditionK: "email",
			claims:     map[string]any{"email": trustedEmail},
			want:       trustedEmail,
		},
		{
			name:       "query param cannot shadow jwt:email claim",
			queryKey:   "email",
			conditionK: "email",
			claims:     map[string]any{"email": trustedEmail},
			want:       trustedEmail,
		},
		{
			name:       "header cannot shadow ldap:user claim",
			headerKey:  "User",
			conditionK: "user",
			claims:     map[string]any{"ldapUser": trustedUser},
			want:       trustedUser,
		},
		{
			name:       "query param cannot shadow groups",
			queryKey:   "groups",
			conditionK: "groups",
			groups:     []string{"trusted-group"},
			want:       "trusted-group",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := "/bucket/object"
			if tt.queryKey != "" {
				target += "?" + tt.queryKey + "=" + attacker
			}
			r := httptest.NewRequest(http.MethodGet, target, nil)
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}
			if tt.headerKey != "" {
				r.Header.Set(tt.headerKey, attacker)
			}

			cred := auth.Credentials{
				AccessKey: "trusted-access-key",
				Claims:    tt.claims,
				Groups:    tt.groups,
			}

			args := getConditionValues(r, "", cred)
			got := resolveConditionValue(args, tt.conditionK)
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("condition %q resolved to %v, want [%q] (attacker value %q must not win)",
					tt.conditionK, got, tt.want, attacker)
			}
		})
	}
}

// TestGetConditionValuesPreservesRequestKeys ensures the hardening does not
// over-block: a non-colliding request header still contributes its condition
// value.
func TestGetConditionValuesPreservesRequestKeys(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/bucket/object", nil)
	if err := r.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	r.Header.Set("X-Amz-Meta-Team", "storage")

	args := getConditionValues(r, "", auth.Credentials{AccessKey: "ak", Claims: map[string]any{"email": "u@corp.example"}})
	if got := resolveConditionValue(args, "x-amz-meta-team"); len(got) != 1 || got[0] != "storage" {
		t.Fatalf("expected request header to be preserved as condition value, got %v", got)
	}
}

// TestGetConditionValuesReservesAbsentClaims asserts that a request header or
// query parameter cannot supply the value of a supported claim condition
// (jwt:*, ldap:*) that the credential does not carry, or carries with a
// non-string value. Those keys must only ever come from the authenticated
// identity, so they resolve to nothing rather than to the request's value.
func TestGetConditionValuesReservesAbsentClaims(t *testing.T) {
	const attacker = "admin@corp.example"
	tests := []struct {
		name       string
		headerKey  string
		queryKey   string
		conditionK string
		claims     map[string]any
	}{
		{name: "header cannot fill absent jwt:email", headerKey: "Email", conditionK: "email", claims: map[string]any{"sub": "u1"}},
		{name: "query cannot fill absent jwt:email", queryKey: "email", conditionK: "email", claims: map[string]any{"sub": "u1"}},
		{name: "header cannot fill jwt:email without any claims", headerKey: "Email", conditionK: "email"},
		{name: "query cannot fill absent jwt:preferred_username", queryKey: "preferred_username", conditionK: "preferred_username", claims: map[string]any{"sub": "u1"}},
		{name: "query cannot fill absent ldap:user", queryKey: "user", conditionK: "user", claims: map[string]any{"ldapUsername": "u1"}},
		{name: "header cannot fill non-string jwt:aud", headerKey: "Aud", conditionK: "aud", claims: map[string]any{"aud": []any{"a", "b"}}},
		{name: "query cannot fill non-string custom claim", queryKey: "tenant", conditionK: "tenant", claims: map[string]any{"tenant": 42}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := "/bucket/object"
			if tt.queryKey != "" {
				target += "?" + tt.queryKey + "=" + attacker
			}
			r := httptest.NewRequest(http.MethodGet, target, nil)
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}
			if tt.headerKey != "" {
				r.Header.Set(tt.headerKey, attacker)
			}
			args := getConditionValues(r, "", auth.Credentials{AccessKey: "ak", Claims: tt.claims})
			if got := resolveConditionValue(args, tt.conditionK); len(got) != 0 {
				t.Fatalf("condition %q resolved to %v; a request-supplied value must not fill a claim key", tt.conditionK, got)
			}
		})
	}
}
