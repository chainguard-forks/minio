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
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chainguard-forks/minio/internal/auth"
	objectlock "github.com/chainguard-forks/minio/internal/bucket/object/lock"
	xhttp "github.com/chainguard-forks/minio/internal/http"
	"github.com/minio/pkg/v3/policy/condition"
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

// evalCondition runs a single policy condition function through the real
// condition engine against the given condition values.
func evalCondition(t *testing.T, f condition.Function, err error, values map[string][]string) bool {
	t.Helper()
	if err != nil {
		t.Fatalf("building condition: %v", err)
	}
	return condition.NewFunctions(f).Evaluate(values)
}

// TestServerConditionValuesNotSpoofable asserts that a request header or query
// parameter cannot supply or shadow condition values the server derives
// itself: access key expiry (DurationSeconds), the PutObjectRetention object
// lock values, the object lock values of PutObject and the tag keys.
func TestServerConditionValuesNotSpoofable(t *testing.T) {
	cred := auth.Credentials{AccessKey: "ak"}
	newReq := func(t *testing.T, target string, headers map[string]string) *http.Request {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, target, nil)
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}

	t.Run("header cannot shadow access key expiry", func(t *testing.T) {
		r := newReq(t, "/", map[string]string{"DurationSeconds": "60"})
		condValues := getConditionValues(r, "", cred)
		exp := time.Now().Add(365 * 24 * time.Hour)
		if err := addExpirationToCondValues(&exp, condValues); err != nil {
			t.Fatal(err)
		}
		f, err := condition.NewNumericLessThanEqualsFunc(condition.SVCDurationSeconds.ToKey(), 3600)
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a one year expiry passed a 3600s cap: %v", condValues)
		}
	})

	t.Run("header cannot supply access key expiry", func(t *testing.T) {
		r := newReq(t, "/", map[string]string{"DurationSeconds": "60"})
		condValues := getConditionValues(r, "", cred)
		if err := addExpirationToCondValues(nil, condValues); err != nil {
			t.Fatal(err)
		}
		f, err := condition.NewNumericLessThanEqualsFunc(condition.SVCDurationSeconds.ToKey(), 3600)
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a non-expiring access key passed a 3600s cap: %v", condValues)
		}
	})

	t.Run("x-amz header cannot shadow PutObjectRetention mode", func(t *testing.T) {
		r := newReq(t, "/bucket/object?retention", map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE"})
		condValues := retentionConditionValues(r, cred, 30, time.Now().Add(30*24*time.Hour), objectlock.RetGovernance)
		f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a GOVERNANCE retention resolved as COMPLIANCE: %v", condValues)
		}
	})

	t.Run("header cannot shadow PutObjectRetention remaining days", func(t *testing.T) {
		r := newReq(t, "/bucket/object?retention", map[string]string{"Object-Lock-Remaining-Retention-Days": "1"})
		condValues := retentionConditionValues(r, cred, 365, time.Now().Add(365*24*time.Hour), objectlock.RetCompliance)
		f, err := condition.NewNumericGreaterThanFunc(condition.S3ObjectLockRemainingRetentionDays.ToKey(), 30)
		if !evalCondition(t, f, err, condValues) {
			t.Fatalf("a 365 day retention escaped a deny on more than 30 days: %v", condValues)
		}
	})

	t.Run("bare header cannot supply PutObject lock mode", func(t *testing.T) {
		r := newReq(t, "/bucket/object", map[string]string{"Object-Lock-Mode": "COMPLIANCE"})
		f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
		if evalCondition(t, f, err, getConditionValues(r, "", cred)) {
			t.Fatal("a bare Object-Lock-Mode header supplied the object lock mode")
		}
	})

	t.Run("header cannot supply object tag conditions", func(t *testing.T) {
		r := newReq(t, "/bucket/object", map[string]string{
			"ExistingObjectTag/team": "admin",
			"RequestObjectTagKeys":   "team",
		})
		condValues := getConditionValues(r, "", cred)
		f, err := condition.NewStringEqualsFunc("", condition.NewKey(condition.ExistingObjectTag, "team"), "admin")
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a header supplied ExistingObjectTag/team: %v", condValues)
		}
		f, err = condition.NewStringEqualsFunc("", condition.RequestObjectTagKeys.ToKey(), "team")
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a header supplied RequestObjectTagKeys: %v", condValues)
		}
	})

	t.Run("query cannot override PutObject lock mode header", func(t *testing.T) {
		r := newReq(t, "/bucket/object?X-Amz-Object-Lock-Mode=COMPLIANCE", map[string]string{xhttp.AmzObjectLockMode: "GOVERNANCE"})
		condValues := getConditionValues(r, "", cred)
		f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
		if evalCondition(t, f, err, condValues) {
			t.Fatalf("a GOVERNANCE PutObject resolved as COMPLIANCE from the query: %v", condValues)
		}
	})

	t.Run("query cannot supply PutObject lock mode", func(t *testing.T) {
		r := newReq(t, "/bucket/object?X-Amz-Object-Lock-Mode=COMPLIANCE", nil)
		f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
		if evalCondition(t, f, err, getConditionValues(r, "", cred)) {
			t.Fatal("the query supplied an object lock mode that the object lock code never stores")
		}
	})
}

// TestServerConditionValuesLegitimate checks that legitimate requests still
// produce the condition values policies expect.
func TestServerConditionValuesLegitimate(t *testing.T) {
	cred := auth.Credentials{AccessKey: "ak"}
	r := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
	if err := r.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	r.Header.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
	r.Header.Set(xhttp.AmzObjectTagging, "team=storage")
	condValues := getConditionValues(r, "", cred)

	f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "GOVERNANCE")
	if !evalCondition(t, f, err, condValues) {
		t.Fatalf("object lock mode header not reflected: %v", condValues)
	}
	f, err = condition.NewStringEqualsFunc("", condition.NewKey(condition.ExistingObjectTag, "team"), "storage")
	if !evalCondition(t, f, err, condValues) {
		t.Fatalf("X-Amz-Tagging not reflected in ExistingObjectTag: %v", condValues)
	}
	f, err = condition.NewStringEqualsFunc("", condition.RequestObjectTagKeys.ToKey(), "team")
	if !evalCondition(t, f, err, condValues) {
		t.Fatalf("X-Amz-Tagging not reflected in RequestObjectTagKeys: %v", condValues)
	}

	exp := time.Now().Add(30 * time.Minute)
	if err := addExpirationToCondValues(&exp, condValues); err != nil {
		t.Fatal(err)
	}
	f, err = condition.NewNumericLessThanEqualsFunc(condition.SVCDurationSeconds.ToKey(), 3600)
	if !evalCondition(t, f, err, condValues) {
		t.Fatalf("a 30 minute expiry failed a 3600s cap: %v", condValues)
	}

	rr := httptest.NewRequest(http.MethodPut, "/bucket/object?retention", nil)
	if err := rr.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	ret := retentionConditionValues(rr, cred, 10, time.Now().Add(10*24*time.Hour), objectlock.RetCompliance)
	f, err = condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
	if !evalCondition(t, f, err, ret) {
		t.Fatalf("retention mode not reflected: %v", ret)
	}
	f, err = condition.NewNumericLessThanEqualsFunc(condition.S3ObjectLockRemainingRetentionDays.ToKey(), 30)
	if !evalCondition(t, f, err, ret) {
		t.Fatalf("retention days not reflected: %v", ret)
	}
}

// TestGetConditionValuesReservesRequestContextKeys asserts that a request
// header or query parameter named after a condition key the server derives
// from the request context (source IP, transport, identity, auth type and so
// on) cannot add a value to that key or shadow the server's value. Each key
// is checked under the casing getConditionValues stores it with and in lower
// case, as a header and as a query parameter.
func TestGetConditionValuesReservesRequestContextKeys(t *testing.T) {
	const spoofed = "spoofed-value"
	cred := auth.Credentials{AccessKey: "ak"}
	const lc = "us-east-1"
	keys := []string{
		"CurrentTime",
		"EpochTime",
		"SecureTransport",
		"SourceIp",
		"UserAgent",
		"Referer",
		"principaltype",
		"userid",
		"username",
		"versionid",
		"signatureversion",
		"authType",
		"LocationConstraint",
		"signatureAge",
	}

	newReq := func(t *testing.T, target string) *http.Request {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		r.Header.Set("User-Agent", "test-agent")
		r.Header.Set("Referer", "https://referer.example")
		return r
	}

	// The values the server derives for a request that carries none of the
	// keys under test.
	baseline := getConditionValues(newReq(t, "/bucket/object"), lc, cred)

	for _, key := range keys {
		names := []string{key}
		if lk := strings.ToLower(key); lk != key {
			names = append(names, lk)
		}
		for _, name := range names {
			for _, via := range []string{"header", "query"} {
				if via == "header" && http.CanonicalHeaderKey(name) == "Referer" {
					// The Referer header is where the server takes the
					// Referer value from, so it is not a spoof.
					continue
				}
				t.Run(via+" "+name, func(t *testing.T) {
					target := "/bucket/object"
					if via == "query" {
						target += "?" + url.Values{name: {spoofed}}.Encode()
					}
					r := newReq(t, target)
					if via == "header" {
						r.Header.Set(name, spoofed)
					}
					args := getConditionValues(r, lc, cred)
					got := resolveConditionValue(args, key)
					want := resolveConditionValue(baseline, key)
					if slices.Contains(got, spoofed) || len(got) != len(want) {
						t.Fatalf("condition %q resolved to %v, want the server's value %v", key, got, want)
					}
				})
			}
		}
	}
}

// TestObjectLockConditionsUseFirstHeaderValue asserts that when an object
// lock header is repeated, the policy sees only the first value, which is the
// one the object lock code parses and stores.
func TestObjectLockConditionsUseFirstHeaderValue(t *testing.T) {
	cred := auth.Credentials{AccessKey: "ak"}
	retainUntil := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	later := time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	tests := []struct {
		header string
		key    string
		values []string
	}{
		{header: xhttp.AmzObjectLockMode, key: "Object-Lock-Mode", values: []string{"GOVERNANCE", "COMPLIANCE"}},
		{header: xhttp.AmzObjectLockRetainUntilDate, key: "Object-Lock-Retain-Until-Date", values: []string{retainUntil, later}},
		{header: xhttp.AmzObjectLockLegalHold, key: "Object-Lock-Legal-Hold", values: []string{"OFF", "ON"}},
	}
	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
			if err := r.ParseForm(); err != nil {
				t.Fatalf("ParseForm: %v", err)
			}
			for _, v := range tt.values {
				r.Header.Add(tt.header, v)
			}
			got := resolveConditionValue(getConditionValues(r, "", cred), tt.key)
			if len(got) != 1 || got[0] != r.Header.Get(tt.header) {
				t.Fatalf("condition %q resolved to %v, want only the first header value %q", tt.key, got, r.Header.Get(tt.header))
			}
		})
	}

	// The same check through the condition engine, against the mode the
	// object lock code would store for the request.
	r := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
	if err := r.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	r.Header.Add(xhttp.AmzObjectLockMode, "GOVERNANCE")
	r.Header.Add(xhttp.AmzObjectLockMode, "COMPLIANCE")
	r.Header.Set(xhttp.AmzObjectLockRetainUntilDate, retainUntil)
	stored, _, err := objectlock.ParseObjectLockRetentionHeaders(r.Header)
	if err != nil {
		t.Fatalf("ParseObjectLockRetentionHeaders: %v", err)
	}
	f, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
	if matched := evalCondition(t, f, err, getConditionValues(r, "", cred)); matched != (stored == objectlock.RetCompliance) {
		t.Fatalf("policy matched COMPLIANCE = %v, but the stored mode is %v", matched, stored)
	}
}
