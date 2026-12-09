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

package cmd

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chainguard-forks/minio/internal/auth"
	"github.com/chainguard-forks/minio/internal/handlers"
	xhttp "github.com/chainguard-forks/minio/internal/http"
	"github.com/chainguard-forks/minio/internal/logger"
	jsoniter "github.com/json-iterator/go"
	miniogopolicy "github.com/minio/minio-go/v7/pkg/policy"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/pkg/v3/policy"
	"github.com/minio/pkg/v3/policy/condition"
)

// PolicySys - policy subsystem.
type PolicySys struct{}

// Get returns stored bucket policy
func (sys *PolicySys) Get(bucket string) (*policy.BucketPolicy, error) {
	policy, _, err := globalBucketMetadataSys.GetPolicyConfig(bucket)
	return policy, err
}

// IsAllowed - checks given policy args is allowed to continue the Rest API.
func (sys *PolicySys) IsAllowed(args policy.BucketPolicyArgs) bool {
	p, err := sys.Get(args.BucketName)
	if err == nil {
		return p.IsAllowed(args)
	}

	// Log unhandled errors.
	if _, ok := err.(BucketPolicyNotFound); !ok {
		internalLogIf(GlobalContext, err, logger.WarningKind)
	}

	// As policy is not available for given bucket name, returns IsOwner i.e.
	// operation is allowed only for owner.
	return args.IsOwner
}

// NewPolicySys - creates new policy system.
func NewPolicySys() *PolicySys {
	return &PolicySys{}
}

func getSTSConditionValues(r *http.Request, lc string, cred auth.Credentials) map[string][]string {
	m := make(map[string][]string)
	if d := r.Form.Get("DurationSeconds"); d != "" {
		m["DurationSeconds"] = []string{d}
	}
	return m
}

// reservedConditionKeys are policy condition keys derived from trusted
// request context (TLS state, source IP, authenticated identity, auth type,
// etc.). Attacker-controlled headers and query parameters must never be merged
// into these keys: doing so would let a request spoof its own authorization
// context (e.g. SourceIp, userid, authType) and bypass bucket/IAM/KMS policy
// conditions. Keys are compared case-insensitively (lower-cased) so that
// query/header casing variants cannot smuggle a collision through.
var reservedConditionKeys = map[string]struct{}{
	"currenttime":        {},
	"epochtime":          {},
	"securetransport":    {},
	"sourceip":           {},
	"useragent":          {},
	"referer":            {},
	"principaltype":      {},
	"userid":             {},
	"username":           {},
	"versionid":          {},
	"signatureversion":   {},
	"authtype":           {},
	"locationconstraint": {},
	"signatureage":       {},
	"groups":             {},

	// Keys the server fills in from parsed request data, either here (the
	// object lock and tagging keys, from the X-Amz-Object-Lock-* and
	// X-Amz-Tagging headers) or in the caller after this function returns
	// (DurationSeconds for access key expiry, object-lock-* for
	// PutObjectRetention). A request header or query parameter with the bare
	// key name must not stand in for those values.
	"durationseconds":                      {},
	"object-lock-mode":                     {},
	"object-lock-legal-hold":               {},
	"object-lock-retain-until-date":        {},
	"object-lock-remaining-retention-days": {},
	"requestobjecttagkeys":                 {},
}

// reservedConditionKeyPrefixes are lower-cased prefixes of condition keys the
// server derives from the X-Amz-Tagging header (ExistingObjectTag/<tag>,
// RequestObjectTag/<tag>). Request keys with these prefixes are never merged.
var reservedConditionKeyPrefixes = []string{
	"existingobjecttag/",
	"requestobjecttag/",
}

// isReservedConditionKey reports whether a request header or query parameter
// named key must be kept out of the condition values.
func isReservedConditionKey(key string) bool {
	lk := strings.ToLower(key)
	if _, reserved := reservedConditionKeys[lk]; reserved {
		return true
	}
	for _, prefix := range reservedConditionKeyPrefixes {
		if strings.HasPrefix(lk, prefix) {
			return true
		}
	}
	return false
}

// setServerConditionValue sets a condition value that the server computed
// after getConditionValues returned. Condition lookup tries the canonical
// header form of a key before the exact key, so every case variant of key is
// removed first: otherwise a request-derived entry under another casing could
// shadow the value the server set.
func setServerConditionValue(condValues map[string][]string, key string, values []string) {
	for k := range condValues {
		if strings.EqualFold(k, key) {
			delete(condValues, k)
		}
	}
	condValues[key] = values
}

// reservedClaimKeys are the condition key names (prefix stripped, lower-cased)
// of every supported identity claim: the jwt:* keys and the ldap:* keys. They
// are reserved whether or not the credential carries the claim, and whatever
// the claim's type, so a request header or query parameter can never supply a
// value for a claim condition that the authenticated identity does not.
var reservedClaimKeys = func() map[string]struct{} {
	keys := map[string]struct{}{}
	names := append([]condition.KeyName{condition.LDAPUser, condition.LDAPUsername, condition.LDAPGroups}, condition.JWTKeys...)
	for _, k := range names {
		keys[strings.ToLower(k.Name())] = struct{}{}
	}
	return keys
}()

func getConditionValues(r *http.Request, lc string, cred auth.Credentials) map[string][]string {
	currTime := UTCNow()

	var (
		username = cred.AccessKey
		claims   = cred.Claims
		groups   = cred.Groups
	)

	if cred.IsTemp() || cred.IsServiceAccount() {
		// For derived credentials, check the parent user's permissions.
		username = cred.ParentUser
	}

	principalType := "Anonymous"
	if username != "" {
		principalType = "User"
		if len(claims) > 0 {
			principalType = "AssumedRole"
		}
		if username == globalActiveCred.AccessKey {
			principalType = "Account"
		}
	}

	vid := r.Form.Get(xhttp.VersionID)
	if vid == "" {
		if u, err := url.Parse(r.Header.Get(xhttp.AmzCopySource)); err == nil {
			vid = u.Query().Get(xhttp.VersionID)
		}
	}

	authType := getRequestAuthType(r)
	var signatureVersion string
	switch authType {
	case authTypeSignedV2, authTypePresignedV2:
		signatureVersion = signV2Algorithm
	case authTypeSigned, authTypePresigned, authTypeStreamingSigned, authTypePostPolicy:
		signatureVersion = signV4Algorithm
	}

	var authtype string
	switch authType {
	case authTypePresignedV2, authTypePresigned:
		authtype = "REST-QUERY-STRING"
	case authTypeSignedV2, authTypeSigned, authTypeStreamingSigned:
		authtype = "REST-HEADER"
	case authTypePostPolicy:
		authtype = "POST"
	}

	args := map[string][]string{
		"CurrentTime":      {currTime.Format(time.RFC3339)},
		"EpochTime":        {strconv.FormatInt(currTime.Unix(), 10)},
		"SecureTransport":  {strconv.FormatBool(r.TLS != nil)},
		"SourceIp":         {handlers.GetSourceIPRaw(r)},
		"UserAgent":        {r.UserAgent()},
		"Referer":          {r.Referer()},
		"principaltype":    {principalType},
		"userid":           {username},
		"username":         {username},
		"versionid":        {vid},
		"signatureversion": {signatureVersion},
		"authType":         {authtype},
	}

	if lc != "" {
		args["LocationConstraint"] = []string{lc}
	}

	cloneHeader := r.Header.Clone()
	if v := cloneHeader.Get(amzSignatureAge); v != "" {
		args["signatureAge"] = []string{v}
		cloneHeader.Del(amzSignatureAge)
	}

	if userTags := cloneHeader.Get(xhttp.AmzObjectTagging); userTags != "" {
		tag, _ := tags.ParseObjectTags(userTags)
		if tag != nil {
			tagMap := tag.ToMap()
			keys := make([]string, 0, len(tagMap))
			for k, v := range tagMap {
				args[pathJoin("ExistingObjectTag", k)] = []string{v}
				args[pathJoin("RequestObjectTag", k)] = []string{v}
				keys = append(keys, k)
			}
			args["RequestObjectTagKeys"] = keys
		}
	}

	for _, objLock := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		// The object lock code reads only the first value of each of these
		// headers (h.Get in internal/bucket/object/lock), so the policy is
		// given that value alone. Passing every value of a repeated header
		// would let a condition match a value that is never stored.
		if values, ok := cloneHeader[objLock]; ok && len(values) > 0 {
			args[strings.TrimPrefix(objLock, "X-Amz-")] = []string{values[0]}
		}
		cloneHeader.Del(objLock)
	}

	// JWT/STS/LDAP claim values and group memberships are derived from the
	// authenticated identity, so they are populated before the request
	// headers/query parameters are merged and must never be overridden by them.
	// Record their lower-cased keys so the merge loops below skip any colliding
	// request key. The collision is matched case-insensitively because policy
	// condition lookup canonicalizes the key (a `jwt:email` condition resolves
	// "email" via http.CanonicalHeaderKey to "Email"), so an attacker header or
	// query parameter named "Email" would otherwise shadow the trusted claim
	// value and spoof the identity.
	//
	// The keys of all supported claims are reserved up front (reservedClaimKeys)
	// so that a claim the credential lacks, or carries as a non-string, cannot
	// be filled in from the request either. Every claim the credential does
	// carry is reserved too, whatever its type, which covers custom claims.
	claimKeys := make(map[string]struct{}, len(reservedClaimKeys)+len(claims)+1)
	maps.Copy(claimKeys, reservedClaimKeys)

	// Add all string claims (trimming any LDAP-specific prefix).
	for k, v := range claims {
		ck := strings.ToLower(strings.TrimPrefix(k, "ldap"))
		claimKeys[ck] = struct{}{}
		if vStr, ok := v.(string); ok {
			args[ck] = []string{vStr}
		}
	}

	// Add groups claim which could be a list. This will ensure that the claim
	// `jwt:groups` works.
	if grpsVal, ok := claims["groups"]; ok {
		if grpsIs, ok := grpsVal.([]any); ok {
			grps := []string{}
			for _, gI := range grpsIs {
				if g, ok := gI.(string); ok {
					grps = append(grps, g)
				}
			}
			if len(grps) > 0 {
				args["groups"] = grps
			}
		}
	}

	// if not claim groups are available use the one with auth.Credentials
	if _, ok := args["groups"]; !ok {
		if len(groups) > 0 {
			args["groups"] = groups
		}
	}
	claimKeys["groups"] = struct{}{}

	for key, values := range cloneHeader {
		if strings.EqualFold(key, xhttp.AmzObjectTagging) {
			continue
		}
		// Never let attacker-controlled headers override trusted condition
		// context: the reserved identity/request keys (SourceIp, userid,
		// authType, ...) or any claim-derived key.
		if isReservedConditionKey(key) {
			continue
		}
		if _, claim := claimKeys[strings.ToLower(key)]; claim {
			continue
		}
		if existingValues, found := args[key]; found {
			args[key] = append(existingValues, values...)
		} else {
			args[key] = values
		}
	}

	cloneURLValues := make(url.Values, len(r.Form))
	maps.Copy(cloneURLValues, r.Form)

	// The object lock condition values come from the X-Amz-Object-Lock-*
	// headers only, because those headers are the only place the object lock
	// code reads the mode, retain-until date and legal hold from (see
	// checkPutObjectLockAllowed). Taking them from the query string as well
	// would let a request show the policy one mode while the object is stored
	// with another, or with none.
	for _, objLock := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		cloneURLValues.Del(objLock)
	}

	for key, values := range cloneURLValues {
		// Never let attacker-controlled query parameters override trusted
		// condition context: the reserved identity/request keys (SourceIp,
		// userid, authType, ...) or any claim-derived key.
		if isReservedConditionKey(key) {
			continue
		}
		if _, claim := claimKeys[strings.ToLower(key)]; claim {
			continue
		}
		if existingValues, found := args[key]; found {
			args[key] = append(existingValues, values...)
		} else {
			args[key] = values
		}
	}

	return args
}

// PolicyToBucketAccessPolicy converts a MinIO policy into a minio-go policy data structure.
func PolicyToBucketAccessPolicy(bucketPolicy *policy.BucketPolicy) (*miniogopolicy.BucketAccessPolicy, error) {
	// Return empty BucketAccessPolicy for empty bucket policy.
	if bucketPolicy == nil {
		return &miniogopolicy.BucketAccessPolicy{Version: policy.DefaultVersion}, nil
	}

	data, err := json.Marshal(bucketPolicy)
	if err != nil {
		// This should not happen because bucketPolicy is valid to convert to JSON data.
		return nil, err
	}

	var policyInfo miniogopolicy.BucketAccessPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &policyInfo); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &policyInfo, nil
}

// BucketAccessPolicyToPolicy - converts minio-go/policy.BucketAccessPolicy to policy.BucketPolicy.
func BucketAccessPolicyToPolicy(policyInfo *miniogopolicy.BucketAccessPolicy) (*policy.BucketPolicy, error) {
	data, err := json.Marshal(policyInfo)
	if err != nil {
		// This should not happen because policyInfo is valid to convert to JSON data.
		return nil, err
	}

	var bucketPolicy policy.BucketPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &bucketPolicy); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &bucketPolicy, nil
}
