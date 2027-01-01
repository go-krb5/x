// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"net/http"
	"time"
)

// Identity is a user and what is known about them.
type Identity interface {
	UserName() string
	SetUserName(s string)
	Domain() string
	SetDomain(s string)
	DisplayName() string
	SetDisplayName(s string)
	Human() bool
	SetHuman(b bool)
	AuthTime() time.Time
	SetAuthTime(t time.Time)
	AuthzAttributes() []string
	AddAuthzAttribute(a string)
	RemoveAuthzAttribute(a string)
	Authenticated() bool
	SetAuthenticated(b bool)
	Authorized(a string) bool
	SessionID() string
	Expired() bool
	Attributes() map[string]interface{}
	SetAttribute(k string, v interface{})
	SetAttributes(map[string]interface{})
	RemoveAttribute(k string)
	Marshal() ([]byte, error)
	Unmarshal([]byte) error
}

// AddToHTTPRequestContext returns the request with the identity in its context.
func AddToHTTPRequestContext(id Identity, r *http.Request) *http.Request {
	ctx := r.Context()
	ctx = context.WithValue(ctx, CTXKey, id)

	return r.WithContext(ctx)
}

// FromHTTPRequestContext returns the identity in the context of the request, or nil if there is none.
//
// ASVS v5.0.0-8.3.1 (L1 / PARTIAL): the identity is only from the context, which a client can't write to. No header or
// parameter of the request is read. The application has to enforce what the identity can do.
// ASVS v5.0.0-15.3.5 (L2 / FULL): a value of another type is taken for no identity.
func FromHTTPRequestContext(r *http.Request) Identity {
	ctx := r.Context()
	if id, ok := ctx.Value(CTXKey).(Identity); ok {
		return id
	}

	return nil
}
