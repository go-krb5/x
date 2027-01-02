// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package identity

type ctxKey string

// CTXKey is the key of the identity in the context of a request.
const (
	CTXKey ctxKey = "github.com/go-krb5/x/identity"
)
