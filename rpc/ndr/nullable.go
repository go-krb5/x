// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

// Nullable is implemented by types that have a value representing no referent. The encoder writes a field with the
// pointer tag as a NULL pointer when IsNull returns true. Use a pointer to a structure where a type has no such value.
type Nullable interface {
	IsNull() bool
}
