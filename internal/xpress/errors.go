// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package xpress

import "errors"

var (
	// ErrInvalidSize is returned when the requested decompressed size is negative.
	ErrInvalidSize = errors.New("xpress: invalid decompressed size")

	// ErrCorrupt is returned (possibly wrapped) when the compressed data is truncated or otherwise not valid.
	ErrCorrupt = errors.New("xpress: compressed data is not valid")
)
