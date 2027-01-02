// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package xpress

const (
	huffmanTableSize = 256

	blockHeaderSize = huffmanTableSize + 4

	numSymbols = 512

	maxCodeLength = 15

	decodeTableSize = 1 << maxCodeLength

	blockOutputSize = 1 << 16

	minMatchLength = 3
)
