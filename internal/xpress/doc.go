// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package xpress implements decompression for the Microsoft Xpress Compression Algorithm.
//
// The LZ77+Huffman, Plain LZ77 and LZNT1 variants are implemented, as specified in [MS-XCA] sections 2.2, 2.4 and 2.5.
// The decoders are written for untrusted input: they never allocate more than the caller
// supplied output size (plus a fixed-size decoding table) and report malformed input as an error.
//
// [MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/a8b7cb0a-92a6-4187-a23b-5e14273b96f8
package xpress
