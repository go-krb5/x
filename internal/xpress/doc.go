// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package xpress implements decompression for the Microsoft Xpress Compression Algorithm.
//
// Only the LZ77+Huffman variant (compression format 4, COMPRESSION_FORMAT_XPRESS_HUFF) is implemented, as specified
// in [MS-XCA] section 2.2. The decoder is written for untrusted input: it never allocates more than the caller
// supplied output size (plus a fixed-size decoding table) and reports malformed input as an error.
//
// [MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/a8b7cb0a-92a6-4187-a23b-5e14273b96f8
package xpress
