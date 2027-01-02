// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1

import (
	"strings"
	"testing"
)

func TestUnmarshalNestingDepthExceeded(t *testing.T) {
	var v recursiveSeq

	_, err := Unmarshal(nestedSequences(maxDecodeDepth), &v)
	if err == nil || !strings.Contains(err.Error(), "nesting depth exceeded") {
		t.Fatalf("expected nesting depth exceeded error, got %v", err)
	}
}

func TestUnmarshalNestingDepthWithinLimit(t *testing.T) {
	var v recursiveSeq

	if _, err := Unmarshal(nestedSequences(100), &v); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

type recursiveSeq struct {
	Next []recursiveSeq `asn1:"optional"`
}

func nestedSequences(n int) []byte {
	b := []byte{0x30, 0x00}

	for i := 0; i < n; i++ {
		b = wrapSequence(wrapSequence(b))
	}

	return b
}

func wrapSequence(inner []byte) []byte {
	l := len(inner)

	hdr := []byte{0x30, byte(l)} //nolint:gosec // The long form replaces a greater length.

	if l >= 0x80 {
		var lb []byte
		for v := l; v > 0; v >>= 8 {
			lb = append([]byte{byte(v)}, lb...)
		}

		hdr = append([]byte{0x30, 0x80 | byte(len(lb))}, lb...) //nolint:gosec // The value is known to be in range or is truncated on purpose.
	}

	return append(hdr, inner...)
}
