// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"unicode/utf16"

	"github.com/go-krb5/x/internal/saferio"
)

// Reader reads simple byte stream data into a Go representations.
type Reader struct {
	r *bufio.Reader // source of the data.
}

// NewReader creates a new instance of a simple Reader.
func NewReader(r io.Reader) *Reader {
	reader := new(Reader)
	reader.r = bufio.NewReader(r)

	return reader
}

// Read implements [io.Reader].
func (r *Reader) Read(p []byte) (n int, err error) {
	return r.r.Read(p)
}

// Uint8 reads an unsigned 8-bit integer.
func (r *Reader) Uint8() (uint8, error) {
	b, err := r.r.ReadByte()
	if err != nil {
		return 0, err
	}

	return b, nil
}

// Uint16 reads a little endian unsigned 16-bit integer.
func (r *Reader) Uint16() (uint16, error) {
	b, err := r.ReadBytes(SizeUint16)
	if err != nil {
		return uint16(0), err
	}

	return binary.LittleEndian.Uint16(b), nil
}

// Uint32 reads a little endian unsigned 32-bit integer.
func (r *Reader) Uint32() (uint32, error) {
	b, err := r.ReadBytes(SizeUint32)
	if err != nil {
		return uint32(0), err
	}

	return binary.LittleEndian.Uint32(b), nil
}

// Uint64 reads a little endian unsigned 64-bit integer.
func (r *Reader) Uint64() (uint64, error) {
	b, err := r.ReadBytes(SizeUint64)
	if err != nil {
		return uint64(0), err
	}

	return binary.LittleEndian.Uint64(b), nil
}

// FileTime reads a FILETIME structure.
func (r *Reader) FileTime() (f FileTime, err error) {
	f.LowDateTime, err = r.Uint32()
	if err != nil {
		return
	}

	f.HighDateTime, err = r.Uint32()
	if err != nil {
		return
	}

	return
}

// UTF16String returns a string that is UTF16 encoded in a byte slice. n is the number of bytes representing the string.
func (r *Reader) UTF16String(n int) (str string, err error) {
	b, err := r.ReadBytes(n - n%SizeUint16)
	if err != nil {
		return
	}
	// Length divided by 2 as each code unit is 16bits = 2bytes.
	u := make([]uint16, len(b)/SizeUint16)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*SizeUint16:])
	}

	str = string(utf16.Decode(u))

	return
}

// ReadBytes returns a number of bytes from the byte stream. The allocation grows as the bytes are read, so a large n
// from untrusted data allocates at most 10 MiB before the stream has to hold that much.
//
// ASVS v5.0.0-1.4.1 (L2 / FULL): a length can't be negative, and at most 10 MiB are allocated before data arrives.
func (r *Reader) ReadBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("error reading bytes from stream: invalid length %d", n)
	}

	b, err := saferio.ReadData(r.r, uint64(n))
	if err != nil {
		return nil, fmt.Errorf("error reading bytes from stream: %v", err)
	}

	return b, nil
}
