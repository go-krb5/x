// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package xpress

import (
	"encoding/binary"
	"fmt"
)

// DecompressLZ77 decompresses Plain LZ77 compressed data (compression format 3, COMPRESSION_FORMAT_XPRESS) as specified
// in [MS-XCA] section 2.4.4. The size parameter is the exact expected size of the decompressed data and is the only
// value used to size the output buffer. An error wrapping ErrCorrupt is returned if the data is truncated, if a match
// refers to data before the start of the output, or if the data does not decompress to exactly size bytes.
//
// MS-XCA §2.4.4 (INFO / FULL): flags, literals and matches are read in order, with the length of a match in up to four
// parts.
// ASVS v5.0.0-5.2.3 (L2 / FULL): the output is never larger than the size which the caller gives.
//
// [MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/a8b7cb0a-92a6-4187-a23b-5e14273b96f8
func DecompressLZ77(in []byte, size int) ([]byte, error) {
	if size < 0 {
		return nil, ErrInvalidSize
	}

	d := &lz77Decoder{decoder: decoder{in: in, out: make([]byte, size)}}

	if err := d.decode(); err != nil {
		return nil, err
	}

	if d.outPos != size {
		return nil, d.errTruncated()
	}

	return d.out, nil
}

type lz77Decoder struct {
	decoder

	// half is the position of a byte whose high 4 bits are the next length, or zero. A length is never at position zero.
	half int
}

func (d *lz77Decoder) decode() error {
	for {
		if d.pos == len(d.in) {
			return nil
		}

		flags, err := d.read32()
		if err != nil {
			return err
		}

		for bit := 31; bit >= 0; bit-- {
			if flags&(1<<bit) != 0 {
				// The unused flags of the last group are set, so the end of the input is the end of the data.
				if d.pos == len(d.in) {
					return nil
				}

				err = d.match()
			} else {
				err = d.literal()
			}

			if err != nil {
				return err
			}
		}
	}
}

func (d *decoder) literal() error {
	b, err := d.read8()
	if err != nil {
		return err
	}

	if d.outPos == len(d.out) {
		return fmt.Errorf("%w: more than %d bytes of output", ErrCorrupt, len(d.out))
	}

	d.out[d.outPos] = b
	d.outPos++

	return nil
}

func (d *lz77Decoder) match() error {
	v, err := d.read16()
	if err != nil {
		return err
	}

	length := uint64(v & 7)
	if length == 7 {
		if length, err = d.longLength(); err != nil {
			return err
		}
	}

	return d.copyMatch(int(v>>3)+1, length+minMatchLength)
}

func (d *lz77Decoder) longLength() (uint64, error) {
	var nibble byte

	if d.half == 0 {
		d.half = d.pos

		b, err := d.read8()
		if err != nil {
			return 0, err
		}

		nibble = b & 0xF
	} else {
		nibble = d.in[d.half] >> 4
		d.half = 0
	}

	if nibble != 15 {
		return uint64(nibble) + 7, nil
	}

	b, err := d.read8()
	if err != nil {
		return 0, err
	}

	if b != 255 {
		return uint64(b) + 15 + 7, nil
	}

	v, err := d.read16()
	if err != nil {
		return 0, err
	}

	if v == 0 {
		if v, err = d.read32(); err != nil {
			return 0, err
		}
	}

	if v < 15+7 {
		return 0, fmt.Errorf("%w: invalid extended match length %d", ErrCorrupt, v)
	}

	return uint64(v), nil
}

// DecompressLZNT1 decompresses LZNT1 compressed data (compression format 2, COMPRESSION_FORMAT_LZNT1) as specified in
// [MS-XCA] section 2.5. The size parameter has the same meaning as for DecompressLZ77, as do the errors.
//
// MS-XCA §2.5.1.1 (INFO / FULL): the buffer is a sequence of chunks, and the end marker is optional.
// MS-XCA §2.5.4 (INFO / FULL): the chunks are decompressed in order until the end of the buffer.
// ASVS v5.0.0-5.2.3 (L2 / FULL): the output is never larger than the size which the caller gives.
//
// [MS-XCA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/a8b7cb0a-92a6-4187-a23b-5e14273b96f8
func DecompressLZNT1(in []byte, size int) ([]byte, error) {
	if size < 0 {
		return nil, ErrInvalidSize
	}

	d := &decoder{in: in, out: make([]byte, size)}

	for d.pos < len(d.in) {
		header, err := d.read16()
		if err != nil {
			return nil, err
		}

		// [MS-XCA] section 2.5.1.2: a header of zero is the end of the buffer, and need not be there.
		if header == 0 {
			break
		}

		// MS-XCA §2.5.1.2 (MUST / FULL): a chunk with another signature is refused.
		if header>>12&7 != lznt1Signature {
			return nil, fmt.Errorf("%w: invalid chunk signature %d", ErrCorrupt, header>>12&7)
		}

		end := d.pos + int(header&0xFFF) + 1
		// MS-XCA §2.5.1.2 (MUST / FULL): the size of a chunk comes from its header and has to be within the input.
		if end > len(d.in) {
			return nil, d.errTruncated()
		}

		if err = d.chunk(end, header>>15 == 1); err != nil {
			return nil, err
		}
	}

	if d.outPos != size {
		return nil, d.errTruncated()
	}

	return d.out, nil
}

// MS-XCA §2.5.1.3 (INFO / FULL): each flag octet is for the next eight elements, with the lowest bit first.
// MS-XCA §2.5.1.4 (MUST / FULL): an element is a literal or a compressed word, as its flag says.
func (d *decoder) chunk(end int, compressed bool) error {
	start := d.outPos

	for d.pos < end {
		var flags byte

		if compressed {
			flags = d.in[d.pos]
			d.pos++
		}

		for bit := 0; bit < 8 && d.pos < end; bit++ {
			if flags&(1<<bit) == 0 {
				if err := d.literal(); err != nil {
					return err
				}
			} else {
				if end-d.pos < 2 {
					return d.errTruncated()
				}

				if err := d.compressedWord(d.outPos - start); err != nil {
					return err
				}
			}

			if d.outPos-start > lznt1ChunkSize {
				return fmt.Errorf("%w: chunk of more than %d bytes", ErrCorrupt, lznt1ChunkSize)
			}
		}
	}

	return nil
}

// compressedWord copies a match after n bytes of a chunk, as in [MS-XCA] section 2.5.1.4.
//
// MS-XCA §2.5.1.4 (INFO / FULL): the bits for the displacement grow with the position within the chunk.
func (d *decoder) compressedWord(n int) error {
	v := binary.LittleEndian.Uint16(d.in[d.pos:])
	d.pos += 2

	displacementBits := 4
	for displacementBits < 12 && 1<<displacementBits < n {
		displacementBits++
	}

	lengthBits := 16 - displacementBits
	displacement := int(v>>lengthBits) + 1

	if displacement > n {
		return fmt.Errorf("%w: match offset %d before start of the chunk (position %d)", ErrCorrupt, displacement, n)
	}

	return d.copyMatch(displacement, uint64(v&(1<<lengthBits-1))+minMatchLength)
}
