// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package aescts

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

// Option changes how Encrypt treats its input.
type Option func(o *options)

type options struct {
	rejectShortInput bool
}

// WithRejectShortInput makes Encrypt return an error for a plaintext of less than one block, as MIT krb5 and OpenSSL do.
// By default it is padded with zeros to one block, as RFC 3962 Section 5 specifies.
//
// Warning: the length of a plaintext that was padded is lost, and Decrypt returns the whole block. The encryption types
// of RFC 3962 and RFC 8009 are not affected, as their plaintext starts with a confounder of one block. Use this option
// for any other plaintext whose length is not known to be sufficient.
func WithRejectShortInput(value bool) Option {
	return func(o *options) {
		o.rejectShortInput = value
	}
}

// Encrypt the message with the key and the initial vector. A plaintext of less than one block is padded to one block;
// see WithRejectShortInput.
// Returns: next iv, ciphertext bytes, error.
//
// RFC3962 §3 (INFO / FULL): a key of 16 or 32 octets is used as it is, with no weak keys to refuse. One of 24 octets,
// which RFC 3962 doesn't have, is accepted too and selects AES-192.
// RFC8009 §2 (INFO / FULL): a key of 16 or 32 octets is used as it is.
// RFC8009 §5 (INFO / FULL): the encryption is AES in CBC mode with ciphertext stealing. The confounder, the HMAC and
// the keys are for the caller.
// ASVS v5.0.0-11.2.1 (L2 / FULL): AES and CBC are those of the Go standard library. Only the ciphertext stealing is of
// this package, and it is tested with the vectors of RFC 3962 and RFC 8009.
// ASVS v5.0.0-11.2.3 (L2 / FULL): the shortest key of AES has 128 bits.
// ASVS v5.0.0-11.2.4 (L3 / PARTIAL): crypto/aes only takes constant time on processors with instructions for AES.
// ASVS v5.0.0-11.3.1 (L1 / FULL): the mode is CBC and not ECB, and there is no PKCS#1 v1.5 padding.
// ASVS v5.0.0-11.3.2 (L1 / NONE): CBC is a legacy mode in ASVS. RFC 3962 and RFC 8009 fix it, and Kerberos has no
// encryption type with AES-GCM.
// ASVS v5.0.0-11.3.3 (L2 / SCOPE): the ciphertext isn't protected from modification. Use the HMAC of the encryption
// type with it.
// ASVS v5.0.0-11.3.4 (L3 / SCOPE): the initial vector is used as it is given. Kerberos has one of zeros, so start each
// plaintext with a random confounder.
// ASVS v5.0.0-11.3.5 (L3 / SCOPE): there is no MAC here. RFC 8009 has it over the ciphertext as ASVS wants, and RFC
// 3962 over the plaintext.
func Encrypt(key, iv, plaintext []byte, opts ...Option) ([]byte, []byte, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	l := len(plaintext)

	if len(iv) != aes.BlockSize {
		return []byte{}, []byte{}, fmt.Errorf("iv length %d does not equal the block size %d", len(iv), aes.BlockSize)
	}

	if l < aes.BlockSize {
		if !o.rejectShortInput {
			// RFC 3962 Section 5: input smaller than one block is padded at the end to one block.
			// RFC3962 §5 (MAY / FULL): input shorter than a block is padded with zeros, unless WithRejectShortInput is
			// used.
			plaintext = append(append(make([]byte, 0, aes.BlockSize), plaintext...), make([]byte, aes.BlockSize-l)...)

			return Encrypt(key, iv, plaintext)
		}

		return []byte{}, []byte{}, fmt.Errorf("plaintext is not large enough. It is less than one block size. Blocksize:%v; Plaintext:%v", aes.BlockSize, l)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error creating cipher: %v", err)
	}

	mode := cipher.NewCBCEncrypter(block, iv)

	// ASVS v5.0.0-11.7.2 (L3 / NONE): this copy of the plaintext is overwritten with the ciphertext, but the key
	// schedule isn't cleared after use.
	m := make([]byte, len(plaintext))
	copy(m, plaintext)

	/*For consistency, ciphertext stealing is always used for the last two
	blocks of the data to be encrypted, as in [RC5].  If the data length
	is a multiple of the block size, this is equivalent to plain CBC mode
	with the last two ciphertext blocks swapped.*/
	/*The initial vector carried out from one encryption for use in a
	subsequent encryption is the next-to-last block of the encryption
	output; this is the encrypted form of the last plaintext block.*/
	// RFC3962 §A (INFO / FULL): one block is encrypted with plain CBC, as there is no block to steal from.
	if l == aes.BlockSize {
		mode.CryptBlocks(m, m)
		// The next iv must not share its backing array with the returned ciphertext.
		return append([]byte{}, m...), m, nil
	}

	// RFC3962 §5 (INFO / FULL): the last two blocks are swapped even if the data ends with a whole block.
	if l%aes.BlockSize == 0 {
		mode.CryptBlocks(m, m)
		iv = m[len(m)-aes.BlockSize:]
		rb, _ := swapLastTwoBlocks(m, aes.BlockSize)

		return iv, rb, nil
	}

	m, _ = zeroPad(m, aes.BlockSize)

	rb, pb, lb, err := tailBlocks(m, aes.BlockSize)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error tailing blocks: %v", err)
	}

	var ct []byte

	if rb != nil {
		// Encrpt all but the lats 2 blocks and update the rolling iv.
		mode.CryptBlocks(rb, rb)
		iv = rb[len(rb)-aes.BlockSize:]
		mode = cipher.NewCBCEncrypter(block, iv)

		ct = append(ct, rb...)
	}

	mode.CryptBlocks(pb, pb)
	mode = cipher.NewCBCEncrypter(block, pb)
	mode.CryptBlocks(lb, lb)
	// Cipher Text Stealing (CTS) - Ref: https://en.wikipedia.org/wiki/Ciphertext_stealing#CBC_ciphertext_stealing
	// Swap the last two cipher blocks
	// Truncate the ciphertext to the length of the original plaintext.
	ct = append(ct, lb...)
	ct = append(ct, pb...)

	// RFC3962 §5 (INFO / FULL): the initial vector to carry over is the next-to-last block of the output.
	return lb, ct[:l], nil
}

// Decrypt the ciphertext with the key and the initial vector.
//
// RFC3962 §5 (INFO / PARTIAL): the initial vector to carry over isn't returned, so the caller has to take it from the
// ciphertext.
// RFC8009 §5 (INFO / PARTIAL): the next cipher state isn't returned. The HMAC has to be verified by the caller before
// this is called.
// ASVS v5.0.0-11.2.5 (L3 / FULL): nothing in the plaintext is checked, so no error can serve as a padding oracle.
// Errors are only for the lengths and the key.
func Decrypt(key, iv, ciphertext []byte) ([]byte, error) {
	// Copy the cipher text as golang slices even when passed by value to this method can result in the backing arrays of the calling code value being updated.
	ct := make([]byte, len(ciphertext))
	copy(ct, ciphertext)

	if len(ct) < aes.BlockSize {
		return []byte{}, fmt.Errorf("ciphertext is not large enough. It is less that one block size. Blocksize:%v; Ciphertext:%v", aes.BlockSize, len(ct))
	}

	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("iv length %d does not equal the block size %d", len(iv), aes.BlockSize)
	}
	// Configure the CBC.
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error creating cipher: %v", err)
	}

	var mode cipher.BlockMode

	// If ciphertext is multiple of blocksize we just need to swap back the last two blocks and then do CBC
	// If the ciphertext is just one block we can't swap so we just decrypt.
	if len(ct)%aes.BlockSize == 0 {
		if len(ct) > aes.BlockSize {
			ct, _ = swapLastTwoBlocks(ct, aes.BlockSize)
		}

		mode = cipher.NewCBCDecrypter(block, iv)
		message := make([]byte, len(ct))
		mode.CryptBlocks(message, ct)

		return message[:len(ct)], nil
	}

	// Cipher Text Stealing (CTS) using CBC interface. Ref: https://en.wikipedia.org/wiki/Ciphertext_stealing#CBC_ciphertext_stealing
	// Get ciphertext of the 2nd to last (penultimate) block (cpb), the last block (clb) and the rest (crb).
	crb, cpb, clb, _ := tailBlocks(ct, aes.BlockSize)
	v := make([]byte, len(iv))
	copy(v, iv)

	var message []byte

	if crb != nil {
		// If there is more than just the last and the penultimate block we decrypt it and the last bloc of this becomes the iv for later.
		rb := make([]byte, len(crb))
		mode = cipher.NewCBCDecrypter(block, v)
		v = crb[len(crb)-aes.BlockSize:]
		mode.CryptBlocks(rb, crb)
		message = append(message, rb...)
	}

	// We need to modify the cipher text
	// Decrypt the 2nd to last (penultimate) block with the raw block cipher. Its tail is the plaintext XOR'd with the
	// stolen ciphertext bytes, so no iv is applied here.
	pb := make([]byte, aes.BlockSize)
	block.Decrypt(pb, cpb)
	// number of byte needed to pad.
	npb := aes.BlockSize - len(ct)%aes.BlockSize
	// pad last block using the number of bytes needed from the tail of the plaintext 2nd to last (penultimate) block.
	clb = append(clb, pb[len(pb)-npb:]...)

	// Now decrypt the last block in the penultimate position (iv will be from the crb, if the is no crb it's zeros)
	// iv for the penultimate block decrypted in the last position becomes the modified last block.
	lb := make([]byte, aes.BlockSize)
	mode = cipher.NewCBCDecrypter(block, v)
	v = clb
	mode.CryptBlocks(lb, clb)
	message = append(message, lb...)

	// Now decrypt the penultimate block in the last position (iv will be from the modified last block).
	mode = cipher.NewCBCDecrypter(block, v)
	mode.CryptBlocks(cpb, cpb)
	message = append(message, cpb...)

	// Truncate to the size of the original cipher text.
	return message[:len(ct)], nil
}

func tailBlocks(b []byte, c int) ([]byte, []byte, []byte, error) {
	if len(b) <= c {
		return []byte{}, []byte{}, []byte{}, errors.New("bytes slice is not larger than one block so cannot tail")
	}
	// Get size of last block.
	var lbs int
	if l := len(b) % aes.BlockSize; l == 0 {
		lbs = aes.BlockSize
	} else {
		lbs = l
	}
	// Get last block.
	lb := b[len(b)-lbs:]
	// Get 2nd to last (penultimate) block.
	pb := b[len(b)-lbs-c : len(b)-lbs]
	if len(b) > 2*c {
		rb := b[:len(b)-lbs-c]
		return rb, pb, lb, nil
	}

	return nil, pb, lb, nil
}

func swapLastTwoBlocks(b []byte, c int) ([]byte, error) {
	rb, pb, lb, err := tailBlocks(b, c)
	if err != nil {
		return nil, err
	}

	var out []byte
	if rb != nil {
		out = append(out, rb...)
	}

	out = append(out, lb...)
	out = append(out, pb...)

	return out, nil
}

func zeroPad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when padding")
	}

	if len(b) == 0 {
		return nil, errors.New("data not valid to pad: Zero size")
	}

	if l := len(b) % m; l != 0 {
		n := m - l
		z := make([]byte, n)
		b = append(b, z...)
	}

	return b, nil
}
