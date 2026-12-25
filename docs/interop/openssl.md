<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# OpenSSL

[OpenSSL](https://www.openssl.org) is a library for cryptography. It has ciphertext stealing for AES, and can generate DER.

Where OpenSSL departs from the specifications, this page says **spec violation** and links to the section. Nothing was found, so everything
here is allowed.

## Version 3.5.10

Tested with `aescts` and `encoding/asn1`. AES with 128 and 256 bits gives the same ciphertext for every length from 16 to 81 octets, and for
1024 and 1031. Integers, strings, times, object identifiers and tagged values have the same DER.

The mode that Kerberos uses is `CS3`. OpenSSL uses `CS1` by default, whose ciphertext has the last blocks in another order:

```c
EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-CBC-CTS", NULL);
OSSL_PARAM params[] = {
	OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_CTS_MODE, OSSL_CIPHER_CTS_MODE_CS3, 0),
	OSSL_PARAM_construct_end(),
};

EVP_EncryptInit_ex2(ctx, cipher, key, iv, params);
```

### Things to know

#### Allowed, but good to know

- **AES needs one block of input.** OpenSSL returns an error for less, where this library pads it as [RFC 3962 Section 5](https://datatracker.ietf.org/doc/html/rfc3962#section-5) says. OpenSSL doesn't
  claim to implement that RFC. Use `aescts.WithRejectShortInput` for the same.
- **All input has to be in one call** of `EVP_EncryptUpdate`, as it is with `aescts.Encrypt`.
