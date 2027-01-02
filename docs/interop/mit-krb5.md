<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# MIT krb5

[MIT krb5](https://web.mit.edu/kerberos/) is the reference implementation of Kerberos.

Where MIT krb5 departs from the RFCs, this page says **spec violation** and links to the section. Where it only departs from what they
recommend, it says so. Everything else is allowed.

## Version 1.22.3

Tested with `encoding/asn1`, against the encodings that the ASN.1 tests of MIT krb5 expect. Tickets, authenticators, and the requests and
replies of RFC 4120 are decoded to the values in those tests, and encoded again without any difference. MIT krb5 itself didn't run. What this
page says about AES and DNS is from its source code.

Sequences of a `KerberosString` need two options, as the standard library of Go encodes neither:

```go
b, err := asn1.MarshalWithParams(request, "application,explicit,tag:10",
	asn1.WithMarshalSliceAllowStrings(true),
	asn1.WithMarshalSlicePreserveTypes(true),
)
```

A `KerberosString` with other characters than those of ASCII is an error by default. For peers that accept UTF-8 in one, add
`asn1.WithMarshalGeneralStringOctets(true)`. **This is risky:** others may refuse it or read it as another character set, and it violates
ASN.1. Implementations may do so anyway: [RFC 4120 Section 5.2.1](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.1).

### Things to know

#### Spec violations

- **Use a signed type for the `kvno`,** at least an `int64`, and convert it with `uint32(kvno)`. MIT krb5 encodes one above 2147483647 as a
  negative number. Its source says that Windows does the same, and that such numbers are those of read-only domain controllers.

  **Spec violation:** the type is `UInt32`: [RFC 4120 Section 5.2.9](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.9).
- **AES needs one block of input.** MIT krb5 returns `KRB5_BAD_MSIZE` for less. This never happens in Kerberos, as there is always a
  confounder. Use `aescts.WithRejectShortInput` for the same.

  **Spec violation:** such input is padded to one block: [RFC 3962 Section 5](https://datatracker.ietf.org/doc/html/rfc3962#section-5).

#### Allowed, but good to know

- **The weight of SRV records isn't used,** so clients of MIT krb5 don't share the load between KDCs as those that use `dns` do. Only the
  priority counts.

  **Against a recommendation:** records with a larger weight should be selected more often: [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782).
