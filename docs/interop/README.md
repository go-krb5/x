<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Interoperability

What this library has been tried with, and what to know when you use it with each. Every page has a section for each version that was
tested. The pages mark each **spec violation**, with a link to the section of the specification. Other versions may differ.

| Implementation          | Versions         | Packages                                         | Result                                                            |
| ----------------------- | ---------------- | ------------------------------------------------ | ----------------------------------------------------------------- |
| [Samba](samba.md)       | 4.22.11 (Debian) | `rpc/ndr`, `rpc/mstypes`, `internal/xpress`      | Works in both directions, except for two rare claims compressions |
| [MIT krb5](mit-krb5.md) | 1.22.3           | `encoding/asn1`                                  | Works, with a signed type for the `kvno`                          |
| [OpenSSL](openssl.md)   | 3.5.10           | `aescts`, `encoding/asn1`                        | Works                                                             |

What each of them produces for fixed values is in the `testdata` of the packages. The tests decode it, compare it with the values, and
encode those again to see that every octet is the same. With Samba, a test also has it decode what this library encodes. The encodings of
MIT krb5 are those that its own tests expect. No KDC was involved.

Examples in the specifications are used in the same way: MS-PAC 3.1, MS-XCA 3, RFC 8009 Appendix A, and the zone of RFC 2782.

## Settings

By default the library does as the specifications say, including what they only recommend. These are for a peer that doesn't:

| Setting                                                | Use it when                                                        | Warning                                                     |
| ------------------------------------------------------ | ------------------------------------------------------------------ | ----------------------------------------------------------- |
| `ndr.Decoder.SkipConsistencyChecks`                    | A PAC has counts that don't match its arrays                       | **Don't trust the counts,** use the length of the slice     |
| `mstypes.WithClaimsSetSkipConsistencyChecks`           | Claims have the wrong size or counts, or no values                 | **Don't trust the counts,** use the length of the slice     |
| `ndr.Decoder.CommonStringLength`, and of the `Encoder` | A peer encodes arrays of strings as C706 does, and not as MS-RPCE  | Nothing in the stream says which it is                      |
| `aescts.WithRejectShortInput`                          | Input of less than one block has to be an error, as in [MIT krb5](mit-krb5.md) and [OpenSSL](openssl.md) | Without it, the length of such input is lost |

None of the implementations above need any of them. The size of compressed claims is always checked, as decompression needs it.

## Spec issues found

On the side of this library, all fixed after v0.4.1:

| Issue                                                                            | Specification                                      | Level  | Found with           |
| -------------------------------------------------------------------------------- | -------------------------------------------------- | ------ | -------------------- |
| Strings had their length as the maximum count, and not `MaximumLength`           | [MS-DTYP Section 2.3.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/94a16bb6-c610-4cb9-8db6-26f15f560061)                                             | IDL    | Samba, which refuses it |
| A SID that isn't there was encoded as one of revision 0, and not as NULL         | [MS-PAC Section 2.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/69e86ccc-85e3-41b9-b514-7d969cd0ed73)                                            | MUST   | Samba                |
| Counts weren't compared with their arrays                                        | [MS-RPCE Section 3.1.1.5.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/660da71c-c6cc-4c87-baab-a08bee62e052)                                           | SHOULD | Samba, which refuses it |
| Claims without values, and claims sets without arrays, were accepted             | [MS-ADTS Section 2.2.18.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/252d7e10-eaf8-44e9-8b8d-205b384f5782), [MS-ADTS Section 2.2.18.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cde2d512-3a15-43f7-94fc-cfac5588adaf), [MS-RPCE Section 3.1.1.5.3.2.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/700bb0b8-36ad-43fa-ac4c-7d7afa0dc9c6)                            | MUST and SHOULD | The specification |
| The size of claims that aren't compressed wasn't checked                         | [MS-ADTS Section 3.1.1.11.2.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/b9d66002-f1fa-4d7b-be53-56bcf816aa78)                                           | -      | Samba, which refuses it |
| Claims in an unknown format were decoded as if not compressed, and two formats weren't supported | [MS-ADTS Section 2.2.18.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4a0a453d-e42a-4251-869d-922342a343cf)                              | -      | The specification    |
| Primitive types on their own had a private header                                | [MS-RPCE Section 2.2.6.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/82568d30-8cf8-40b7-b0f6-58a59c76d3e5)                                            | MUST   | The specification    |
| Strings of an array shared one maximum count                                     | [MS-RPCE Section 2.2.4.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/3107bd1b-1b51-41df-ab5b-daa4951300bc)                                            | MUST   | The specification    |
| Times in another zone were encoded with an offset                                | [RFC 4120 Section 5.2.3](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.3), X.690 Section 11.7.1                       | MUST   | The specification    |
| Large arcs of an object identifier weren't decoded                               | X.690 Section 8.19                                 | -      | OpenSSL              |
| Input of less than one block was refused                                         | [RFC 3962 Section 5](https://datatracker.ietf.org/doc/html/rfc3962#section-5)                                              | -      | The specification    |
| SRV records of weight 0 were never selected before others                        | [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782)                                              | SHOULD | The specification    |

Two were bugs that no specification is about: decoding into a field of a named type panicked, and `FileTime.Unix` rounded up before 1970.

On the side of others:

| Implementation          | Issue                                                                | Specification | Level  |
| ----------------------- | -------------------------------------------------------------------- | ------------- | ------ |
| [MIT krb5](mit-krb5.md) | A `kvno` above 2147483647 is encoded as a negative number            | [RFC 4120 Section 5.2.9](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.9)        | Type   |
| [MIT krb5](mit-krb5.md) | Input of less than one block is refused                              | [RFC 3962 Section 5](https://datatracker.ietf.org/doc/html/rfc3962#section-5)         | -      |
| [MIT krb5](mit-krb5.md) | The weight of SRV records isn't used                                 | [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782)         | SHOULD |
| [Samba](samba.md)       | Claims without values, and claims sets without arrays, are accepted  | [MS-RPCE Section 3.1.1.5.3.2.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/700bb0b8-36ad-43fa-ac4c-7d7afa0dc9c6), [MS-ADTS Section 2.2.18.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cde2d512-3a15-43f7-94fc-cfac5588adaf) | SHOULD and MUST |

## Try it yourself

You need Go and Docker, and for the last two commands also `xxd` and `openssl`. The container has everything else, and [`test/interop`](../../test/interop) has what is in it.

Generate the fixtures again. Without a new version of a peer, `git status` shows no change afterwards:

```shell
test/interop/generate.sh
```

Test this library with the fixtures of every peer:

```shell
go test ./aescts ./encoding/asn1 ./internal/xpress ./rpc/mstypes
```

Then have Samba decode what this library encodes:

```shell
INTEROP=1 go test ./rpc/mstypes -run TestSambaDecodesOurEncoding -v
```

To see what Samba makes of a PAC buffer that you have, put it into a file and run this. The type can also be `device_info`,
`claims_set` or `claims_set_metadata`. The answer has Samba's own encoding of what it decoded, or the error:

```shell
printf '{"mine": {"type": "logon_info", "data": "%s"}}' "$(xxd -p buffer.bin | tr -d '\n')" |
  docker run --rm -i --entrypoint python3 go-krb5-x-interop /src/verify.py
```

A PAC names the user and their groups, so take care where you copy one to. For the DER of a Kerberos message, OpenSSL shows what is in it:

```shell
openssl asn1parse -inform DER -in message.der
```

## Not tried yet

- **Active Directory.** The `krb5` module has tests with PACs that it issued, and these pass with this version of the library.
- **Arrays of strings** with any peer, as none of the types above has one. A stub generated by MIDL on Windows would show whether the layout
  is right.
- **LZNT1** with anything but the example of MS-XCA. Windows can compress with `RtlCompressBuffer`.
- **Big endian NDR** with any peer.
- **Heimdal,** and a real DNS server. The tests serve the zone of RFC 2782 themselves.
