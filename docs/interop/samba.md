<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Samba

[Samba](https://www.samba.org) implements the protocols of Active Directory. Its Python bindings encode and decode the structures of a PAC.

Where Samba departs from the specifications, this page says **spec violation** and links to the section. Where it only departs from what they
recommend, it says so. Everything else is allowed.

## Version 4.22.11

Tested with `rpc/ndr`, `rpc/mstypes` and `internal/xpress`, with the package of Debian 13. Claims, the logon and device information of a
PAC, SIDs and file times work. What Samba encodes is decoded to the same values and encoded again without any difference, and Samba decodes
what this library encodes. It also decodes the example of [MS-PAC Section 3.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/7d4f403e-cc0a-455f-8eeb-f38326a903a9). No setting is needed.

```go
var claims mstypes.ClaimsSetMetadata

if err := ndr.NewDecoder(bytes.NewReader(buffer)).Decode(&claims); err != nil {
	return err
}

set, err := claims.ClaimsSet() // This decompresses it if necessary.
```

### Things to know

#### Spec violations

- **A claims set can be empty.** Samba accepts one without any arrays, and claims without any values. This library refuses both, unless you use
  `mstypes.WithClaimsSetSkipConsistencyChecks`.

  **Spec violation:** there has to be at least one array: [MS-ADTS Section 2.2.18.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cde2d512-3a15-43f7-94fc-cfac5588adaf).

  **Against a recommendation:** a count that is not in its range should be refused: [MS-RPCE Section 3.1.1.5.3.2.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/700bb0b8-36ad-43fa-ac4c-7d7afa0dc9c6). That of the values starts at 1: [MS-ADTS Section 2.2.18.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/252d7e10-eaf8-44e9-8b8d-205b384f5782).

#### Allowed, but good to know

- **Counts have to be right.** Samba answers `Bad Array Size` if a count isn't that of its array. This library refuses to encode such a
  structure. An `RPCUnicodeString` with only a `Value` is one, so use `mstypes.NewRPCUnicodeString`.
- **`MaximumLength` can be more than `Length`.** That is so for the server and domain names of the logon information, by 2.
  [MS-DTYP Section 2.3.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/94a16bb6-c610-4cb9-8db6-26f15f560061) allows it. Before the fixes after v0.4.1, encoding such a string again gave a PAC that Samba refuses.
- **Claims can't be compressed with LZNT1 or plain LZ77.** Samba answers `Compression Error`, and reads only those that aren't compressed or use
  XPRESS Huffman. [MS-ADTS Section 2.2.18.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4a0a453d-e42a-4251-869d-922342a343cf) has all four. This library reads all of them.
- **`nttime2unix` isn't `FileTime.Unix`.** It rounds to the nearest second and returns 0 for times before 1970, where this library rounds down.
  No specification says how.
