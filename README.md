<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

[![Go Reference](https://pkg.go.dev/badge/github.com/go-krb5/x.svg)](https://pkg.go.dev/github.com/go-krb5/x)

# github.com/go-krb5/x

Low level library which copies several elements from [encoding/asn1].

This repository contains supporting forks of various packages to facilitate github.com/go-krb5/krb5 operations.

See [Interoperability](docs/interop/README.md) for what it has been tested with, and for the settings that some peers need.

## Specifications

The [specification ledger](LEDGER.md) has each section of the specifications that the packages are written against, and each requirement of
OWASP ASVS 5.0.0. It says how each is met, where in the code that is, and what is missing.

By default the library does what the specifications require and recommend. Where it doesn't, the reason is in the ledger and beside the code.
