#!/bin/sh

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

# Regenerates the interoperability fixtures with Samba, OpenSSL and MIT krb5 in a container.
set -eu

dir=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

docker build -q -t go-krb5-x-interop "$dir" >/dev/null
docker run --rm --user "$(id -u):$(id -g)" -v "$out:/out" go-krb5-x-interop

for f in "$out"/*/*.json; do
	name=${f#"$out"/}
	case "${name%%/*}" in
	aescts) dest=aescts ;;
	asn1) dest=encoding/asn1 ;;
	mstypes) dest=rpc/mstypes ;;
	xpress) dest=internal/xpress ;;
	*) echo "unexpected fixture $name" >&2; exit 1 ;;
	esac
	mkdir -p "$dir/../../$dest/testdata"
	cp "$f" "$dir/../../$dest/testdata/"
done
