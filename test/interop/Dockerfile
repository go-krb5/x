# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# The archive as it was at this time, as the mirrors only keep the latest version of a package.
ARG DEBIAN_SNAPSHOT=20261226T000000Z
ARG OPENSSL_VERSION=3.5.10-1~deb13u1
ARG SAMBA_VERSION=2:4.22.11+dfsg-0+deb13u3

ARG KRB5_VERSION=1.22.3
ARG KRB5_SHA256=fe90af8441ad9fa9b064b8e53077cefb782a96f8a68276b031dc54af1789ff0b

RUN sed -i -E \
      -e "s|^URIs: http://deb.debian.org/(debian(-security)?)$|URIs: http://snapshot.debian.org/archive/\\1/${DEBIAN_SNAPSHOT}|" \
      -e '/^Suites:/a Check-Valid-Until: no' \
      /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl "openssl=${OPENSSL_VERSION}" python3 "python3-samba=${SAMBA_VERSION}" \
 && rm -rf /var/lib/apt/lists/*

# Only the reference encodings of the MIT krb5 ASN.1 tests are used, so nothing is built.
RUN mkdir -p /opt/krb5 \
 && curl -fsSL -o /tmp/krb5.tar.gz "https://kerberos.org/dist/krb5/${KRB5_VERSION%.*}/krb5-${KRB5_VERSION}.tar.gz" \
 && echo "$KRB5_SHA256  /tmp/krb5.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/krb5.tar.gz -C /opt/krb5 --strip-components=4 "krb5-${KRB5_VERSION}/src/tests/asn.1/reference_encode.out" \
 && rm /tmp/krb5.tar.gz

ENV KRB5_VERSION=${KRB5_VERSION} KRB5_REFERENCE=/opt/krb5/reference_encode.out

COPY generate.py verify.py /src/

ENTRYPOINT ["python3", "/src/generate.py", "/out"]
