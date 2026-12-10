# Version-pinned ProVerif 2.05 container for DualBraid v1.1 symbolic verification (IMP-001 / DEC-011 / DEC-012).
# Build: docker build --file proofs/Dockerfile --tag dualbraid-proverif:2.05 proofs
# Verify: docker run --rm dualbraid-proverif:2.05 proverif -help

FROM debian:bookworm-slim AS builder

ARG PROVERIF_VERSION=2.05
ARG PROVERIF_URL=https://proverif.inria.fr/proverif2.05.tar.gz
ARG PROVERIF_SHA256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        ca-certificates \
        curl \
        gcc \
        libc6-dev \
        ocaml-findlib \
        ocaml-nox \
    && rm --recursive --force /var/lib/apt/lists/*

WORKDIR /tmp/proverif-build

RUN curl --fail --show-error --location --output proverif.tar.gz "${PROVERIF_URL}" \
    && echo "${PROVERIF_SHA256}  proverif.tar.gz" | sha256sum --check --strict \
    && tar --extract --gzip --file=proverif.tar.gz \
    && cd "proverif${PROVERIF_VERSION}" \
    && ./build -nointeract \
    && install --mode=0755 proverif /usr/local/bin/proverif \
    && install --mode=0755 proveriftotex /usr/local/bin/proveriftotex

FROM debian:bookworm-slim AS runtime

RUN groupadd --gid 10001 proverif \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home proverif

COPY --from=builder /usr/local/bin/proverif /usr/local/bin/proverif
COPY --from=builder /usr/local/bin/proveriftotex /usr/local/bin/proveriftotex

WORKDIR /work
USER proverif:proverif

ENTRYPOINT []
CMD ["proverif", "-help"]
