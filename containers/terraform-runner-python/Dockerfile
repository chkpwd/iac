FROM docker.io/library/alpine:3.25 AS opentofu

ARG VERSION="1.13.13"

RUN apk add --no-cache curl \
    && cd /tmp \
    && base="https://github.com/opentofu/opentofu/releases/download/v${VERSION}" \
    && file="tofu_${VERSION}_linux_amd64.tar.gz" \
    && curl -fsSLO "${base}/${file}" \
    && curl -fsSLO "${base}/tofu_${VERSION}_SHA256SUMS" \
    && grep " ${file}\$" "tofu_${VERSION}_SHA256SUMS" > expected.sha256 \
    && test -s expected.sha256 \
    && sha256sum -c expected.sha256 \
    && tar -xzf "${file}" tofu \
    && chmod 0755 tofu

FROM ghcr.io/flux-iac/tf-runner:v0.16.6

USER root

# terraform/bws_lookup.py only needs the standard library.
RUN apk add --no-cache python3

# The runner looks for "terraform" before the "tofu" in the base image, so this version wins.
COPY --from=opentofu /tmp/tofu /usr/local/bin/terraform

USER 65532:65532
