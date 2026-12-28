FROM docker.io/library/alpine:3.25 AS terraform

ARG VERSION="1.17.3"

RUN apk add --no-cache curl \
    && cd /tmp \
    && base="https://releases.hashicorp.com/terraform/${VERSION}" \
    && file="terraform_${VERSION}_linux_amd64.zip" \
    && curl -fsSLO "${base}/${file}" \
    && curl -fsSLO "${base}/terraform_${VERSION}_SHA256SUMS" \
    && grep " ${file}\$" "terraform_${VERSION}_SHA256SUMS" > expected.sha256 \
    && test -s expected.sha256 \
    && sha256sum -c expected.sha256 \
    && unzip "${file}" terraform \
    && chmod 0755 terraform

FROM ghcr.io/flux-iac/tf-runner:v0.16.0-rc.5

USER root

# terraform/bws_lookup.py only needs the standard library.
RUN apk add --no-cache python3

COPY --from=terraform /tmp/terraform /usr/local/bin/terraform

USER 65532:65532
