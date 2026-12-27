# Copyright Jetstack Ltd. See LICENSE for details.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL description="A basic OIDC issuer that prsents a well-known and certs endpoint."

RUN apk --no-cache add ca-certificates

COPY ./bin/oidc-issuer-linux /usr/bin/oidc-issuer

CMD ["/usr/bin/oidc-issuer"]
