# Copyright Jetstack Ltd. See LICENSE for details.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL description="A audit webhook sink to read audit events and write to file."

RUN apk --no-cache add ca-certificates

COPY ./bin/audit-webhook /usr/bin/audit-webhook

CMD ["/usr/bin/audit-webhook"]
