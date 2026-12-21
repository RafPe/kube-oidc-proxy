# Copyright Jetstack Ltd. See LICENSE for details.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL description="A fake API server that will respond to requests with the same body and headers."

RUN apk --no-cache add ca-certificates

COPY ./bin/fake-apiserver-linux /usr/bin/fake-apiserver

CMD ["/usr/bin/fake-apiserver"]
