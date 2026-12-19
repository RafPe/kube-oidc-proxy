# Unreleased
<!-- next-release -->

## [2.3.0] - 2026-12-19

- Bump the k8s.io staging modules (api, apimachinery, apiserver, client-go, component-base, kms and streaming) from 0.37.2 to 0.38.0, golang.org/x/net from 0.62.0 to 0.64.0 and golang.org/x/crypto from 0.58.0 to 0.60.0. With them, `go mod tidy` replaces github.com/coreos/go-oidc 2.5.0 with github.com/coreos/go-oidc/v3 3.22.0, and moves OpenTelemetry from 1.47.0 to 1.48.0 and google.golang.org/grpc from 1.83.2 to 1.85.0. The lint job uses golangci-lint v2.16.0.
- A build from source needs Go 1.27 or later, because the k8s.io v0.38 libraries need it.
- The e2e tests run on Kubernetes 1.38, 1.37 and 1.36. Kubernetes 1.35 is no longer tested.
- The proxy accepts an OIDC token up to 5 minutes before its `nbf` time. The limit was 1 minute. The k8s.io/apiserver v0.38 authenticator uses go-oidc v3, which sets this limit.

## [2.2.0] - 2026-11-20

- Bump github.com/prometheus/client_golang from 1.24.1 to 1.25.0, github.com/prometheus/common from 0.73.1 to 0.74.0, github.com/spf13/pflag from 1.0.10 to 1.1.0, golang.org/x/term from 0.47.0 to 0.48.0 and golang.org/x/time from 0.15.0 to 0.16.0, with github.com/prometheus/procfs, golang.org/x/net, x/oauth2, x/sys, go.yaml.in/yaml/v2 and github.com/pandatix/go-abnf moved along by `go mod tidy`. In `go.sum`, `go mod tidy` also moves github.com/klauspost/compress from 1.19.1 to 1.20.1.
- The ALPHA counter `kube_oidc_proxy_oidc_issuer_tokens_total{issuer_name, outcome}` counts each OIDC token by the issuer that verified it and the result. The proxy creates the series of each configured issuer at 0. A token that selects no issuer is not counted. The security dashboard has an `$issuer` variable and two new panels: tokens per second by issuer and outcome, and the rejection ratio by issuer.
- `--authentication-config` accepts a second kind, `kube-oidc-proxy.rafpe.github.io/v1alpha1` `AuthenticationConfiguration`. Each issuer has a `name` and an upstream `jwt` entry, and the `name` becomes `issuer_name` in logs and metrics. Two issuers on one host, for example two GKE cluster issuers, can now start with different names. The CEL expressions of an issuer can use `authenticationConfiguration.issuer.name` in place of the name. See ADR-0001.
- Several issuers of the `kube-oidc-proxy.rafpe.github.io/v1alpha1` kind can have the same issuer URL when their audiences are disjoint. The proxy selects the issuer by the `iss` and `aud` claims of the token. The selected issuer runs the full verification, and no other issuer verifies the token. A token whose `aud` selects no single issuer is rejected with `reason=audience_unrouted`. When several issuers share its `iss`, a token whose `aud` is null or holds an empty value is also rejected as `audience_unrouted`. See ADR-0001.

## [2.1.0] - 2026-11-18

- The Helm chart adds `extraEnv`, a list of `EnvVar` entries appended to the proxy container, for settings such as `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`; any `OIDC_*` name, which the chart sets from `oidc.*`, fails the render, and so does an `extraEnv` that is not a list.
- Bump the k8s.io libraries from 0.37.0 to 0.37.2, github.com/go-jose/go-jose/v4 from 4.1.4 to 4.1.6, go.opentelemetry.io/otel, otel/sdk and otel/trace from 1.45.0 to 1.47.0, github.com/prometheus/common from 0.70.1 to 0.73.1, golang.org/x/mod from 0.41.0 to 0.43.0 and golang.org/x/sync from 0.23.0 to 0.25.0, with golang.org/x/crypto, x/net, x/sys, x/term, x/text and x/tools moved along by `go mod tidy`.

## [2.0.0] - 2026-11-14

- A request the proxy leaves unanswered because the client went away is recorded with `http_status=0` and `code="none"`, not 200. A client that hangs up during OIDC authentication is recorded as `client_canceled` and is not passed on to TokenReview.
- Every refusal of an authenticated request (reserved identity, SubjectAccessReview denial, missing `Impersonate-User`, too many impersonation values, no username claim) is written through one audited handler, so the audit event names the identity that was refused.
- The Helm chart's ClusterRole grants each resource only the verb the proxy uses (`create` on tokenreviews and subjectaccessreviews, `impersonate` on users, groups, serviceaccounts, uids and the proxy's userextras) and drops `userextras/scopes`, which nothing uses. Forward that extra through `rbac.userExtras` if you rely on it.
- `config_hash` is now deterministic: map-valued flags such as `--extra-user-headers` were hashed in random key order. The hash changes once for deployments with two or more such keys.
- When the API server cannot answer a TokenReview or SubjectAccessReview, the access record and `kube_oidc_proxy_access_decisions_total` report `authentication_dependency_error` or `authorization_dependency_error` (was `unauthorized` or `internal_error`); the response status is unchanged (401 and 500). A failed SubjectAccessReview is now audited and no longer logs a second ERROR record. A client that disconnects during either review is recorded as `client_canceled` at DEBUG and no response is written.
- `inbound_groups` / `outbound_groups` are omitted when empty instead of logged as `null`.
- Flag validation reports every problem at once, before the logger starts: the reserved-identity prefix check and the `--trusted-proxies` and `--allow-reserved-groups` checks moved from startup (a `proxy.startup.failed` record) into the flag validation error, and every message names its flag with the `--` prefix.
- `Impersonate-Extra-` keys are lowercased and percent-decoded as kube-apiserver decodes them before they are authorized, so `Impersonate-Extra-example.com%2Fscope` is reviewed and forwarded as `example.com/scope`. A key the proxy cannot forward unchanged (for example one that decodes to upper case) is refused with 400 before any review.
- A client that disconnects while the proxy is checking impersonation is no longer logged as `upstream.request.canceled`, since no upstream request was made; `authz.sar.failed` with `reason=client_canceled` and the access record report it.
- Impersonation targets are reviewed in a fixed order, so a request refused on several targets always reports the same one; an empty `Impersonate-Uid` is ignored, as the API server ignores it.
- A request whose `Impersonate-*` headers are malformed is refused with 400 Bad Request: an `Impersonate-` header of a kind the proxy does not recognise, and groups, uid or extras sent without `Impersonate-User` (previously 500 Internal Server Error). The access record reports `reason=malformed_impersonation`, and the missing-user message now names the real header: `no Impersonate-User header found for request` (was `Impersonation-User`).
- The `--oidc-username-prefix` and `--oidc-groups-prefix` help and docs no longer promise an issuer-URL default or a `-` opt-out: the value has always been prepended exactly as given, and an empty value means no prefix.
- Token-passthrough requests are audited and access-logged with the identity the TokenReview returned (previously no user); what is forwarded is unchanged.
- `--token-passthrough-request-timeout` is validated even when token passthrough is disabled, like the other timeout flags; a value of zero or less now fails startup.
- `HEAD /live` and `HEAD /ready` answer like `GET` (previously 405); a 405 carries an `Allow` header.
- The proxy now owns every impersonation extra it writes on the forwarded request: the `originaluser.jetstack.io-*` keys, `Remote-Client-IP` when `--extra-user-header-client-ip` is set, and every `--extra-user-headers` key. A client-supplied `Impersonate-Extra-` value for one of those keys is dropped (keys compared case-insensitively), so the API server sees only the proxy's value. Previously a client allowed by RBAC to impersonate such an extra could forward its own original-user groups, uid or extras when the authenticated user had none, or add its own value beside the proxy's client IP or operator extra. Authorization of what the client asked for is unchanged.
- The readiness listener gains the metrics listener's read, write and idle timeouts and header size limit, and reports `readiness.server.started` with its bound address.
- `--as-uid` and `--as-user-extra` are no longer accepted. They configured the proxy to impersonate on its own API calls, which is never correct for a proxy that impersonates on the client's behalf.
- The `audit.backend.failed`, `audit.flush.failed`, `proxy.hook.failed` and `proxy.hook.completed` log events are removed (the audit flush is reported once, as `audit.flush.completed`), and `kube_oidc_proxy_audit_backend_failures_total` loses its `operation="shutdown"` value. An audit backend that fails to start is reported once as `proxy.startup.failed`. None of the bundled audit backends can report a failed flush, so these never fired for one; a lost flush shows up only as the backend's own error, bridged as a `component=k8s` record.
- `request_coalesced=true` now marks only a request that joined another request's in-flight SubjectAccessReview; the request that ran it reports `false`. A request whose own review hits its timeout now fails instead of retrying with a second review.
- The access record's `inbound_extra` and `outbound_extra` fields are retired, without a `schema_version` change: `inbound_extra` could never be populated, and `outbound_extra` only ever carried client-asserted values for proxy-owned keys. `inbound_extra_omitted` and `outbound_extra_omitted` count the identity's extras, which are never logged.
- Impersonating a service account (`Impersonate-User: system:serviceaccount:<ns>:<name>`) is now authorized as kube-apiserver authorizes it: `impersonate` on `serviceaccounts/<name>` in `<ns>`, not on `users`. A grant on `users` alone no longer lets a client impersonate a service account through the proxy, where the proxy's own credentials would otherwise have carried it. Without `Impersonate-Group`, the service account now also carries `system:serviceaccounts` and `system:serviceaccounts:<ns>`, as it does against the API server; previously RBAC bound to those groups did not apply through the proxy. An impersonated `system:anonymous` carries `system:unauthenticated`, not `system:authenticated`.
- A SubjectAccessReview cache switched off with zero TTLs no longer records `bypass` lookups; `bypass` now means only a review too large to cache.
- The proxy's SubjectAccessReview for an impersonating request now includes `system:authenticated` in the requester's groups, as kube-apiserver does for every authenticated user. An `impersonate` grant bound to `system:authenticated` is now honoured through the proxy as it is directly against the API server.
- Build against Go 1.26.11, which fixes an HTTP/1 server crash caused by a MaxBytesReader header race in net/http (GO-2026-6859). The proxy serves its API and probe endpoints with net/http.
- Upstream body-copy errors from the reverse proxy and server errors from the readiness and metrics listeners are structured records (WARN on `component=upstream`, ERROR on the listener's component) instead of plain text.
- An unstamped build reports `v0.0.0-dev`, or the module version and VCS revision Go recorded, instead of a literal `$Format:` placeholder; `hack/lib/version.sh` stamps only variables that exist.
- A cancellation that reaches the upstream round trip while the client is still connected is an internal error (500, `internal_error`), not a client cancellation; `authn.tokenreview.failed` is now emitted by the token reviewer itself, with unchanged content.
- `--version` prints and exits through the normal exit path; the e2e suite now needs the `e2e` build tag (`make e2e` passes it), so `go test ./...` never starts a kind cluster.
- `log.warning.suppressed` gains a required `suppressed_event_type` field naming the event whose records were dropped; `warning_reason` is unchanged, and dropped-header summaries still report `headers_dropped`.

## [1.9.0] - 2026-10-21

- Enable the metrics listener and dedicated Service automatically when the Helm ServiceMonitor switch is enabled, with setup guidance and unchanged opt-out defaults.
- Bump golang.org/x/net from 0.58.0 to 0.60.0 to fix 5 govulncheck findings in the HTTP/2 code that the proxy calls. Also bump golang.org/x/crypto to 0.57.0, x/mod to 0.41.0, x/sync to 0.23.0, x/sys to 0.48.0, x/term to 0.46.0 and x/text to 0.42.0.
- A documentation website with a product landing page, the guides and references from docs/ and a version banner, published to GitHub Pages from a gated workflow.
- The Helm chart renders the `helm test` connection hook image from `test.image.repository` and `test.image.tag` (default `docker.io/library/busybox:1.37.0`) instead of a bare `busybox` literal, so image mirrors can redirect it.
- Enrol in the OpenSSF Best Practices Badge, with proposed answers in `.bestpractices.json`, the badge in the README, explicit bug and vulnerability reporting links, and a release-notes rule that security fixes name their advisory.
- Bump google.golang.org/grpc from 1.83.1 to 1.83.2 (the gRPC server now rejects requests missing both `:authority` and `Host` headers), go.opentelemetry.io/otel, otel/sdk, otel/exporters/otlp/otlptrace and otlptracegrpc from 1.44.0 to 1.45.0, and golang.org/x/crypto from 0.55.0 to 0.56.0 to remediate GO-2026-6354 and GO-2026-6355.
- Build against Go 1.26.10, which fixes a crypto/x509 certificate verification vulnerability (CVE-2026-111943, golang/go#82345). The proxy uses crypto/x509 to verify client TLS certificates and the TLS certificates of OIDC issuers.

- Document that an issuer entry in `--authentication-config` may list several `audiences` with `audienceMatchPolicy: MatchAny`, and cover it in the unit and end-to-end suites: a token carrying any listed audience is accepted, one carrying none is rejected, and an audience listed for one issuer does not admit tokens from another.

## [1.8.1] - 2026-09-13

- Load the Helm chart's structured OIDC authentication configuration from an existing Secret with a configurable key.
- Configure single-issuer OIDC in the Helm chart through environment variables sourced from an existing Secret, with configurable keys for required and optional settings.

## [1.8.0] - 2026-09-08

- The Helm chart can enable the metrics endpoint (`metrics.enabled`), rendering the flag, a named container port and a dedicated ClusterIP Service `<release>-metrics` that is never part of the main Service, plus an optional Prometheus Operator ServiceMonitor or PodMonitor, an empty PrometheusRule and a NetworkPolicy that admits only the listed peers to the metrics port while keeping the proxy and readiness ports open.
- Bump github.com/prometheus/client_golang from 1.24.0 (indirect) to a direct dependency at 1.24.1, which fixes a promhttp panic on requests carrying a nil URL, ahead of the proxy exposing a Prometheus metrics endpoint.
- Three Grafana dashboards (overview, security and identity, capacity and dependencies) shipped by the chart as a sidecar-loaded ConfigMap when `metrics.dashboards.enabled` is set, a data-flow diagram of where the metrics attach in docs/metrics.md, and a reproducible kind demo (`make metrics_demo_up`) that installs the chart with Prometheus and Grafana, generates every kind of traffic, verifies every panel has data and captures the documented screenshots.
- The proxy now refuses to start when two configured issuers share a host (for example `https://idp.example.com/realms/a` and `https://idp.example.com/realms/b`). Issuers are identified by host in every log record and metric series, so such a configuration could not be reported unambiguously. Give each issuer its own host.
- A 1xx informational response forwarded from the API server (for example 103 Early Hints) is no longer recorded as the request's final http_status in the request.response.completed record; only the final status is.
- Metrics for authentication attempts, access decisions by reason, TokenReview and SubjectAccessReview API calls and latency, review cache hits and misses, per-issuer initialization, readiness and observable audit backend failures, documented in docs/metrics.md as a versioned contract generated from the code and verified in CI.
- An opt-in Prometheus metrics endpoint. `--metrics-bind-address=host:port` serves `GET /metrics` over plain HTTP on a dedicated listener with request counters, a latency histogram that excludes long-running requests, in-flight and open-stream gauges and build information. Off by default; every label value comes from a closed set, so no identity, path or client-chosen value ever becomes a series.

## [1.7.1] - 2026-09-05

- The Helm chart's ClusterRole now lets the proxy's ServiceAccount create `SubjectAccessReview`s. The proxy authorizes every inbound `Impersonate-*` header value with one before forwarding, so on a chart install every `kubectl --as` request failed with HTTP 500 and `reason=internal_error` (`authz.sar.failed` carried `cannot create resource "subjectaccessreviews"`). The end-to-end suite grants this in its own fixture, which is why it never surfaced there. Plain token requests were unaffected.
- The Helm chart's ClusterRole now grants `impersonate` on `userextras/<key>` for every `claimMappings.extra[].key` declared in `authenticationConfig.content`, plus any keys listed in the new `rbac.userExtras` value. Previously an issuer that mapped extra claims had every request rejected with 403, because the API server authorizes each `Impersonate-Extra-<key>` header separately and the chart only granted a fixed set of keys. The chart's development baseline `appVersion` is 1.7.0.
- Every namespaced object the Helm chart renders now carries `metadata.namespace` set to the release namespace. `helm install` was unaffected, but `helm template ... | kubectl apply -f` placed the Deployment, Service, ServiceAccount, Secrets and Ingress in the caller's current namespace while the ClusterRoleBinding still named the rendered one, so a proxy applied that way ran without its RBAC grants. Manifests rendered for GitOps now land in the namespace they were rendered for.

## [1.7.0] - 2026-09-05

- Security denials now appear at the default verbosity as `AuFail` records with a `reason`; the readiness transition is INFO; "issuers pending" is logged on change only; Kubernetes library output is JSON under `component=k8s`.
- Operational log messages changed value. The access record's `msg` was `proxied request` or `rejected request` and is now `access decision` for both, with the outcome in the frozen `event` field (`AuSuccess`/`AuFail`); other records carry new `msg` text as well. Queries and alerts must key on `event_type` (and `event` for the access record), not on `msg`, which is descriptive and not part of the contract.
- The access log no longer emits the original user's full extra-claims map under `outbound_extra`, and configured impersonation header values are no longer logged at any verbosity.
- One JSON log stream with a per-request `request_id` (also sent upstream as `Audit-ID`), a closed `event_type` registry documented in docs/logging.md, and `--logging-format`.

## [1.6.1] - 2026-09-04

- Helm chart now deploys the image matching its appVersion by default. Charts 1.2.0 through 1.6.0 shipped with a hardcoded `image.tag` of 1.1.0, so installs without an explicit `image.tag` override ran the 1.1.0 binary; the release pipeline now refuses to publish a chart whose default image tag differs from the release version.

## [1.6.0] - 2026-09-01

- Bump github.com/google/cel-go to v0.30.0 and go.etcd.io/etcd/{api,client/pkg,client}/v3 to v3.7.1 to remediate GO-2026-6094 and GO-2026-6107.
- Impersonation requests are now capped at a configurable number of Impersonate-* header values (--max-impersonation-header-values, default 64). Requests exceeding the cap are rejected with HTTP 431 before any SubjectAccessReview is sent, bounding the per-request authorization load a client can generate.
- Impersonation SubjectAccessReview decisions are now served from a bounded in-memory cache with separately configurable TTLs (--subject-access-review-cache-allow-ttl and --subject-access-review-cache-deny-ttl, default 10s, 0 disables). Revoking or granting an RBAC impersonation permission can take up to the corresponding TTL to be enforced through the proxy.
- Token passthrough now caches TokenReview results in a bounded in-memory cache with separately configurable TTLs (--token-passthrough-cache-success-ttl and --token-passthrough-cache-failure-ttl, default 10s, 0 disables). A revoked token can continue to pass for up to the success TTL and a newly valid token can be rejected for up to the failure TTL.

## [1.5.0] - 2026-08-28

- Audit event sourceIPs now follow the trusted-proxy contract — forwarded headers from untrusted peers are stripped before auditing and before the request is forwarded upstream, so clients can no longer spoof the audit trail via X-Forwarded-For. Operators with a load balancer in front of the proxy must set --trusted-proxies to resolve the real client IP.
- Unauthenticated (401) requests now produce audit events — the unauthorized audit chain initialises the audit context, so failed authentication attempts are recorded with a ResponseStarted event instead of leaving no trace in the audit log.
- Update k8s.io modules to v0.37.0, sigs.k8s.io/kind to v0.33.0, and test dependencies; refresh the distroless base image digest and move test tool images to alpine 3.24; bump all pinned GitHub Actions to current releases.
- Pull request e2e runs now exercise the full supported Kubernetes window (currently 1.37.0, 1.36.4, 1.35.8) instead of only the newest minor; the release path stays newest-only since the same code already passed the full window on its pull request.
- Test and CI tooling now targets Kubernetes 1.37 — the e2e suite boots kindest/node v1.37.0 by default, the kind CLI in the e2e workflows moves to v0.33.0 (kubeadm v1beta4 support, required since 1.37 dropped v1beta3), and the Makefile kubectl download fallback moves to v1.37.0.
- UID impersonation works end to end — an authorized Impersonate-Uid header is forwarded to the API server, the impersonation check reviews uids in the authentication.k8s.io group, and the chart grants the proxy impersonate on uids and on the originaluser.jetstack.io-uid extra. Deployments that map a uid claim now emit Impersonate-Uid and need the new RBAC.
- New --token-passthrough-request-timeout flag bounds each TokenReview call the proxy makes when validating a passthrough token (default 10s, previously hardcoded).

## [1.4.0] - 2026-08-20

- Replace --allow-reserved-identity-claims with --allow-reserved-groups, which permits named system:-prefixed groups instead of disabling the reserved-identity guard wholesale. Reserved usernames can no longer be permitted at all. The flag it replaces was added after v1.2.0 and has not appeared in a release.

## [1.3.0] - 2026-08-19

- Update go.opentelemetry.io/otel to v1.44.0 and golang.org/x/mod to v0.40.0, clearing three advisories reported against the dependency tree.
- Harden CI — scope the Prepare Release and GitHub Actions OIDC e2e workflow tokens to the jobs that need them, and stop the e2e fake API server from logging request header values or echoing a caller-controlled body as sniffable content.
- Build against Go 1.26.6, which resolves six reachable Go standard library advisories in crypto/tls, net/http, net/url, html/template, and encoding/asn1.
- Log OIDC token validation failures at `-v=2` with the resolved remote address, instead of `-v=5`. An error from the bearer-token authenticator always means a token was present and failed validation, so it was previously invisible at any verbosity operators run. Request routing is unchanged.
- The readiness endpoint now reports not-ready until the proxy is actually serving, instead of reporting ready as soon as an OIDC issuer initialized. Previously the readiness server started before the proxy's handler chain did, so a pod could join its Service while requests to the proxy port could only queue.
- Audit streaming requests as long-running — exec, attach, portforward, log and proxy are now recorded when the response starts instead of only when the stream ends, so a long session is no longer missing from the audit log while it runs, or entirely if the proxy dies first. These requests now emit a ResponseStarted event as well as ResponseComplete, so audit volume for exec, attach and portforward increases.
- Refuse authenticated identities carrying the Kubernetes-reserved `system:` prefix from token claims, so an OIDC issuer can no longer mint `system:masters` or a service-account username through the proxy's blanket impersonation rights. The check runs before the SubjectAccessReview that authorizes inbound impersonation, and the 403 is audited against the identity that was presented. `system:authenticated` remains permitted as a group because the proxy adds it to every request itself. Name specific reserved groups in `--allow-reserved-groups` if a directory legitimately holds one.
- Audit requests to the core API group (/api/...) are now classified correctly. The audit server config named no legacy API prefix, so every core group request — which is where pods and services live, and with them exec, attach, portforward, log and proxy — was recorded as a non-resource request, with the lowercased HTTP method as its verb and no objectRef, and neither the long-running check nor a watch could ever be recognised. Audit events for these requests now carry the Kubernetes verb (list, create, watch and so on) and an objectRef naming the resource, namespace, name and subresource. If you parse audit logs or write audit policy rules matching on verb or resource, expect the corrected values.

**enhancements:**
 - Multi-issuer OIDC authentication via --authentication-config (AuthenticationConfiguration v1/v1beta1), based on [\#85](https://github.com/TremoloSecurity/kube-oidc-proxy/pull/85) with strict versioned config loading, whole-document validation, a shared CEL compiler and configurable readiness (--readiness-require-all-issuers)

# 1.0.12
**tasks:**
 - 1.0.12 build [\#83](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/83)

# 1.0.11

**bugs:**
 - Critical Vulnerability CVE-2025-68121 [\#78](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/78)

# 1.0.10

**tasks:**
 - 1.0.10 build [\#74](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/74)
 
# 1.0.9

**tasks:**
 - 1.0.9 [\#64](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/64)

**enhancements:**
 - Add flags to be able to configure kubernetes client throttling [\#65](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/65)

# 1.0.8

**tasks:**
 - 1.0.8 [\#61](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/61)

# 1.0.7

**enhancements:**
 - change oidc config to line up with new kube authenticator [\#55](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/55)

**tasks:**
 - 1.0.7 Release [\#54](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/54)

# 1.0.6

**bugs:**
 - e2e tests failing to complete [\#45](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/45)
 - Auditing is not working anymore [\#39](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/39)

**tasks:**
 - 1.0.6 build [\#41](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/41)

# 1.0.5

**tasks:**
 - 1.0.5 build [\#34](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/34)

# 1.0.4

**tasks:**
 - 1.0.4 build [\#29](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/29)

# 1.0.3

**enhancements:**
 - 1.0.3 release [\#26](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/26)

# 1.0.2

**bugs:**
 - CVE-2022-1996 [\#20](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/20)

# 1.0.1

**enhancements:**
 - 1.0.1 [\#14](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/14)

**bugs:**
 - fix timing issues in e2e tests [\#18](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/18)
 - runtime error: slice bounds out of range [:-2] [\#17](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/17)
 
# 1.0.0

**enhancements:**
 - 1.0.0 Release [\#10](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/10)
 - Access logging to standard out [\#2](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/2)
 - create github action to automate builds [\#8](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/8)
 - Switch from alpine --> ubuntu 20.04 [\#9](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/9)
 - Support `kubectl --as` [\#3](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/3)
 - Upgrade KinD [\#1](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/1)

**bugs:**
 - update dependencies [\#5](https://github.com/TremoloSecurity/kube-oidc-proxy/issues/5)
