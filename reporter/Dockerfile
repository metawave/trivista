# syntax=docker/dockerfile:1
# check=error=true

# The reporter's image: Ruby and Trivy, nothing of the app (ADR 0022). Build from this directory:
# docker build -t trivista-reporter reporter

# Keep in sync with mise.toml: Renovate bumps both in one PR
# renovate: datasource=ruby-version depName=ruby
ARG RUBY_VERSION=4.1.0

# Keep in sync with mise.toml and the app's Dockerfile, Renovate bumps all in one PR
FROM docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

FROM docker.io/library/ruby:$RUBY_VERSION-alpine

# The cache keeps Trivy's databases and the reporter's SBOMs and scans between runs; mount a volume here. Trivy runs
# quiet, without telemetry and version check.
ENV TRIVY_CACHE_DIR="/cache" \
    TRIVY_QUIET="true" \
    TRIVY_DISABLE_TELEMETRY="true" \
    TRIVY_SKIP_VERSION_CHECK="true"
RUN install -d -o 65534 -g 65534 "$TRIVY_CACHE_DIR"

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --chmod=755 trivista_reporter.rb /usr/local/bin/trivista-reporter

USER 65534:65534
CMD ["trivista-reporter"]
