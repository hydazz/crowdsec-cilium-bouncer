# syntax=docker/dockerfile:1
# check=skip=InvalidDefaultArgInFrom

# Go is supplied by Mise through the release workflow or local container task.
ARG GO_VERSION

# ---- Go build -------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown

WORKDIR /workspace

# Cache module downloads before copying source.
COPY go.mod go.sum ./
RUN go mod download
ARG GO_LICENSES_VERSION
RUN go install github.com/google/go-licenses/v2@${GO_LICENSES_VERSION}

ENV CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH}

COPY cmd/ cmd/
COPY internal/ internal/

COPY .mise/tasks/notices .mise/tasks/notices
RUN ./.mise/tasks/notices

RUN go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION#v} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o crowdsec-cilium-bouncer ./cmd/crowdsec-cilium-bouncer

# ---- Runtime --------------------------------------------------------------
FROM gcr.io/distroless/static:nonroot

WORKDIR /
COPY LICENSE /LICENSE
COPY --from=builder /workspace/third_party_licenses /third_party_licenses
COPY --from=builder /usr/local/go/LICENSE /third_party_licenses/go/LICENSE
COPY --from=builder /workspace/crowdsec-cilium-bouncer /crowdsec-cilium-bouncer
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/crowdsec-cilium-bouncer"]
