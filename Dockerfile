FROM golang:1.21-alpine AS build
WORKDIR /src
COPY go.* ./
COPY pkg ./pkg/
COPY cmd ./cmd/
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux go build -o /go/bin/simpleauth ./cmd/simpleauth

FROM scratch
COPY --from=build /go/bin/simpleauth /
COPY web /web
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:8080/health || exit 1
ENTRYPOINT ["/simpleauth"]
