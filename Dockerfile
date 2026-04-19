FROM golang:1 AS build
WORKDIR /src
COPY go.* ./
COPY pkg ./pkg/
COPY cmd ./cmd/
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux go install ./cmd/simpleauth

FROM alpine AS runtime
WORKDIR /target
COPY web web
COPY --from=build /go/bin/simpleauth .

FROM scratch
COPY --from=runtime /target /
USER 65532:65532
ENTRYPOINT ["/simpleauth"]
