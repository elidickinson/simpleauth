FROM golang:1.21-alpine AS build
WORKDIR /src
COPY go.* ./
COPY pkg ./pkg/
COPY cmd ./cmd/
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /go/bin/simpleauth ./cmd/simpleauth

FROM scratch
COPY --from=build /go/bin/simpleauth /
COPY web /web
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/simpleauth"]
