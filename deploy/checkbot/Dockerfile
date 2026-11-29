# Build from the repository root:
#   docker build -f deploy/checkbot/Dockerfile -t uptimeforge-checkbot .
FROM golang:1.26.0-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/uptimeforge-checkbot ./cmd/uptimeforge-checkbot

# distroless static: CA certificates included; time zones are embedded in the
# binary (time/tzdata).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/uptimeforge-checkbot /uptimeforge-checkbot
USER nonroot:nonroot
ENTRYPOINT ["/uptimeforge-checkbot"]
