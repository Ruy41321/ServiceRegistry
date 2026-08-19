# syntax=docker/dockerfile:1

# ---------------------------------------------------------------- builder ---
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# CGO stays off: the SQLite driver is pure Go, so the result is a static
# binary that runs on an image with nothing else in it.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/servicereg ./cmd/servicereg

# The data directory is created here so the named volume inherits ownership by
# the non-root runtime user instead of being created as root.
RUN mkdir -p /out/data && chown 65532:65532 /out/data

# ---------------------------------------------------------------- runtime ---
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/servicereg /servicereg
COPY --from=builder --chown=65532:65532 /out/data /data

USER 65532:65532
WORKDIR /
VOLUME ["/data"]
EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/servicereg", "healthcheck"]

ENTRYPOINT ["/servicereg"]
CMD ["serve"]
