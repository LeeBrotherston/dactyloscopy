# Server container for the dactyloscopy fingerprint harvester.
#
# The build context is the repository root (see docker-compose.yml) so the
# whole dactyloscopy module is available. The Go image tag matches the go
# directive in go.mod.
FROM golang:1.25 AS build
WORKDIR /src
# distroless/static has no libc, so the binary must be fully static; the
# golang image has gcc, which would otherwise enable CGO and link glibc.
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -o /harvester-server ./harvester/server

FROM gcr.io/distroless/static-debian12
COPY --from=build /harvester-server /harvester-server
ENV HARVEST_ADDR=:8443 \
    HARVEST_OUT=/data/harvested.jsonl \
    HARVEST_CERT=/certs/server.crt \
    HARVEST_KEY=/certs/server.key
ENTRYPOINT ["/harvester-server"]