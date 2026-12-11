FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /resolvd .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /resolvd /resolvd
EXPOSE 53/udp 53/tcp 853/tcp 9153/tcp
HEALTHCHECK --interval=30s --timeout=4s --start-period=5s CMD ["/resolvd", "-healthcheck"]
ENTRYPOINT ["/resolvd"]
