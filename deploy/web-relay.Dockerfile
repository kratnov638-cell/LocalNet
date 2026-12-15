FROM golang:1.26 AS build
WORKDIR /src
COPY windows/service/go.mod windows/service/go.sum ./
COPY windows/service/internal/relay ./internal/relay
COPY windows/service/cmd/localnet-web-relay ./cmd/localnet-web-relay
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /out/localnet-web-relay ./cmd/localnet-web-relay

FROM scratch
COPY --from=build /out/localnet-web-relay /localnet-web-relay
USER 65532:65532
EXPOSE 10000
ENTRYPOINT ["/localnet-web-relay"]
CMD ["-listen","0.0.0.0:10000","-behind-tls-edge"]
