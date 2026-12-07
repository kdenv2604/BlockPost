FROM golang:1.26.4-bookworm AS transport
WORKDIR /src
COPY tools/BlockPost.Quic/ ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /BlockPost.Quic .

FROM mcr.microsoft.com/dotnet/sdk:10.0-noble AS build
WORKDIR /src
COPY Directory.Build.props LICENSE ./
COPY licenses/ licenses/
COPY src/ src/
RUN dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release --no-self-contained -p:BlockPostGatewayOnly=true -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl libsqlite3-0 openssl python3 \
    && rm -rf /var/lib/apt/lists/* \
    && sqlite_library="$(ldconfig -p | awk '$1 == "libsqlite3.so.0" {print $NF; exit}')" \
    && test -f "$sqlite_library" \
    && ln -s "$sqlite_library" /usr/local/lib/blockpost-demo-sqlite.so \
    && install -d -o app -g app -m 0700 /state /keys/own /keys/peer \
    && install -o app -g app -m 0600 /dev/null /state/.volume \
    && install -o app -g app -m 0600 /dev/null /keys/own/.volume \
    && install -o app -g app -m 0600 /dev/null /keys/peer/.volume
COPY --from=build /app/ /app/
COPY --from=transport /BlockPost.Quic /app/BlockPost.Quic
COPY demo/entrypoint.py /demo/entrypoint.py
COPY --chmod=0755 demo/check.sh /demo/check.sh
ENV DOTNET_EnableDiagnostics=0
USER app
ENTRYPOINT ["python3", "/demo/entrypoint.py"]
