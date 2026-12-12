FROM mcr.microsoft.com/dotnet/aspnet:10.0.16-noble AS dotnet

FROM debian:trixie-slim AS demo-base
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*

FROM demo-base AS published
WORKDIR /workspace
COPY tools/release-verification.sh tools/
COPY release-keys/slhdsa-shake-256s.pub release-keys/mldsa87.pub release-keys/
COPY demo/fetch-release.sh demo/
RUN sh demo/fetch-release.sh

FROM demo-base AS sqlite
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY checks/gateway-quickstart/build-native.py checks/gateway-quickstart/
RUN python3 checks/gateway-quickstart/build-native.py --sqlite-only --output-dir /demo-dependencies

FROM demo-base
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgssapi-krb5-2 libicu76 libstdc++6 python3 tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1654 app \
    && useradd --uid 1654 --gid app --no-create-home --shell /usr/sbin/nologin app \
    && install -d -o app -g app -m 0700 /state /keys/own /keys/peer \
    && install -o app -g app -m 0600 /dev/null /state/.volume \
    && install -o app -g app -m 0600 /dev/null /keys/own/.volume \
    && install -o app -g app -m 0600 /dev/null /keys/peer/.volume
COPY --from=dotnet /usr/share/dotnet/ /usr/share/dotnet/
COPY --from=published /verified/app/ /app/
COPY --from=sqlite /demo-dependencies/libsqlite3.so.0 /usr/local/lib/blockpost-demo-sqlite.so
COPY demo/entrypoint.py /demo/entrypoint.py
COPY --chmod=0755 demo/check.sh /demo/check.sh
ENV DOTNET_ROOT=/usr/share/dotnet \
    PATH="/usr/share/dotnet:${PATH}" \
    DOTNET_RUNNING_IN_CONTAINER=true \
    DOTNET_EnableDiagnostics=0
WORKDIR /app
USER app
RUN runtimes="$(dotnet --list-runtimes)" \
    && printf '%s\n' "$runtimes" | grep -F 'Microsoft.NETCore.App 10.0.16 [' \
    && printf '%s\n' "$runtimes" | grep -F 'Microsoft.AspNetCore.App 10.0.16 [' \
    && test "$(dotnet /app/BlockPost.Gateway.dll --version)" = '4.0.0' \
    && helper_info="$(/app/BlockPost.Quic --version)" \
    && printf '%s\n' "$helper_info" | grep -Fx 'BlockPost.Quic 4.0.0' \
    && printf '%s\n' "$helper_info" | grep -E '^OpenSSL 4\.1\.1( |$)' \
    && printf '%s\n' "$helper_info" | grep -Fx 'profile=blockpost-pq-tls13-v4'
ENTRYPOINT ["python3", "/demo/entrypoint.py"]
