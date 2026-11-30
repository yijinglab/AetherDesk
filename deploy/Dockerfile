# deploy/Dockerfile
# 默认超轻量部署镜像：拉取 CI 预编译的纯静态 musl 二进制构建 3MB FROM scratch 容器（无需服务器耗费内存编译 Rust）
FROM alpine:3.20 AS fetcher
ARG SIGNAL_BINARY_URL=https://github.com/yijinglab/AetherDesk/releases/download/m1-latest/aether-signal-linux-x64
RUN apk add --no-cache curl ca-certificates \
    && curl -fSL "${SIGNAL_BINARY_URL}" -o /aether-signal \
    && chmod +x /aether-signal

FROM scratch
COPY --from=fetcher /aether-signal /aether-signal
EXPOSE 8440
VOLUME ["/data"]
ENTRYPOINT ["/aether-signal", "--bind", "0.0.0.0:8440", "--db-path", "/data/leases.redb"]
