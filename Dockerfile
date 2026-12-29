FROM golang:1.26 AS builder

COPY . /src
WORKDIR /src

RUN GOTOOLCHAIN=auto GOPRIVATE="github.com/langgenius" go build -o /src/bin/rbac ./cmd/rbac

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    netbase \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get autoremove -y && apt-get autoclean -y

RUN groupadd -r appuser --gid=1001 && \
    useradd -r -g appuser --uid=1001 --home-dir=/app --shell=/bin/false appuser

COPY --from=builder --chown=appuser:appuser /src/bin/rbac /app/rbac
COPY --chown=appuser:appuser configs/config.yaml /app/config.yaml

RUN chmod +x /app/rbac && \
    chown -R appuser:appuser /app

WORKDIR /app

USER appuser

EXPOSE 8086

CMD ["./rbac", "-conf", "/app/config.yaml"]
