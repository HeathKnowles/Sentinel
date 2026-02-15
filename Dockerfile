# Ubuntu 22.04 x86_64 — L1 native audit: build, tests, bench, schema check.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    clang \
    jq \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY . /workspace/
RUN mkdir -p /workspace/artifacts /workspace/patches
ENTRYPOINT ["/workspace/run_audit.sh"]
