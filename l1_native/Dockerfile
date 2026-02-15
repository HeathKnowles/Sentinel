FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV L1_SCHEMA_PATH=/repo/l1_native/schema.json

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    git \
    clang \
    python3 \
    linux-tools-common \
    linux-tools-generic \
    libgtest-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /repo/l1_native

# Copy the current directory contents into the container
COPY . .

# Copy the audit script
COPY run_audit.sh /run_audit.sh
RUN chmod +x /run_audit.sh

# Default command
CMD ["/run_audit.sh"]
