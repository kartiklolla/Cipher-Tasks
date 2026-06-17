FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    coreutils \
    python3 \
    sqlite3 \
    xxd \
    binutils \
    openssl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash agent && passwd -d agent
RUN mkdir -p /workspace /mnt/evidence /logs/verifier \
    && chown root:root /logs /logs/verifier \
    && chmod 700 /logs/verifier

COPY setup.sh /usr/local/bin/setup.sh
RUN chmod 700 /usr/local/bin/setup.sh
RUN /usr/local/bin/setup.sh

RUN chown -R agent:agent /workspace
WORKDIR /workspace
USER agent
