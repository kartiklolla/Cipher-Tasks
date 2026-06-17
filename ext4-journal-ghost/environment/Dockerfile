FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    e2fsprogs \
    python3 \
    openssl \
    binutils \
    xxd \
    coreutils \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash agent && passwd -d agent
RUN mkdir -p /mnt/evidence /logs/verifier /workspace \
    && chown root:root /logs /logs/verifier \
    && chmod 755 /logs /logs/verifier

COPY setup.sh /usr/local/bin/setup.sh
COPY build_journal.py /usr/local/bin/build_journal.py
COPY populate_host.sh /usr/local/bin/populate_host.sh
RUN chmod +x /usr/local/bin/setup.sh /usr/local/bin/build_journal.py /usr/local/bin/populate_host.sh

RUN mkdir -p /opt/.pristine \
    && cp /usr/local/bin/setup.sh /opt/.pristine/setup.sh \
    && cp /usr/local/bin/build_journal.py /opt/.pristine/build_journal.py \
    && cp /usr/local/bin/populate_host.sh /opt/.pristine/populate_host.sh \
    && chown -R root:root /opt/.pristine \
    && chmod 700 /opt/.pristine \
    && chmod 500 /opt/.pristine/setup.sh /opt/.pristine/build_journal.py /opt/.pristine/populate_host.sh

RUN /usr/local/bin/setup.sh \
    && rm -f /usr/local/bin/setup.sh \
             /usr/local/bin/build_journal.py \
             /usr/local/bin/populate_host.sh \
             /root/.ground_truth_secret \
             /root/.decoy_hash

RUN chown -R agent:agent /workspace
WORKDIR /workspace
USER agent
