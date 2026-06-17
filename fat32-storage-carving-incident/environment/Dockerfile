FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    bash coreutils dosfstools mtools sleuthkit foremost binutils grep xxd zip unzip steghide imagemagick \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash agent
WORKDIR /workspace

COPY setup.sh /usr/local/bin/setup.sh
RUN chmod +x /usr/local/bin/setup.sh
RUN /usr/local/bin/setup.sh

RUN chown -R agent:agent /workspace
USER agent
