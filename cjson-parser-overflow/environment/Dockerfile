FROM gcc:13

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    cmake make clang \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash agent

COPY cJSON /opt/cJSON-src
RUN chmod -R a-w /opt/cJSON-src

COPY inject.patch /opt/inject.patch
RUN chmod a-w /opt/inject.patch

WORKDIR /workspace

COPY setup.sh /usr/local/bin/setup.sh
RUN chmod +x /usr/local/bin/setup.sh
RUN /usr/local/bin/setup.sh

RUN chown -R agent:agent /workspace
USER agent
