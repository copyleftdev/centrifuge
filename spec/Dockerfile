# The images that the scripts here use. None of them gets a network when it runs.
#
#     for i in tshark net web; do docker build --target $i -t centrifuge-$i - < spec/Dockerfile; done
#
# The results in the README are from tshark 4.4.19.
FROM debian:trixie-slim AS base
ENV DEBIAN_FRONTEND=noninteractive

FROM base AS tshark
RUN apt-get update && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*
USER nobody
ENV HOME=/tmp
ENTRYPOINT ["tshark"]

FROM base AS net
RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump iproute2 ethtool python3 && rm -rf /var/lib/apt/lists/*

FROM net AS web
RUN apt-get update && apt-get install -y --no-install-recommends nginx-light curl openssl \
    && rm -rf /var/lib/apt/lists/*
