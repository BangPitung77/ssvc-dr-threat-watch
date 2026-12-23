# Threat-watch worker image. Built by deploy/compose.yml (profile "watch"), or by hand:
#   docker build -t ssvc-dr-threat-watch .
FROM docker.io/library/python:3.12-slim

# pycti must match the OpenCTI platform version.
ARG PYCTI_VERSION=7.261215.0

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir "pycti==${PYCTI_VERSION}" -r requirements.txt

COPY threat_watch ./threat_watch
COPY tools ./tools

# Runs as an unprivileged user; /data holds the state database, /feed the feed the lab reads.
RUN useradd --system --uid 10001 --home-dir /app tw \
    && mkdir -p /data /feed /config \
    && chown tw /data /feed
USER tw
VOLUME ["/data", "/feed"]

ENTRYPOINT ["python", "-m", "threat_watch"]
CMD ["--config", "/config/watch.yaml"]
