# Client container for the dactyloscopy fingerprint harvester.
#
# The base image ships the Playwright browsers (Chromium, Firefox, WebKit) but
# not the playwright package, so PLAYWRIGHT_TAG must match the playwright-core
# version in package.json. Override at build time to harvest a different
# browser vintage (the "last few versions" matrix):
#
#   docker compose build --build-arg PLAYWRIGHT_TAG=v1.65.2-noble clients
#
# The build context is harvester/ (see docker-compose.yml), so certs/ca.crt
# must exist — run gen-certs.sh first.
ARG PLAYWRIGHT_TAG=v1.66.1-noble
FROM mcr.microsoft.com/playwright:${PLAYWRIGHT_TAG}

# The image defaults to a non-root user; updating the trust store needs root.
USER root

WORKDIR /harvest

# Bake the harvester CA into the system trust store (curl, openssl, WebKit/GnuTLS)
# so the server is trusted without any certificate-error flags.
COPY certs/ca.crt /usr/local/share/ca-certificates/harvester-ca.crt
RUN update-ca-certificates

# Chromium does NOT read the system bundle — it uses the NSS shared database
# (microsoft/playwright#28967, #4785). Since Chromium 146 that database lives
# at $HOME/.local/share/pki/nssdb; register the CA there with trust flags
# "C,," (explicitly trusted for server auth). Firefox needs more than a trust
# store entry — the driver seeds a per-launch profile with certutil at runtime
# (microsoft/playwright#35815) — and WebKit reads the system bundle via GnuTLS.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libnss3-tools \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /root/.local/share/pki/nssdb \
 && certutil -d sql:/root/.local/share/pki/nssdb -N --empty-password \
 && certutil -d sql:/root/.local/share/pki/nssdb -A -t "C,," -n harvester-ca \
      -i /usr/local/share/ca-certificates/harvester-ca.crt

# The driver's own /healthz probe uses Node's fetch, which reads Node's CA
# bundle rather than the system store, so point it at the same CA.
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/harvester-ca.crt

COPY clients/package.json ./
RUN npm install --omit=dev

COPY clients/harvest.mjs ./

CMD ["node", "harvest.mjs"]