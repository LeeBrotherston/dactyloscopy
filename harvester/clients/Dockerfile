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

# Bake the harvester CA into the system trust store so the browsers trust the
# harvester server without any certificate-error flags.
COPY certs/ca.crt /usr/local/share/ca-certificates/harvester-ca.crt
RUN update-ca-certificates

# The driver's own /healthz probe uses Node's fetch, which reads Node's CA
# bundle rather than the system store, so point it at the same CA.
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/harvester-ca.crt

COPY clients/package.json ./
RUN npm install --omit=dev

COPY clients/harvest.mjs ./

CMD ["node", "harvest.mjs"]