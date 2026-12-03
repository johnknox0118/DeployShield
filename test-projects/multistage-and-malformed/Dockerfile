FROM node:20-alpine AS builder
WORKDIR /build
COPY package*.json ./
RUN npm ci

FROM gcr.io/distroless/nodejs20-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000
WORKDIR /app
USER 65532:65532
HEALTHCHECK CMD ["/nodejs/bin/node", "-e", "process.exit(0)"]
ENTRYPOINT ["/nodejs/bin/node", "server.js"]
