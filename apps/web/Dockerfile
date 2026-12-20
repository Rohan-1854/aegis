# syntax=docker/dockerfile:1
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build
# The runtime stage copies this tree directly. Keep build and test tools out of it.
# CONTROL (do not merge): a nested copy of a production package, and a dev-only transitive package.
RUN cp -a node_modules/@babel/core /tmp/babel-core && npm prune --omit=dev --ignore-scripts \
    && mkdir -p node_modules/next/node_modules && cp -a node_modules/scheduler node_modules/next/node_modules/scheduler \
    && mkdir -p node_modules/@babel && cp -a /tmp/babel-core node_modules/@babel/core

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
ENV NODE_ENV=production
# apk upgrade: Alpine security fixes not yet in the pinned base (busybox CVE-2026-124747 when added;
# trivy-image run on PR #48). Checked alternative: node:24-alpine3.24 has 13 HIGH, not fewer.
# Remove this line once Dependabot moves the digest to a base whose trivy-image result is clean
# without it. No npm at run time: Next.js is started directly, so npm and its bundled tar aren't shipped.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
WORKDIR /app
COPY --from=build --chown=node:node /app/.next ./.next
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/package.json /app/next.config.ts ./
COPY --from=build --chown=node:node /app/public ./public
USER node
EXPOSE 3000
CMD ["node", "node_modules/next/dist/bin/next", "start"]
