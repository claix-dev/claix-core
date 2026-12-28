# syntax=docker/dockerfile:1
# Multi-stage image for linux/amd64 and linux/arm64. Runtime stays on Node 22 Alpine
# as the unprivileged `node` user. WASM and node:sqlite ship with the official image.

# The tag is kept for readability; the digest is what is built (Dependabot bumps both weekly).
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm run build \
  && npm prune --omit=dev \
  && npm cache clean --force \
  && rm -rf /root/.npm /tmp/*

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33
LABEL org.opencontainers.image.source="https://github.com/claix-dev/claix-core" \
      org.opencontainers.image.description="Claix Core: Guard, Rollback and Retrieve for AI agents, with identity, PostgreSQL RLS, CAS writes, task undo and optional OTLP traces" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="claix-core" \
      io.modelcontextprotocol.server.name="io.github.claix-dev/claix-core"
ENV NODE_ENV=production \
    CLAIX_BIND=0.0.0.0 \
    CLAIX_PORT=8787 \
    CLAIX_CONFIG_DIR=/claix \
    CLAIX_DATA_DIR=/data
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json LICENSE ./
RUN mkdir -p /claix /data && chown node:node /data /claix
USER node
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "const c=require('fs').readFileSync('/proc/1/cmdline'); if (c.includes('mcp')) process.exit(0); fetch('http://127.0.0.1:'+(process.env.CLAIX_PORT||8787)+'/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["mcp"]
