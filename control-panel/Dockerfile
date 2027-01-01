# syntax=docker/dockerfile:1
# ==========================================================
# Reference image for the py-authz control panel (REL3-23)
# ----------------------------------------------------------
# Build from this directory:
#   docker build -t py-authz-control-panel control-panel
#
# A Next.js `output: "standalone"` build: the runtime stage holds only
# the traced server files and static assets, no pnpm or dev
# dependencies, and runs as the unprivileged `node` user. Configure it
# with the variables in `.env.local.example` at run time (none are baked
# in at build time).
# ==========================================================

ARG NODE_IMAGE=node:26-alpine

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
# Node stopped shipping corepack; install the pnpm that package.json pins.
RUN npm install --global "$(node -p 'require("./package.json").packageManager')"
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile

FROM deps AS build
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm build

FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3001
WORKDIR /app
COPY --from=build --chown=node:node /app/public ./public
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
USER node
EXPOSE 3001
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:3001/login"]
CMD ["node", "server.js"]
