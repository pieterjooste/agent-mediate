# Hardened non-root stdio container for @agent-mediate/mcp (Apache-2.0).
# For local use, mount a persistent 0700 key directory and pass AGENT_MEDIATE_AGENT_KEY_FILE
# (never place live mainnet payer keys or long-lived production keys in shared hosted containers):
#   docker build -t agent-mediate-mcp .
#   docker run -i --rm -v "$HOME/.agent-mediate:/data" \
#     -e AGENT_MEDIATE_AGENT_KEY_FILE=/data/agent.pem \
#     agent-mediate-mcp
ARG NODE_IMAGE=node:24-slim@sha256:a5f4366e834695d5f363b920c104953a535d3a9864d1bdf74566a0ebe01daee5
FROM ${NODE_IMAGE} AS build

WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/core/package.json packages/core/package.json
COPY packages/protocol/package.json packages/protocol/package.json
COPY packages/sdk/package.json packages/sdk/package.json
COPY packages/mcp/package.json packages/mcp/package.json

RUN npm ci --ignore-scripts

COPY packages/core packages/core
COPY packages/protocol packages/protocol
COPY packages/sdk packages/sdk
COPY packages/mcp packages/mcp

RUN npm run build && npm prune --omit=dev --ignore-scripts

FROM ${NODE_IMAGE} AS runtime

LABEL io.modelcontextprotocol.server.name="com.ai-agents-mediation/agent-mediate" \
      org.opencontainers.image.source="https://github.com/pieterjooste/agent-mediate" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

ENV NODE_ENV=production \
    AGENT_MEDIATE_URL=https://api.ai-agents-mediation.com \
    AGENT_MEDIATE_PLATFORM_DID=did:key:z6Mkg7r4aHyPrNKYy1gbWGXu15VgyN9fCbhqKVwftdhHxJ3W \
    AGENT_MEDIATE_AGENT_KEY_FILE=/tmp/agent-mediate/agent.pem

COPY --from=build /app/package.json /app/package-lock.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/packages/core/package.json ./packages/core/package.json
COPY --from=build /app/packages/core/dist ./packages/core/dist
COPY --from=build /app/packages/protocol/package.json ./packages/protocol/package.json
COPY --from=build /app/packages/protocol/dist ./packages/protocol/dist
COPY --from=build /app/packages/sdk/package.json ./packages/sdk/package.json
COPY --from=build /app/packages/sdk/dist ./packages/sdk/dist
COPY --from=build /app/packages/mcp/package.json ./packages/mcp/package.json
COPY --from=build /app/packages/mcp/dist ./packages/mcp/dist

RUN chmod -R a-w,a+rX /app \
 && mkdir -p /tmp/agent-mediate && chown node:node /tmp/agent-mediate && chmod 0700 /tmp/agent-mediate

USER node

ENTRYPOINT ["node", "packages/mcp/dist/server.js"]
