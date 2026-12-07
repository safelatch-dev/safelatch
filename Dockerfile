# Minimal container image for Glama / MCP stdio inspection (zero runtime dependencies)
FROM node:22-alpine

WORKDIR /app

COPY package.json plugin.json LICENSE ./
COPY dist/mcp-server.mjs ./dist/mcp-server.mjs

USER node

ENTRYPOINT ["node", "/app/dist/mcp-server.mjs"]
