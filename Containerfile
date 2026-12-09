FROM docker.io/oven/bun:1-alpine

WORKDIR /app

# Install production dependencies from lockfile first for layer caching
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

# Copy application source
COPY src ./src

# Ensure mounted data directory exists and is writable by non-root bun user (UID 1000)
RUN mkdir -p /app/data && chown -R bun:bun /app

USER 1000:1000

ENV NODE_ENV=production
ENV DB_PATH=/app/data/seen_items.db

CMD ["bun", "run", "src/index.ts"]
