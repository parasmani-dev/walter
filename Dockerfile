FROM node:22-alpine AS build
WORKDIR /src
COPY backend/src ./backend/src
COPY backend/test ./backend/test
COPY package.json ./
COPY backend/package*.json ./backend/
COPY frontend ./frontend
COPY scripts/build.mjs ./scripts/build.mjs
RUN node scripts/build.mjs

FROM node:22-alpine
WORKDIR /app
COPY --from=build /src/dist/ ./
ENV NODE_ENV=production PORT=3000 WALTER_DATA_DIR=/var/lib/walter
RUN mkdir -p /var/lib/walter && chown node:node /var/lib/walter
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "backend/src/index.mjs"]
