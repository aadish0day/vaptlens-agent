# ---- 1. build the static site ----
FROM node:22-alpine AS build
# not /app: the site has an app/ page, and Vite mixes up /app/app/index.html with /app/index.html
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
# public/ files keep the host's file mode; make dist readable by the nginx worker
RUN npm run build && chmod -R a+rX dist

# ---- dev: Vite with hot reload (docker compose --profile dev up dev) ----
FROM node:22-alpine AS dev
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "5173"]

# ---- API server: accounts, roles, workspaces and the audit log in PostgreSQL ----
# only the server's one dependency is installed (pg, pinned to the version in package-lock.json)
FROM node:24-alpine AS sync
WORKDIR /app
RUN npm install --no-save --no-audit --no-fund pg@8.23.1
# every file the server imports (scripts/check-image.mjs, run by npm test, checks this list)
COPY --chmod=0444 server/server.mjs server/passwords.mjs server/approvers.mjs server/scans.mjs server/facts.mjs server/derive.mjs server/derive-worker.mjs server/intel.mjs server/screens.mjs server/fold.mjs server/nessus.mjs server/zip.mjs server/csv.mjs server/shapes.mjs server/kev-bundled.json server/exploitdb-bundled.json ./
# the engine the derive worker runs, bundled from src/lib/engine.ts by npm run build
COPY --chmod=0444 --from=build /src/server/engine.bundle.mjs ./
COPY --chmod=0555 server/agents ./agents
COPY --chmod=0555 server/workflows ./workflows
COPY --chmod=0555 scripts/backup.mjs ./scripts/backup.mjs
RUN mkdir -p /data/backups && chown -R node:node /data
USER node
EXPOSE 8787
CMD ["node", "server.mjs"]

# ---- DB Studio: Postgres console (table editor, SQL, structure). Opt-in: docker compose --profile db up -d dbconsole ----
# the React page is built from the same sources as the app (src/dbconsole + @/ui), into its own folder
FROM build AS dbconsole-build
RUN npx vite build --config dbconsole/vite.config.ts

FROM node:24-alpine AS dbconsole
WORKDIR /app
# pg_dump for the "Download backup" button; a newer pg_dump dumps older servers (the postgres service is 16)
RUN apk add --no-cache postgresql18-client && npm install --no-save --no-audit --no-fund pg@8.23.1
COPY --chmod=0444 dbconsole/server.mjs dbconsole/ddl.mjs dbconsole/sqlguard.mjs dbconsole/schemadiff.mjs dbconsole/mockgen.mjs ./
COPY --from=dbconsole-build /src/dbconsole/dist ./dist
# scheduled backups land here (a named volume in docker-compose.yml; the image's owner carries into a new volume)
RUN mkdir -p /backups && chown node:node /backups
USER node
EXPOSE 5050
CMD ["node", "server.mjs"]

# ---- 2. runtime (default target): nginx serves the built files and proxies /api/ to the API server ----
FROM nginx:1.27-alpine AS runtime
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY docker/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:80/healthz || exit 1
CMD ["nginx", "-g", "daemon off;"]
