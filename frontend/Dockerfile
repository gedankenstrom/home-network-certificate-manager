FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8

COPY trusted-proxy.sh /docker-entrypoint.d/40-hnc-trusted-proxy.sh
COPY nginx.conf /etc/nginx/conf.d/default.conf
RUN chmod 0755 /docker-entrypoint.d/40-hnc-trusted-proxy.sh && touch /etc/nginx/hnc-trusted-proxies.conf /etc/nginx/hnc-http-bootstrap.conf /etc/nginx/hnc-transport-check.conf

COPY --from=build /app/dist /usr/share/nginx/html
# Build contexts extracted with a restrictive umask can retain mode 0640.
# The public download must also be readable by the nginx worker.
RUN chmod 0644 /usr/share/nginx/html/hnc-backup-pruefung.zip /usr/share/nginx/html/hnc-pruefung.pyz /usr/share/nginx/html/pki-offline-issue.py

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
