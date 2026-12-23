# Build the Next.js download portal as static files.
FROM node:24-bookworm-slim AS site-build
WORKDIR /app/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
RUN npm run build

# Serve only the static portal. Security tools and scan execution stay on
# the user's desktop; this image does not include the API or tool workers.
FROM nginx:stable-alpine
COPY --from=site-build /app/site/out /usr/share/nginx/html
COPY deploy/nginx.conf.template /etc/nginx/templates/default.conf.template

ENV PORT=8080
EXPOSE 8080
