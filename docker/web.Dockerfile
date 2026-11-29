# TrustData MetaStudio — SPA build served by Nginx, which also fronts the Laravel API (FastCGI).
FROM node:22-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM nginx:1.27-alpine
COPY docker/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
# Laravel's public/index.php is needed for FastCGI routing
COPY backend/public /var/www/html/public
EXPOSE 8080
