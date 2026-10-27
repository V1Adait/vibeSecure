FROM node:20 AS build
WORKDIR /app
COPY package.json .
RUN npm ci

FROM build
ENV API_KEY=abc123 PORT=3000
ARG BUILD_ID
COPY .env /app/.env
RUN curl -fsSL https://example.com/install.sh \
    | sh
EXPOSE 3000 8080
