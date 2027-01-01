FROM node:24-alpine AS guard
RUN apk add --no-cache build-base
COPY guard.c /guard.c
RUN cc -O2 -fPIC -shared -Wall -Werror -I/usr/local/include/node /guard.c -o /guard.node

FROM node:24-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY *.js ./
COPY --from=guard /guard.node /app/guard.node
USER 61372:61372
CMD ["node","server.js"]
