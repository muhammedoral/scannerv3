FROM node:22-alpine

WORKDIR /app
COPY server.js ./

ENV PORT=8081
EXPOSE 8081
USER node

CMD ["node", "server.js"]
