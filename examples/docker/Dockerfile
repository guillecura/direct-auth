FROM node:24-alpine
WORKDIR /app
RUN npm init -y >/dev/null && npm install --omit=dev direct-auth@0.1.1 pg@8
COPY server.mjs .
USER node
EXPOSE 8787
CMD ["node", "server.mjs"]
