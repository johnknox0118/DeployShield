FROM node:20.18.1-alpine
RUN adduser -D -u 10001 appuser
WORKDIR /app
RUN chown -R appuser:appuser /app
USER appuser
EXPOSE 3000
CMD ["node", "server.js"]
