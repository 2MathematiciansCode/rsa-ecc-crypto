FROM nginx:1.27-alpine

# Serve the static CryptoLab demo on Cloud Run's $PORT (default 8080).
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY web/ /usr/share/nginx/html/

ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/health" || exit 1
