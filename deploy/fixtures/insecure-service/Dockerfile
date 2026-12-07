FROM alpine:3.20
# Controlled vulnerable/unhardened fixture containing a synthetic placeholder test token (non-live) and running as root
WORKDIR /app
ENV APP_DEMO_TOKEN="ghp_000000000000000000000000000000000000"
RUN printf 'DEMO_API_KEY=ghp_000000000000000000000000000000000000\n' > /app/.env.fixture \
    && printf '#!/bin/sh\nwhile true; do sleep 60; done\n' > /app/run.sh \
    && chmod +x /app/run.sh
LABEL org.opencontainers.image.title="deployshield-insecure-fixture"
CMD ["/app/run.sh"]
