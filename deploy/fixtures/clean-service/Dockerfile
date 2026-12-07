FROM alpine:3.20
RUN adduser -D -u 10001 appuser
WORKDIR /app
RUN printf '#!/bin/sh\necho "DeployShield Clean Fixture Service v1.0 (harmless demo container)"\nwhile true; do sleep 60; done\n' > /app/run.sh \
    && chmod +x /app/run.sh \
    && chown -R appuser:appuser /app
USER 10001
LABEL org.opencontainers.image.title="deployshield-clean-fixture" \
      org.opencontainers.image.vendor="DeployShield Final Year Project"
CMD ["/app/run.sh"]
