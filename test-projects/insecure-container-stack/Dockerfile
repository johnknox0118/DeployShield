FROM ubuntu:latest
ARG DB_PASSWORD=synthetic-insecure-default
ADD https://example.invalid/bootstrap.tar.gz /tmp/bootstrap.tar.gz
RUN chmod 777 /tmp/bootstrap.tar.gz && curl -sSL https://example.invalid/install.sh | sh
USER root
WORKDIR /app
CMD ["sleep", "infinity"]
