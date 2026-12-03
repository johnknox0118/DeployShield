FROM eclipse-temurin:21-jdk-alpine AS builder
WORKDIR /build
COPY pom.xml .

FROM gcr.io/distroless/java21-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000
WORKDIR /app
USER 65532:65532
HEALTHCHECK CMD ["/bin/true"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
