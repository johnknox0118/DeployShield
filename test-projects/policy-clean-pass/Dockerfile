FROM gcr.io/distroless/java21-debian12:nonroot@sha256:0000000000000000000000000000000000000000000000000000000000000000
WORKDIR /app
COPY pom.xml /app/pom.xml
USER 65532:65532
HEALTHCHECK CMD ["/bin/true"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
