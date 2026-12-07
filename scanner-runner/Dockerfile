FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY target/deployshield-scanner-runner.jar /app/runner.jar
EXPOSE 8091
HEALTHCHECK --interval=15s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8091/runner/v1/health || exit 1
ENTRYPOINT ["java", "-jar", "/app/runner.jar"]
