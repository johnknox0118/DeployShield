FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache docker-cli cosign ca-certificates
COPY target/deployshield-scanner-runner.jar /app/runner.jar
EXPOSE 8091
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD sh -c 'wget -qO- --header="X-DeployShield-Runner-Token: $DEPLOYSHIELD_RUNNER_TOKEN" http://127.0.0.1:8091/runner/v1/health >/dev/null || exit 1'
ENTRYPOINT ["java", "-jar", "/app/runner.jar"]
