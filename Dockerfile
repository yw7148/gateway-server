FROM amazoncorretto:17-alpine AS build
WORKDIR /app

COPY gradlew build.gradle settings.gradle ./
COPY gradle ./gradle
COPY src ./src
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon bootJar

FROM amazoncorretto:17-alpine
WORKDIR /app
COPY --from=build /app/build/libs/*.jar /app/gateway.jar
USER 10001:10001
ENTRYPOINT ["java", "-jar", "/app/gateway.jar"]
