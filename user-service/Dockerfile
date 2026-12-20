FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /workspace
COPY pom.xml .
COPY eureka-server/pom.xml eureka-server/
COPY api-gateway/pom.xml api-gateway/
COPY user-service/pom.xml user-service/
COPY vulnerability-service/pom.xml vulnerability-service/
COPY collector-service/pom.xml collector-service/
COPY notification-service/pom.xml notification-service/
RUN mvn -B -pl user-service -am dependency:go-offline
COPY user-service/src user-service/src
RUN mvn -B -pl user-service -am package -DskipTests

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /workspace/user-service/target/*.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "app.jar"]
