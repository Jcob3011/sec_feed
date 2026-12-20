# Raport Architektoniczny — SecFeed
**Przedmiot:** Microservices-based web application development  
**Temat projektu:** SecFeed — platforma agregacji podatności (CVE) i biuletynów bezpieczeństwa w architekturze mikroserwisowej

---

## 1. Cel projektu i problem biznesowy

Specjaliści ds. bezpieczeństwa (SOC / DevSecOps) oraz administratorzy muszą na co dzień monitorować dziesiątki rozproszonych źródeł: biuletyny **CERT Polska (NASK)**, katalog aktywnie wykorzystywanych podatności **CISA KEV**, bazę **NVD** oraz branżowe portale (**Sekurak**, **The Hacker News**).

**SecFeed** rozwiązuje ten problem, agregując i normalizując wpisy z wielu źródeł w jednym centralnym katalogu, umożliwiając:
- szybkie wyszukiwanie, filtrowanie, notatki analityka oraz eksport raportów (**CSV / JSON**),
- dynamiczne dodawanie i przełączanie własnych źródeł RSS/JSON z panelu,
- definiowanie osobistych reguł **Watchlist** z opcjonalnymi webhookami **Discord / Slack**,
- otrzymywanie automatycznych **alertów w czasie rzeczywistym** za pośrednictwem asynchronicznej kolejki wiadomości **RabbitMQ**.

---

## 2. Architektura systemu

System składa się z 6 mikroserwisów napisanych w **Java 17 / Spring Boot 3.3 / Spring Cloud 2023.0**, aplikacji frontendowej (**React + TypeScript + Nginx**), bazy **PostgreSQL** oraz brokera **RabbitMQ**. Całość została skonteneryzowana z użyciem **Docker** i **Docker Compose**.

```mermaid
flowchart LR
    UI["SecFeed UI (React + Nginx :3005)"] --> GW["API Gateway (:8080)\nJWT Filter + Routing"]
    PM["Postman / REST Client"] --> GW

    GW -->|lb://user-service| US["User Service (:8081)\nH2 + JWT + Watchlists"]
    GW -->|lb://vulnerability-service| VS["Vulnerability Service (:8082)\nPostgreSQL + Caffeine Cache"]
    GW -->|lb://collector-service| CS["Collector Service (:8083)\nRSS/JSON + Resilience4j"]
    GW -->|lb://notification-service| NS["Notification Service (:8084)\nH2 + Resilience4j"]

    US -.-> EU["Eureka Server (:8761)"]
    VS -.-> EU
    CS -.-> EU
    NS -.-> EU
    GW -.-> EU

    EXT["Zewnętrzne źródła\n(CERT.PL, CISA KEV, Sekurak, THN)"] -->|HTTP + Circuit Breaker| CS
    CS -->|vulnerability.discovered| RMQ["RabbitMQ\nsecfeed.events.exchange"]
    US -->|user.registered| RMQ
    VS -->|vulnerability.created| RMQ

    RMQ -->|ingest queue| VS
    RMQ -->|alert queues| NS
    NS -->|REST lb:// + Circuit Breaker| US
    VS --> PG[("PostgreSQL :5432")]
```

---

## 3. Realizacja wymagań projektowych

| Koncepcja z instrukcji | Status | Implementacja w SecFeed |
|---|---|---|
| **1. Basic Microservice Creation** | Wymagane ✅ | `user-service` – pełny CRUD użytkowników, walidacja DTO, globalna obsługa błędów (`@RestControllerAdvice`). |
| **2. Data Persistence and Caching** | Wymagane ✅ | `vulnerability-service` – trwałość w **PostgreSQL**, indeks unikalny `externalId` (deduplikacja), **Caffeine Cache** (`@Cacheable`, `@CacheEvict`, `recordStats`) + endpoint `/api/vulnerabilities/cache-stats`. |
| **3. Service Discovery Integration** | Wymagane ✅ | `eureka-server` na porcie `8761`; wszystkie mikroserwisy oraz brama rejestrują się automatycznie (`@EnableDiscoveryClient`). |
| **4. API Gateway Setup** | Wymagane ✅ | `api-gateway` (Spring Cloud Gateway) jako jedyny punkt wejścia (`:8080`), dynamiczny routing `lb://`, konfiguracja CORS, blokada ścieżek `/api/internal/**` (`403 Forbidden`). |
| **5. Inter-Service Communication** | Wymagane ✅ | **Asynchroniczna (RabbitMQ):** `TopicExchange` (`secfeed.events.exchange`) z 3 trwałymi kolejkami (`ingest`, `vulnerability alerts`, `user alerts`). **Synchroniczna (REST):** `notification-service` pobiera aktywne watchlisty z `user-service` przez `@LoadBalanced RestTemplate`. |
| **6. Containerize Microservices** | Wymagane ✅ | Multi-stage `Dockerfile` (Maven + `eclipse-temurin:17-jre`) dla każdego serwisu, `healthcheck` na `/actuator/health`, pełna orkiestracja w `docker-compose.yml` z dedykowaną siecią `secfeed-net`. |
| **8. Authentication & Authorization** | Dodatkowe ✅ | Bezstanowe tokeny **JWT (HMAC-SHA256)** wystawiane w `user-service` (hasła hashowane **BCrypt**), weryfikowane centralnie w `JwtAuthenticationFilter` w `api-gateway` z propagacją nagłówków `X-User-Id`, `X-User-Email`, `X-User-Role`. |
| **9. Resilience & Fault Tolerance** | Dodatkowe ✅ | **Resilience4j** (`@CircuitBreaker` + `@Retry` + `fallbackMethod`) zamiast wycofanego Netflix Hystrix: (1) w `collector-service` chroni przed niedostępnością zewnętrznych feedów, (2) w `notification-service` zapewnia regułę awaryjną dla alertów `CRITICAL`, gdy `user-service` nie odpowiada. |
| **15. API Versioning** | Dodatkowe ✅ | Spójne wersjonowanie URI (`/api/v1/**`) we wszystkich mikroserwisach i bramie API oraz nagłówek odpowiedzi `X-API-Version: v1` dodawany przez `api-gateway`. |

---

## 4. Przepływ danych (Sequence Diagram)

```mermaid
sequenceDiagram
    participant C as Collector Service
    participant R as RabbitMQ (Topic Exchange)
    participant V as Vulnerability Service
    participant N as Notification Service
    participant U as User Service

    C->>C: Pobranie feedu RSS/JSON (Resilience4j CB)
    C->>R: Publikacja VulnerabilityEvent (vulnerability.discovered)
    par Zapis do katalogu
        R->>V: Dostarczenie do secfeed.vulnerabilities.ingest.queue
        V->>V: Deduplikacja po externalId + zapis w PostgreSQL + evict Caffeine Cache
    and Generowanie alertow
        R->>N: Dostarczenie do secfeed.notifications.vulnerability.queue
        N->>U: GET http://user-service/api/internal/watchlists (Resilience4j CB)
        U-->>N: Lista aktywnych reguł Watchlist
        N->>N: Dopasowanie (keyword + minSeverity + source) -> zapis alertu + log w konsoli
    end
```

---

## 5. Kluczowe decyzje projektowe i bezpieczeństwo

1. **Database-per-Service:** `vulnerability-service` posiada własną relacyjną bazę PostgreSQL zoptymalizowaną pod wyszukiwanie i trwałość danych, natomiast `user-service` i `notification-service` mają odizolowane bazy H2 (brak współdzielonej bazy i sprzężeń między schematami).
2. **Event-Driven Decoupling (Topic Exchange):** `collector-service` nie zna ani `vulnerability-service`, ani `notification-service`. Publikuje zdarzenia na RabbitMQ, co pozwala łatwo dodać kolejnych konsumentów (np. integrację z Slackiem/Jira) bez modyfikacji producenta.
3. **Ochrona XXE przy parsowaniu RSS/Atom:** Parser XML w `collector-service` wyłącza deklaracje DOCTYPE oraz zewnętrzne encje XML, zabezpieczając system przed podatnością XML External Entity (XXE).
4. **Resilience4j zamiast Netflix Hystrix:** Hystrix został usunięty ze Spring Cloud dla Spring Boot 3; użycie Resilience4j zapewnia pełną zgodność ze współczesnym ekosystemem i live metryki w `/actuator/circuitbreakers` oraz `/api/collector/status`.
5. **Niezawodność prezentacji (Tryb symulacji):** Oprócz realnego pobierania z CERT Polska, CISA KEV, Sekurak i The Hacker News, `collector-service` udostępnia endpointy `/api/collector/simulate` oraz `/api/collector/test-failure`, co pozwala w 100% deterministycznie zademonstrować przepływ RabbitMQ oraz otwarcie Circuit Breakera.
