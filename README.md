# SecFeed — Microservices Vulnerability & Security Advisory Aggregator

**SecFeed** to platforma w architekturze mikroserwisowej zbierająca podatności (CVE) oraz ostrzeżenia bezpieczeństwa z wielu źródeł (m.in. **CERT Polska / NASK**, **CISA KEV**, **Sekurak**, **The Hacker News**) w jednym miejscu, z systemem watchlist i alertów w czasie rzeczywistym.

## Architektura i komponenty

| Serwis | Port | Rola | Technologie |
|---|---|---|---|
| `eureka-server` | `8761` | Service Discovery | Spring Cloud Netflix Eureka |
| `api-gateway` | `8080` | Punkt wejścia, wersjonowanie `/api/v1` (`X-API-Version: v1`), routing `lb://`, walidacja JWT | Spring Cloud Gateway, JJWT |
| `user-service` | `8081` | Rejestracja/logowanie (BCrypt + JWT), CRUD użytkowników, Watchlisty z webhookami | Spring Boot, JPA, H2, RabbitMQ |
| `vulnerability-service` | `8082` | Katalog podatności, filtrowanie, triage, notatki analityka, eksport CSV/JSON | Spring Boot, **PostgreSQL**, **Caffeine Cache**, RabbitMQ |
| `collector-service` | `8083` | Pobieranie feedów RSS/JSON, zarządzanie własnymi źródłami RSS, normalizacja | Spring Boot, H2, **Resilience4j**, RabbitMQ |
| `notification-service` | `8084` | Dopasowanie podatności do watchlist (REST do `user-service`), alerty + webhooki Discord/Slack | Spring Boot, RabbitMQ, LoadBalancer, **Resilience4j**, H2 |
| `secfeed-ui` | `3005` | Dashboard webowy (SOC / Threat Feed) | React 18, TypeScript, Vite, Nginx |
| `postgres` | `5432` | Trwała baza danych podatności | PostgreSQL 16 |
| `rabbitmq` | `5672` / `15672` | Broker wiadomości (Topic Exchange) | RabbitMQ 3.13 Management |

## Szybkie uruchomienie (Docker Compose)

```bash
docker compose up --build -d
```

Po uruchomieniu (ok. 30–60 s przy pierwszym starcie):
- **Dashboard SecFeed UI:** http://localhost:3005
- **API Gateway:** http://localhost:8080
- **Eureka Dashboard:** http://localhost:8761
- **RabbitMQ Management:** http://localhost:15672 (`guest` / `guest`)

### Konta testowe (seedowane automatycznie)
- **Admin:** `admin@secfeed.local` / `Admin123!`
- **Analyst:** `analyst@secfeed.local` / `Analyst123!`

## Testowanie w Postmanie

Zaimportuj plik [`postman/SecFeed.postman_collection.json`](./postman/SecFeed.postman_collection.json).
1. Uruchom request **1. Auth & Users -> Login (Demo Admin)** — token JWT zapisze się automatycznie w zmiennej kolekcji `{{jwtToken}}`.
2. Przetestuj blokadę `401 Unauthorized`, CRUD podatności, statystyki **Caffeine Cache**, symulację zdarzenia **RabbitMQ** oraz wywołanie awarii dla **Resilience4j Circuit Breaker**.

## Dokumentacja do raportu zaliczeniowego

Gotowy opis architektury, przepływów i decyzji projektowych (wraz z diagramami Mermaid) znajdziesz w [`docs/RAPORT_ARCHITEKTURY.md`](./docs/RAPORT_ARCHITEKTURY.md).
