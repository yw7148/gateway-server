# Gateway Server

Kotlin, Java 17, Spring Boot 기반의 Spring Cloud Gateway입니다. `portfolio-api.youngwon.me`로 들어온 `/api/**`와 `/admin-api/**` 요청을 포트폴리오 API에 전달합니다. API가 추가되면 포트폴리오 서버에서 경로와 메서드를 처리합니다. [Spring Cloud Gateway 라우트 규칙](https://docs.spring.io/spring-cloud-gateway/reference/5.0/spring-cloud-gateway-server-webflux/request-predicates-factories.html)

| 경로 예시 | Gateway 권한 검사 |
| --- | --- |
| `GET /api/v1/projects`, `POST /api/v1/contacts` | Gateway에서 인증을 요구하지 않습니다. |
| `/admin-api` 및 그 하위 경로 | 모든 메서드에 유효한 JWT 액세스 토큰과 `roles` 클레임의 `ADMIN` 값을 요구합니다. |

Gateway에서 인증·인가를 처리합니다. 포트폴리오 API로 보낼 때는 경로를 그대로 전달하고 `Authorization`과 `X-User-Id` 헤더를 제거합니다.

## Devhub

`devhub-api.youngwon.me`는 아래 허용 목록의 요청만 Devhub의 사설 HTTP(S) origin으로 전달합니다.

| 요청 | Gateway 권한 검사 |
| --- | --- |
| `GET /healthz` | 공개 (상태 코드만) |
| `GET` 및 `HEAD /.well-known/oauth-protected-resource/mcp` | MCP가 활성화된 경우 공개 |
| `POST /mcp`, `GET /mcp` | MCP 전용 액세스 토큰과 개인 관리자 권한 필요 |
| `GET /api/summary` | 유효한 Devhub JWT의 `roles` 배열에 `ADMIN` 필요 |
| `GET /api/tasks`, `POST /api/tasks` | 신뢰 issuer의 유효한 JWT, Devhub audience, `roles` 배열에 `ADMIN` 필요 |
| `GET /api/public/notes`, `HEAD /api/public/notes` | 공개 (게시된 공개 메모만) |
| `GET /api/notes`, `HEAD /api/notes`, `POST /api/notes` | ADMIN |
| `PUT /api/notes/{id}`, `DELETE /api/notes/{id}` | ADMIN |
| `PUT /api/{tasks 또는 notes}/{id}/publication`, `DELETE /api/{tasks 또는 notes}/{id}/publication` | ADMIN |
| `PUT /api/{tasks 또는 notes}/{id}/category` | ADMIN |
| `GET/HEAD /api/workshop`, `GET/HEAD /api/workshop/notes/{id}` | ADMIN |
| `POST /api/workshop/notes/{id}/messages`, `PUT /api/workshop/notes/{id}/read` | ADMIN |
| `PUT /api/workshop/settings`, `POST /api/workshop/scrums` | ADMIN |
| `PUT /api/workshop/scrums/{uuid}/items/{id}/decision`, `POST /api/workshop/jobs/{uuid}/retry` | ADMIN |

유효하지 않거나 누락된 액세스 토큰에는 `401`, 유효한 비관리자 토큰에는 `403`을 반환합니다. 승인된 요청의 경로, 쿼리, 메서드, 본문을 유지하며 `Authorization` 및 `X-User-Id`를 제거합니다. 허용된 프론트 오리진의 실제 응답과 인증 없는 preflight에 CORS를 적용합니다. 허용 헤더는 `Authorization`, `Content-Type`입니다. 공개 목록은 정확한 경로의 GET/HEAD만 익명 허용합니다. Devhub API가 응답하는 `Cache-Control: no-store`를 전달하며 중간 캐시에서 별도로 캐시하지 않아야 합니다.

| 환경 변수 | 기본값 |
| --- | --- |
| `DEVHUB_BASE_URL` | 미설정 (Devhub 전체 비활성) |
| `DEVHUB_HOST` | `devhub-api.youngwon.me` |
| `DEVHUB_API_AUDIENCE` | `devhub-api` |
| `DEVHUB_FRONTEND_ORIGIN` | `https://devhub.youngwon.me` |
| `DEVHUB_MCP_OWNER_SUBJECT` | 미설정 (MCP 경로 비활성) |

`DEVHUB_BASE_URL`에는 신뢰하는 사설 서비스 또는 로컬 프록시의 origin을 설정합니다. 경로, 쿼리, 인증정보가 포함된 URL은 기동 오류로 처리하며, 활성화 시 Devhub 호스트와 audience는 Portfolio 설정과 구별해야 합니다. 인증 서버는 공용 `AUTH_ISSUER_URI`, `AUTH_JWK_SET_URI`를 사용합니다. 관리자 권한은 Auth Server가 서명한 Devhub access token의 `roles` 배열에서만 확인합니다. 기존 소유자 설정은 더 이상 필요하지 않습니다.

로컬에서는 지정된 테스트 업스트림과 issuer를 실행한 뒤 예를 들어 다음처럼 Gateway를 시작합니다.

```sh
DEVHUB_BASE_URL=http://127.0.0.1:8082 \
./gradlew bootRun
```

운영에서는 홈서버 Cloudflare Tunnel에서 Devhub 호스트를 Gateway에 연결합니다. Gateway readiness는 `GET /healthz`를 사용하며, 이전 Auth Server 버전은 Devhub 토큰에 관리자 역할을 발급하지 않으므로 Auth Server를 먼저 갱신해야 합니다. 홈서버의 Devhub API 포트는 승인된 Gateway 사설 연결에만 허용하고, 실제 출발지 기준의 연결 검증이 완료된 뒤 운영 인증 전환을 합니다.

### 원격 MCP

`DEVHUB_MCP_OWNER_SUBJECT`에는 `google:<Google subject>` 형태의 개인 관리자 식별자를 Gateway와 Devhub API 양쪽에 동일하게 설정합니다. MCP를 활성화하려면 `DEVHUB_BASE_URL`과 기본 `DEVHUB_HOST`인 `devhub-api.youngwon.me`를 사용해야 합니다. 공개 MCP와 보호 리소스 메타데이터 경로는 이 호스트에서 Gateway로 연결합니다. 메타데이터와 stateless 조회 도구 응답은 같은 사설 Devhub API가 제공합니다. 인증된 `GET /mcp`에는 Devhub API가 `405`와 `Allow: POST`를 반환합니다.

Auth Server는 `https://devhub-api.youngwon.me/mcp`를 OAuth resource와 토큰의 단일 audience로 발급해야 합니다. Gateway는 공용 issuer의 서명과 유효기간, 해당 audience, 설정된 subject, `roles`의 `ADMIN`, `scope`의 `devhub:drafts:read`를 확인합니다. 토큰이 없거나 유효하지 않으면 `401`과 보호 리소스 메타데이터를 가리키는 `WWW-Authenticate`를 반환합니다. 개인 관리자에게 조회 scope가 없으면 `403`과 `insufficient_scope` 도전을 반환합니다. [MCP 인증 명세](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

Gateway는 모든 Devhub 요청에서 클라이언트가 보낸 `X-Devhub-Mcp-Subject`를 제거하고, 승인된 `/mcp` 요청에만 검증한 subject를 다시 설정합니다. Devhub API는 이 헤더를 설정된 subject와 비교합니다. `Authorization`과 `X-User-Id`는 사설 업스트림으로 전달하지 않습니다. Devhub API로의 사설 Gateway 연결 제한을 유지한 상태에서 두 MCP 경로를 활성화합니다. `/mcp`에 `Origin`이 있다면 `https://devhub-api.youngwon.me` 한 값만 허용합니다.

## 로컬 실행

1. Java 17과 로컬 Oracle DB를 준비하고 포트폴리오 저장소에서 `SERVER_ADDRESS=127.0.0.1 SPRING_PROFILES_ACTIVE=local ./gradlew bootRun`으로 실행합니다. [포트폴리오 API](https://github.com/yw7148/portfolio)
2. 인증 서버를 `local` 프로필로 실행합니다. 관리자 액세스 토큰은 인증 서버의 Authorization Code + PKCE 흐름으로 발급합니다. [인증 서버](https://github.com/yw7148/youngwon-auth-server)
3. 이 저장소에서 `./gradlew bootRun`을 실행합니다. 공개 경로는 인증 서버 없이도 포트폴리오 API에 연결할 수 있습니다.

| 환경 변수 | 기본값 |
| --- | --- |
| `GATEWAY_BIND_ADDRESS` | `127.0.0.1` |
| `GATEWAY_PORT` | `8081` |
| `PORTFOLIO_HOST` | `portfolio-api.youngwon.me` |
| `PORTFOLIO_BASE_URL` | `http://localhost:8080` |
| `AUTH_ISSUER_URI` | `http://127.0.0.1:9000` |
| `AUTH_JWK_SET_URI` | `${AUTH_ISSUER_URI}/oauth2/jwks` |
| `AUTH_API_AUDIENCE` | `portfolio-api` |

`AUTH_ISSUER_URI`와 `AUTH_API_AUDIENCE`는 인증 서버의 액세스 토큰과 일치해야 합니다. Gateway는 JWKS의 공개 키로 서명을 확인하고 `iss`, `aud`, `exp`, `sub`를 검증합니다. 누락되거나 유효하지 않은 토큰에는 `401`을, 유효한 토큰에 `ADMIN` 권한이 없으면 `403`을 반환합니다.

## 검증

```sh
./gradlew clean test bootJar
```

자동화 테스트는 실제 Gateway와 테스트용 JWKS 및 Portfolio·Devhub API로 라우팅, 서비스별 audience와 권한, CORS, 백엔드 요청의 인증 헤더 제거를 확인합니다.

`ACCESS_TOKEN`에는 로컬 인증 서버에서 발급받은 관리자 액세스 토큰을 설정합니다. 로컬 포트폴리오 API를 직접 호출하면 토큰 없이 관리자 조회를 테스트할 수 있습니다.

```sh
GATEWAY_URL=http://127.0.0.1:8081
PORTFOLIO_URL=http://127.0.0.1:8080
PORTFOLIO_HOST=portfolio-api.youngwon.me
ADMIN_PATH=/admin-api/contacts

curl --fail-with-body -H "Host: $PORTFOLIO_HOST" "$GATEWAY_URL/api/v1/projects" # 200
curl -i -H "Host: $PORTFOLIO_HOST" "$GATEWAY_URL$ADMIN_PATH" # 401
curl -i -H "Host: $PORTFOLIO_HOST" -H "Authorization: Bearer $ACCESS_TOKEN" \
  "$GATEWAY_URL$ADMIN_PATH" # 200
curl -i "$PORTFOLIO_URL$ADMIN_PATH" # 200, 로컬 포트폴리오 API
```

## Kubernetes 전환

운영에서는 `portfolio-api.youngwon.me`의 Ingress에서 `/api`와 `/admin-api`의 `Prefix` 경로를 Gateway 서비스로 연결하고, 포트폴리오 API는 `ClusterIP`로 노출합니다. 포트폴리오 Pod의 HTTP 포트에 대해 Gateway Pod에서 오는 연결만 `NetworkPolicy`로 허용하고, 클러스터에서 정책이 적용되는지 확인합니다. [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

`docker build`는 저장소의 Dockerfile로 Gateway 실행 이미지를 생성합니다. 운영 매니페스트는 [서버 GitOps 저장소](https://github.com/yw7148/server/tree/main/apps/portfolio)에서 관리합니다.

## 컨테이너 릴리스

버전 태그를 푸시하면 테스트 후 Docker Hub의 `yw7148/gateway-server`에 버전 태그와 `latest`를 게시합니다. GitHub Actions의 `prod` 환경에 `DOCKERHUB_USERNAME`과 이미지 쓰기 권한이 있는 `DOCKERHUB_TOKEN`을 설정합니다. 이미지는 `linux/amd64`와 `linux/arm64`를 지원합니다.
