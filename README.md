# Gateway Server

youngwon.me의 포트폴리오와 DevHub API 요청을 호스트와 경로에 따라 전달하는 Spring Cloud Gateway입니다. 인증 서버가 로그인과 액세스 토큰 발급을 맡고, 게이트웨이는 API별 토큰과 관리자 권한을 검사합니다.

[라우팅과 권한](#라우팅과-권한) · [로컬 실행](#로컬-실행) · [검증](#검증)

클라이언트 → **Gateway Server**

- `portfolio-api.youngwon.me` → 포트폴리오 API
- `devhub-api.youngwon.me` → DevHub API

## 라우팅과 권한

| API | 공개 요청 | 관리자 요청 |
| --- | --- | --- |
| 포트폴리오 | `/api/**` (예: `GET /api/v1/projects`) | `/admin-api`와 하위 경로 전체 |
| DevHub REST API | `GET /healthz`, `GET`·`HEAD /api/public/notes` | 요약, 태스크, 메모, 워크숍 등 허용 목록에 등록된 경로와 메서드 |

표의 관리자 요청에는 인증 서버가 발급한 JWT 액세스 토큰이 필요합니다. 게이트웨이는 JWKS의 공개 키로 서명을 확인하고 `iss`, `aud`, `exp`, `sub`와 `roles`의 `ADMIN` 권한을 검사합니다. 기본 audience는 포트폴리오가 `portfolio-api`, DevHub가 `devhub-api`입니다. 백엔드로 전달할 때 요청 경로를 유지하고 `Authorization`, `X-User-Id` 헤더를 제거합니다.

- 포트폴리오 경로는 [라우팅 설정](src/main/resources/application.yml), 관리자 권한은 [보안 설정](src/main/kotlin/me/youngwon/gateway/SecurityConfiguration.kt)에서 관리합니다.
- DevHub의 [허용 목록과 CORS 정책](src/main/kotlin/me/youngwon/gateway/DevhubConfiguration.kt)은 경로와 HTTP 메서드를 함께 검사합니다. 허용된 프론트엔드 origin의 preflight는 인증 없이 처리하며, 요청 헤더는 `Authorization`과 `Content-Type`을 허용합니다. 공개 메모 응답은 백엔드의 `Cache-Control: no-store`를 그대로 전달합니다.

<details>
<summary>원격 MCP</summary>

MCP가 활성화되면 `GET`·`HEAD /.well-known/oauth-protected-resource/mcp`를 공개합니다. `POST /mcp`와 `GET /mcp`에는 MCP 전용 액세스 토큰과 개인 관리자 권한이 필요합니다.

`DEVHUB_MCP_OWNER_SUBJECT`에는 `google:<Google subject>` 형태의 개인 관리자 식별자를 Gateway와 Devhub API 양쪽에 동일하게 설정합니다. MCP를 활성화하려면 `DEVHUB_BASE_URL`과 기본 `DEVHUB_HOST`인 `devhub-api.youngwon.me`를 사용해야 합니다. 공개 MCP와 보호 리소스 메타데이터 경로는 이 호스트에서 Gateway로 연결합니다. 메타데이터와 stateless 조회 도구 응답은 같은 사설 Devhub API가 제공합니다. 인증된 `GET /mcp`에는 Devhub API가 `405`와 `Allow: POST`를 반환합니다.

Auth Server는 `https://devhub-api.youngwon.me/mcp`를 OAuth resource와 토큰의 단일 audience로 발급해야 합니다. Gateway는 공용 issuer의 서명과 유효기간, 해당 audience, 설정된 subject, `roles`의 `ADMIN`, `scope`의 `devhub:drafts:read`를 확인합니다. 토큰이 없거나 유효하지 않으면 `401`과 보호 리소스 메타데이터를 가리키는 `WWW-Authenticate`를 반환합니다. 개인 관리자에게 조회 scope가 없으면 `403`과 `insufficient_scope` 도전을 반환합니다. [MCP 인증 명세](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

Gateway는 모든 Devhub 요청에서 클라이언트가 보낸 `X-Devhub-Mcp-Subject`를 제거하고, 승인된 `/mcp` 요청에만 검증한 subject를 다시 설정합니다. Devhub API는 이 헤더를 설정된 subject와 비교합니다. `Authorization`과 `X-User-Id`는 사설 업스트림으로 전달하지 않습니다. Devhub API로의 사설 Gateway 연결 제한을 유지한 상태에서 두 MCP 경로를 활성화합니다. `/mcp`에 `Origin`이 있다면 `https://devhub-api.youngwon.me` 한 값만 허용합니다.

</details>

### Serendipity 익명 생성

`POST /api/devhub/lab/serendipity/ideas`는 기존 JSON `keywords` 세 개를 받고 성공 시 `title`, `description`, `model`을 반환합니다. 프론트는 `credentials: 'include'`를 사용합니다. Gateway는 운영의 `https://devhub.youngwon.me` 또는 `local` 프로필의 `http://localhost:5173` 한 origin에만 CORS 자격증명과 `Retry-After` 읽기를 허용합니다. 사전 요청의 허용 메서드는 `POST`, 허용 요청 헤더는 `Content-Type`입니다. 일반 `vercel.app` 프리뷰의 origin은 허용되지 않습니다.

Gateway의 Serendipity 전용 쿠키는 무작위 ID와 서명된 30일 만료 시간을 담습니다. 운영에서 `__Secure-devhub-serendipity`는 호스트 전용으로 발급되며 `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/api/devhub/lab/serendipity/`를 사용합니다. 로컬 HTTP는 같은 경로의 `devhub-serendipity-local`을 사용합니다. 쿠키가 없거나 유효하지 않으면 새 쿠키를 발급하고, 해당 요청은 캐시만 사용할 수 있습니다. 신뢰할 수 있는 방문자 IP가 없어도 캐시만 사용합니다. DevHub가 캐시 미스를 428로 반환하면 브라우저에서 수동 재시도가 필요합니다. 429의 `Retry-After`는 1초부터 31일까지의 정수 초를 전달합니다.

Serendipity 요청은 원본 쿠키, 인증 및 전달 헤더를 업스트림에 보내지 않습니다. Gateway가 검증한 브라우저와 IP의 독립 HMAC 가명값만 각각 `X-Devhub-Serendipity-Client`, `X-Devhub-Serendipity-IP`로 사설 DevHub에 보냅니다. Gateway 복제본은 동일한 전용 서명 키를 유지해야 합니다. 키 교체 시 기존 쿠키와 가명값이 바뀌므로 사용량 정책과 함께 계획해야 합니다.

서명 설정이 비어 있으면 Gateway는 생성 경로를 등록하지 않습니다. 활성 DevHub 호스트의 허용 목록에 없는 익명 요청은 기존 보안 정책에 따라 401로 거부됩니다. DevHub가 모델 비활성을 나타내는 `serendipity_disabled`를 503으로 반환하면 Gateway는 그 고정 코드만 JSON으로 응답합니다. 브라우저의 운영 기본값은 생성 호출 비활성입니다.

운영에서 `DEVHUB_SERENDIPITY_TRUSTED_PROXY_IPS`를 설정하기 전에 전용 Cloudflare Tunnel의 직전 TCP 연결 주소가 안정적으로 식별되는지, Gateway 직접 접근이 프록시에만 제한되는지, DevHub 직접 접근이 Gateway에만 제한되는지 검증합니다. 전용 edge가 방문자의 `CF-Connecting-IP`를 덮어쓰고 보존해야 합니다. 헤더를 변경할 수 있는 Worker 경로와 Pseudo IPv4의 `Overwrite Headers`는 사용하지 않습니다. Gateway는 허용한 직전 연결의 단일 IP 헤더만 읽고 Worker 표식, 복수 값 또는 잘못된 IP를 거부합니다. Ingress, Vercel 릴레이 등 신뢰 체인이 검증되지 않은 경로는 빈 설정으로 두어 캐시만 제공합니다. 프록시 및 서버에서 쿠키·원본 IP·가명 헤더를 별도로 로깅하지 않습니다. [Cloudflare 방문자 IP 헤더](https://developers.cloudflare.com/fundamentals/reference/http-headers/) · [DevHub Tunnel 구성 기록](https://github.com/yw7148/server/blob/main/docs/devhub-home-tunnel-rollout.md)

## 로컬 실행

1. JDK 17과 로컬 Oracle DB를 준비합니다. 포트폴리오 저장소에서 `SERVER_ADDRESS=127.0.0.1 SPRING_PROFILES_ACTIVE=local ./gradlew bootRun`으로 API를 실행합니다. [포트폴리오 DB 설정](https://github.com/yw7148/portfolio#local-oracle-db)
2. 이 저장소에서 `./gradlew bootRun`을 실행합니다. 게이트웨이는 기본적으로 `127.0.0.1:8081`에서 요청을 받습니다.
3. 관리자 경로를 확인하려면 인증 서버의 `local` 프로필을 실행하고 Authorization Code + PKCE로 관리자 액세스 토큰을 발급받습니다. 포트폴리오 공개 경로는 인증 서버 없이 확인할 수 있습니다. [인증 서버의 로컬 실행 및 PKCE 안내](https://github.com/yw7148/youngwon-auth-server#pkce-로그인-재현)

DevHub를 로컬에서 확인할 때는 DevHub API 또는 테스트용 프록시를 먼저 띄운 뒤 `DEVHUB_BASE_URL=http://127.0.0.1:8082 ./gradlew bootRun`을 실행합니다. 예시의 포트를 실제 로컬 백엔드에 맞춥니다.

Serendipity는 `SPRING_PROFILES_ACTIVE=local`로 Gateway를 `127.0.0.1:18780`에, DevHub를 `127.0.0.1:18781`에 연결합니다. 개발 프론트 origin과 Gateway URL에는 둘 다 `localhost`를 사용하여 쿠키의 사이트가 일치하게 합니다. `DEVHUB_SERENDIPITY_TRUSTED_PROXY_IPS`는 로컬에서 비워 두고 임시 서명 키는 실행 환경으로 전달합니다.

<details>
<summary>환경 변수와 기본값</summary>

| 환경 변수 | 기본값 |
| --- | --- |
| `GATEWAY_BIND_ADDRESS` | `127.0.0.1` |
| `GATEWAY_PORT` | `8081` |
| `PORTFOLIO_HOST` | `portfolio-api.youngwon.me` |
| `PORTFOLIO_BASE_URL` | `http://localhost:8080` |
| `AUTH_ISSUER_URI` | `http://127.0.0.1:9000` |
| `AUTH_JWK_SET_URI` | `${AUTH_ISSUER_URI}/oauth2/jwks` |
| `AUTH_API_AUDIENCE` | `portfolio-api` |
| `DEVHUB_BASE_URL` | 미설정 (DevHub 라우팅 비활성) |
| `DEVHUB_HOST` | `devhub-api.youngwon.me` |
| `DEVHUB_API_AUDIENCE` | `devhub-api` |
| `DEVHUB_FRONTEND_ORIGIN` | `https://devhub.youngwon.me` |
| `DEVHUB_MCP_OWNER_SUBJECT` | 미설정 (MCP 경로 비활성) |
| `DEVHUB_SERENDIPITY_CLIENT_KEY` | 미설정 (Serendipity 경로 비활성) |
| `DEVHUB_SERENDIPITY_TRUSTED_PROXY_IPS` | 미설정 (운영에서 캐시 전용). 검증된 직전 프록시의 정확한 숫자 IP를 쉼표로 구분 |

`DEVHUB_BASE_URL`과 `DEVHUB_FRONTEND_ORIGIN`에는 스킴, 호스트, 필요 시 포트로 구성된 HTTP(S) origin을 사용합니다. DevHub의 호스트와 audience는 각각 포트폴리오 설정과 달라야 합니다. 두 API는 issuer와 JWKS 설정을 공유합니다.

</details>

## 검증

```sh
./gradlew clean test bootJar
```

[포트폴리오 테스트](src/test/kotlin/me/youngwon/gateway/PortfolioGatewayTests.kt)와 [DevHub 테스트](src/test/kotlin/me/youngwon/gateway/DevhubGatewayTests.kt)는 로컬 테스트 백엔드와 JWKS를 사용해 라우팅, 토큰 검증, 헤더 제거와 DevHub CORS를 확인합니다.

로컬 게이트웨이에 요청할 때는 라우팅에 사용할 `Host` 헤더를 지정합니다.

```sh
gateway=http://127.0.0.1:8081
host=portfolio-api.youngwon.me

# 200
curl -i -H "Host: $host" \
  "$gateway/api/v1/projects"

# 401
curl -i -H "Host: $host" \
  "$gateway/admin-api/contacts"
```

관리자 요청은 로컬 인증 서버에서 발급받은 액세스 토큰을 `Authorization: Bearer <access_token>` 헤더에 넣어 다시 보냅니다.

- **401**이면 액세스 토큰의 유무, 만료, issuer, JWKS, 대상 API의 audience를 확인합니다.
- **403**이면 유효한 액세스 토큰의 `roles`에 `ADMIN`이 있는지 확인합니다. DevHub 브라우저 요청에서는 설정한 프론트엔드 origin, 경로, 메서드도 확인합니다.
- **라우팅 실패** 시 `Host`와 경로, 로컬 백엔드의 주소 및 기동 상태를 확인합니다. DevHub라면 `DEVHUB_BASE_URL`과 경로·메서드 허용 목록도 확인합니다.

<details>
<summary>운영 구성과 컨테이너 릴리스</summary>

포트폴리오 Ingress는 `/api`와 `/admin-api`를 Gateway로 보냅니다. 백엔드는 ClusterIP로 노출하며 NetworkPolicy로 Gateway Pod의 연결만 허용합니다. [포트폴리오 GitOps 매니페스트](https://github.com/yw7148/server/tree/main/apps/portfolio)

DevHub 호스트는 Cloudflare Tunnel을 통해 Gateway에 연결합니다. DevHub 백엔드에는 승인된 사설 연결만 허용하며, 관리자 요청에는 `ADMIN`을 담은 DevHub 액세스 토큰을 발급할 수 있는 인증 서버가 필요합니다. DevHub 호스트로 들어온 `GET /healthz`는 백엔드로 전달됩니다. 중간 프록시는 공개 메모 응답의 `Cache-Control: no-store`를 따릅니다.

[Dockerfile](Dockerfile)로 실행 이미지를 빌드합니다. 버전 태그를 푸시하면 [릴리스 워크플로](.github/workflows/ci-release.yml)가 테스트를 거쳐 Docker Hub의 `yw7148/gateway-server`에 버전 태그와 `latest`를 게시합니다. 지원 아키텍처는 `linux/amd64`와 `linux/arm64`이며, GitHub Actions의 `prod` 환경에 `DOCKERHUB_USERNAME`과 이미지 쓰기 권한이 있는 `DOCKERHUB_TOKEN`을 사용합니다.

</details>

라이선스는 미지정 상태입니다.
