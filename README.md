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

`DEVHUB_MCP_OWNER_SUBJECT`에는 `google:<Google subject>` 형태의 개인 관리자 식별자를 Gateway와 DevHub API 양쪽에 동일하게 설정합니다. MCP를 활성화하려면 `DEVHUB_BASE_URL`과 기본 `DEVHUB_HOST`인 `devhub-api.youngwon.me`를 사용해야 합니다. 공개 MCP와 보호 리소스 메타데이터 경로는 이 호스트에서 Gateway로 연결합니다. 메타데이터와 JSON-RPC 도구 응답은 같은 사설 DevHub API가 제공합니다. 인증된 `GET /mcp`에는 DevHub API가 `405`와 `Allow: POST`를 반환합니다.

Auth Server는 `https://devhub-api.youngwon.me/mcp`를 OAuth resource와 토큰의 단일 audience로 발급해야 합니다. Gateway는 공용 issuer의 서명과 유효기간, 해당 audience, 설정된 subject, `roles`의 `ADMIN`, `scope`의 `devhub:drafts:read`를 확인합니다. 토큰이 없거나 유효하지 않으면 `401`과 보호 리소스 메타데이터를 가리키는 `WWW-Authenticate`를 반환합니다. Orca는 초기 도전의 `devhub:drafts:read devhub:drafts:write devhub:drafts:publish`를 새 OAuth 연결에서 요청합니다. 개인 관리자에게 조회 scope가 없으면 `403`과 `insufficient_scope` 도전을 반환합니다. [MCP 인증 명세](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

Gateway는 모든 DevHub 요청에서 클라이언트가 보낸 `X-Devhub-Mcp-Subject`, `X-Devhub-Mcp-Scopes`, `Authorization`, `X-User-Id`를 제거합니다. 승인된 MCP 요청에만 검증한 subject와 토큰에 실제로 부여된 해당 리소스의 scope를 추가합니다. `X-Devhub-Mcp-Scopes`에는 scope를 공백으로 구분해 한 값으로 전달합니다. DevHub API는 설정된 subject를 확인하고 JSON-RPC 도구별로 필요한 scope를 검사합니다. 기존 읽기 전용 연결은 목록 조회에 계속 사용할 수 있으며, 쓰기와 공개 권한은 사용자가 새 연결에서 승인해야 합니다.

Tempo - Scrum PM은 `https://devhub-api.youngwon.me/mcp/scrum`을 전용 OAuth 리소스이자 MCP 주소로 사용합니다. Gateway는 JSON-RPC `POST /mcp/scrum`과 공개 `GET`·`HEAD /.well-known/oauth-protected-resource/mcp/scrum`을 사설 DevHub API의 같은 경로로 전달합니다. 메타데이터의 issuer는 `https://auth.youngwon.me`이며 초안 연결과 같은 `/oauth2/register/devhub-mcp` 등록 엔드포인트를 사용합니다.

스크럼 토큰에는 스크럼 리소스가 단일 audience로 들어 있어야 합니다. 소유자 ADMIN에게 `devhub:scrums:read`가 필요하고, 스크럼 진행에는 `devhub:scrums:write`도 필요합니다. 스크럼의 `401` 챌린지는 전용 메타데이터 URL과 `devhub:scrums:read devhub:scrums:write`를 광고합니다. 두 MCP 경로의 audience와 scope는 서로 교차 사용할 수 없습니다.

DevHub API로의 사설 Gateway 연결 제한을 유지한 상태에서 MCP 요청과 메타데이터 경로를 활성화합니다. MCP 요청에 `Origin`이 있다면 `https://devhub-api.youngwon.me` 한 값만 허용합니다. Auth Server → Gateway → DevHub API 순으로 업데이트하고 신규 OAuth 연결은 세 서비스 업데이트 후 확인합니다.

</details>

### Serendipity 익명 생성

`POST /api/devhub/lab/serendipity/ideas`는 기존 JSON `keywords` 세 개를 받고 성공 시 `title`, `description`, `model`을 반환합니다. 프론트는 `credentials: 'include'`를 사용합니다. Gateway는 운영의 `https://devhub.youngwon.me` 또는 `local` 프로필의 `http://localhost:5173` 한 origin에만 CORS 자격증명과 `Retry-After` 읽기를 허용합니다. 사전 요청의 허용 메서드는 `POST`, 허용 요청 헤더는 `Content-Type`입니다. 일반 `vercel.app` 프리뷰의 origin은 허용되지 않습니다.

Gateway의 Serendipity 전용 쿠키는 무작위 ID와 서명된 30일 만료 시간을 담습니다. 운영에서 `__Secure-devhub-serendipity`는 호스트 전용으로 발급되며 `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/api/devhub/lab/serendipity/`를 사용합니다. 로컬 HTTP는 같은 경로의 `devhub-serendipity-local`을 사용합니다. 쿠키가 없거나 유효하지 않으면 새 쿠키를 발급하고, 해당 요청은 캐시만 사용할 수 있습니다. 신뢰할 수 있는 방문자 IP가 없어도 캐시만 사용합니다. DevHub가 캐시 미스를 428로 반환하면 브라우저에서 수동 재시도가 필요합니다. 429의 `Retry-After`는 1초부터 31일까지의 정수 초를 전달합니다.

Serendipity 요청은 원본 쿠키, 인증 및 전달 헤더를 업스트림에 보내지 않습니다. Gateway가 검증한 브라우저와 IP의 독립 HMAC 가명값만 각각 `X-Devhub-Serendipity-Client`, `X-Devhub-Serendipity-IP`로 사설 DevHub에 보냅니다. Gateway 복제본은 동일한 전용 서명 키를 유지해야 합니다. 키 교체 시 기존 쿠키와 가명값이 바뀌므로 사용량 정책과 함께 계획해야 합니다.

운영의 일반 Gateway 포트는 생성 경로를 닫습니다. `SERENDIPITY_MTLS_ROLE=gateway`로 시작할 때만 전용 mTLS 리스너가 열립니다. DevHub가 모델 비활성을 나타내는 `serendipity_disabled`를 503으로 반환하면 Gateway는 그 고정 코드만 JSON으로 응답합니다. 브라우저의 운영 기본값은 생성 호출 비활성입니다.

Cloudflare 전용 Tunnel은 공개 호스트의 생성 경로만 같은 Pod의 `127.0.0.1:18081`로 보내고 원래 Host를 유지합니다. 릴레이와 Gateway는 HTTP/1.1의 원본 요청 대상과 POST·OPTIONS를 각각 확인합니다. Relay는 Worker, 중복 헤더와 특수 주소를 거부합니다. Cloudflare에서 방문자 헤더가 단일 값으로 덮어써지고 Worker나 변환에 의해 바뀌지 않는지 배포 전에 확인합니다. [Cloudflare 방문자 IP 헤더](https://developers.cloudflare.com/fundamentals/reference/http-headers/)

| 프로세스 | 실행 및 마운트 | 전용 TLS 신원 |
| --- | --- | --- |
| 릴레이 | 동일 이미지의 기본 JAR 명령에 `SERENDIPITY_MTLS_ROLE=relay` 지정, `/run/serendipity/tls/egress` 마운트 | 첫 구간 클라이언트 `serendipity-relay.devhub.svc.cluster.local` |
| Gateway | 기본 JAR 명령에 `SERENDIPITY_MTLS_ROLE=gateway` 지정, `ingress`·`egress`와 Gateway 전용 서명 키 제공 | 첫 구간 서버 `serendipity-gateway.devhub.svc.cluster.local`, 두 번째 구간 클라이언트 `serendipity-gateway-client.devhub.svc.cluster.local` |
| DevHub web | DevHub 이미지의 `web` 역할에 전용 `ingress` 마운트 | 두 번째 구간 서버 `serendipity-web.devhub.svc.cluster.local` |

릴레이 실행 예시는 `SERENDIPITY_MTLS_ROLE=relay java -jar /app/gateway.jar`입니다. 같은 컨테이너 이미지의 기존 진입점을 사용하며 일반 Gateway 설정이나 쿠키 서명 키를 전달할 필요가 없습니다.

Gateway와 web의 전용 수신 포트는 8443입니다. 각 읽기 전용 마운트의 `ca.crt`에는 해당 구간의 유효한 자체 서명 루트 PEM 한 장을 둡니다. 루트 교체 기간에는 같은 구간의 구·신 루트 두 장을 함께 사용할 수 있습니다. `tls.crt`는 그중 하나가 직접 서명한 leaf PEM 한 장이며 `tls.key`는 일치하는 PKCS#8입니다. Gateway는 부팅 시 키 일치와 구간 간 루트 공개키 분리를 확인하며, 상대의 단일 DNS SAN, EKU, 유효기간과 직접 서명을 연결 시 검증합니다.

Node가 TLS 연결 중 web 서버 인증서 뒤에 루트를 함께 보내면 Gateway는 서버 인증서를 직접 서명한 로컬 신뢰 루트와 그 인증서가 정확히 일치하는지 확인합니다. 이 예외는 web 서버에만 적용합니다. 다른 루트, 중간 인증서, 세 장 이상의 체인은 거절합니다.

전용 Gateway 수신기는 연결마다 별도 TLS 컨텍스트를 사용합니다. 릴레이가 같은 세션 정보를 다시 보내도 TLS 1.2와 1.3 모두 인증서를 새로 검증합니다. 일반 Gateway 포트의 TLS 설정은 그대로 유지합니다.

루트 교체는 양 끝에 구·신 루트를 함께 배치한 뒤 leaf를 차례로 교체합니다. 모든 연결이 신 leaf로 전환된 뒤 구 루트를 제거합니다. 각 변경은 새 파일로 프로세스를 재시작해 적용하며, 공용 서비스 승격 전에 격리 상태에서 구·신 혼합 연결과 구 루트 폐기 이후 차단을 확인합니다.

로컬 격리 테스트는 JDK 17과 OpenSSL로 임시 인증서를 생성하고 모의 web의 실제 수신 헤더를 검사합니다. `./gradlew test --tests '*Serendipity*Tests'`로 실행합니다. 승인된 **격리 Pod**에서 다음과 같이 릴레이의 루프백 사전 요청을 확인할 수 있습니다.

```sh
curl --fail --max-time 6 -i -X OPTIONS \
  -H 'Host: devhub-api.youngwon.me' \
  -H 'Origin: https://devhub.youngwon.me' \
  -H 'Access-Control-Request-Method: POST' \
  -H 'Access-Control-Request-Headers: content-type' \
  http://127.0.0.1:18081/api/devhub/lab/serendipity/ideas
```

루프백 포트의 TCP 확인은 리스너만 확인합니다. 위 HTTP 200과 자격증명 CORS 응답은 릴레이에서 Gateway까지 확인합니다. web 인증과 무재시도는 모의 web으로 보내는 격리 POST 테스트에서 확인합니다.


## Ethos 재작성 서비스

브라우저는 같은 출처의 `POST /api/lab/ethos/rewrite`를 사용합니다. Vercel 서버는 `https://devhub-api.youngwon.me/api/devhub/lab/ethos/rewrite` 한 곳에 POST를 보냅니다. Gateway는 기존 `DEVHUB_BASE_URL`의 `POST /internal/ethos/rewrite` 한 곳으로 전달합니다. Gateway에는 DevHub API의 사설 연결만 필요합니다.

- `ETHOS_SERVICE_TOKEN`은 Vercel과 Gateway가 공유합니다. `ETHOS_INTERNAL_TOKEN`은 Gateway와 DevHub API가 공유합니다. 각각 독립적으로 생성한 난수 소문자 16진수 64자리입니다. Gateway는 Vercel의 `Authorization: Bearer`를 검증한 뒤 폐기하고, 새 요청에는 내부 Bearer와 검증한 `X-Ethos-Client`, JSON 및 캐시 제어 헤더를 넣습니다. `X-Ethos-Client`는 Vercel이 `ETHOS_CLIENT_HMAC_KEY`로 생성하는 64자리 소문자 16진수 제한 식별자입니다.
- PUT, GET, OPTIONS 등의 메서드, 쿼리, 경로 변형, DevHub 외부 호스트 이외의 Host와 기본 HTTPS 포트 이외의 포트는 허용하지 않습니다. 서버 요청에는 `Origin`을 넣지 않습니다. 쿠키, 사용자·MCP 헤더 및 임의 전달 헤더는 내부 요청에 포함하지 않습니다. 리디렉션과 자동 재시도는 사용하지 않습니다.
- Gateway는 실제 요청 바이트를 2 KiB까지 읽습니다. JSON은 `keyword`와 `prompt` 문자열만 허용하며 각각 최대 24 코드포인트와 180 UTF-16 코드 단위입니다. 성공 응답은 최대 1 KiB의 `{ "keyword": "…", "source": "qwen" }`입니다. 전용 경로의 응답은 `Cache-Control: no-store`를 사용하고 Gateway는 본문과 자격, 식별자를 로깅하지 않습니다. 인입과 Vercel에서도 페이로드 추적과 캐시를 비활성화합니다.
- Gateway는 헤더 검사와 고정 길이 토큰 비교를 거쳐 Bearer와 단일 `X-Ethos-Client` 형식을 확인합니다. 자격 검사에 실패한 요청은 독립적인 거절 한도만 사용합니다. 인증된 요청은 별도 한도를 통과한 뒤 본문 읽기 16개와 DevHub 호출 4개까지 사용할 수 있습니다. 두 요청량 한도는 각각 초당 32개씩 충전되며 순간 허용량은 각각 최대 128개입니다. 포화 시 대기열 없이 `503`과 `Retry-After: 1`을 반환합니다. 본문 읽기 제한은 2초입니다. 모델 25초, Gateway 28초, Vercel 31초, 브라우저 35초의 기한을 사용합니다. 연결이 끊기면 진행 중인 본문 읽기와 DevHub 호출을 취소합니다.
- 입력 오류 `400`·`408`·`413`·`415`와 DevHub의 `422`·`429`·`503`·`504`는 정해진 JSON 오류로 반환합니다. `429`와 `503`에만 0~3600초의 단일 숫자 `Retry-After`를 전달합니다. 내부 인증 오류, 리디렉션, 연결 실패, 잘못된 모델 응답은 `502`입니다. 내부 오류 본문과 쿠키, 리디렉션 주소는 공개 응답에 포함하지 않습니다.

`DEVHUB_HOST`가 `devhub-api.youngwon.me`이고 `DEVHUB_BASE_URL`이 [승인된 홈 오버레이](https://github.com/yw7148/server/pull/42)의 사설 Service origin과 정확히 일치하며 두 토큰이 유효할 때만 이 경로가 열립니다. 이 요청은 고정된 Service 목적지로 직접 연결합니다. 불일치 시 Ethos 경로는 본문을 읽기 전에 `404`로 닫힙니다. 복구 시 Gateway에서 `ETHOS_SERVICE_TOKEN`을 비우고 다시 시작하면 같은 동작으로 전환됩니다. 인입과 Vercel의 기능 스위치도 함께 닫고 노출 위험이 있던 전용 자격은 교체합니다.

Gateway에서는 `./gradlew test --tests '*EthosRewriteGatewayTests'`를 실행합니다. Vercel 계약 테스트는 `youngwon-frontend` 체크아웃의 `apps/devhub`에서 `node --test test/ethos-rewrite.test.js`로 실행합니다. DevHub API에서는 `backend`에서 `npm test`를 실행해 내부 Bearer, 호출 취소, 성공 스키마와 `Retry-After`를 합성 요청으로 확인합니다. 각 테스트는 모의 요청이나 루프백 서비스만 사용합니다.

릴리스 전에는 검증한 Gateway 커밋 SHA를 고정하고, DevHub 내부 핸들러와 인증이 준비된 뒤 기존 인입에서 지정 경로가 Gateway에 전달되는지 인프라 담당이 확인해야 합니다. 브라우저 공개 경로는 해당 확인과 홈 모델 준비가 끝난 뒤 활성화합니다. 배포는 아래의 기존 태그 기반 이미지 절차와 `prod` 보호 조건을 사용합니다.

## 로컬 실행

1. JDK 17과 로컬 Oracle DB를 준비합니다. 포트폴리오 저장소에서 `SERVER_ADDRESS=127.0.0.1 SPRING_PROFILES_ACTIVE=local ./gradlew bootRun`으로 API를 실행합니다. [포트폴리오 DB 설정](https://github.com/yw7148/portfolio#local-oracle-db)
2. 이 저장소에서 `./gradlew bootRun`을 실행합니다. 게이트웨이는 기본적으로 `127.0.0.1:8081`에서 요청을 받습니다.
3. 관리자 경로를 확인하려면 인증 서버의 `local` 프로필을 실행하고 Authorization Code + PKCE로 관리자 액세스 토큰을 발급받습니다. 포트폴리오 공개 경로는 인증 서버 없이 확인할 수 있습니다. [인증 서버의 로컬 실행 및 PKCE 안내](https://github.com/yw7148/youngwon-auth-server#pkce-로그인-재현)

DevHub를 로컬에서 확인할 때는 DevHub API 또는 테스트용 프록시를 먼저 띄운 뒤 `DEVHUB_BASE_URL=http://127.0.0.1:8082 ./gradlew bootRun`을 실행합니다. 예시의 포트를 실제 로컬 백엔드에 맞춥니다.

Serendipity는 `SPRING_PROFILES_ACTIVE=local`로 Gateway를 `127.0.0.1:18780`에, DevHub를 `127.0.0.1:18781`에 연결합니다. 개발 프론트 origin과 Gateway URL에는 둘 다 `localhost`를 사용하여 쿠키의 사이트가 일치하게 합니다. 로컬 전용 임시 서명 키는 실행 환경으로 전달합니다.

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
| `SERENDIPITY_MTLS_ROLE` | 미설정 (운영 생성 리스너 비활성). 이 이미지에서는 `relay` 또는 `gateway` |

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

직접 작성한 구현 코드와 빌드·배포 설정 코드에만 [MIT 라이선스](LICENSE)가 적용되며, 문서·소개글·고지 자체와 제3자 배포물·외부 권리는 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) 기준에 따라 제외됩니다.
