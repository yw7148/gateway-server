# Gateway Server

Kotlin, Java 17, Spring Boot 기반의 Spring Cloud Gateway입니다. `portfolio-api.youngwon.me`로 들어온 `/api/**`와 `/admin-api/**` 요청을 포트폴리오 API에 전달합니다. API가 추가되면 포트폴리오 서버에서 경로와 메서드를 처리합니다. [Spring Cloud Gateway 라우트 규칙](https://docs.spring.io/spring-cloud-gateway/reference/5.0/spring-cloud-gateway-server-webflux/request-predicates-factories.html)

| 경로 예시 | Gateway 권한 검사 |
| --- | --- |
| `GET /api/v1/projects`, `POST /api/v1/contacts` | Gateway에서 인증을 요구하지 않습니다. |
| `/admin-api` 및 그 하위 경로 | 모든 메서드에 유효한 JWT 액세스 토큰과 `roles` 클레임의 `ADMIN` 값을 요구합니다. |

Gateway에서 인증·인가를 처리합니다. 포트폴리오 API로 보낼 때는 경로를 그대로 전달하고 `Authorization`과 `X-User-Id` 헤더를 제거합니다.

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

자동화 테스트는 실제 Gateway와 테스트용 JWKS 및 포트폴리오 API로 라우팅, 관리자 인증·인가, 백엔드 요청의 인증 헤더 제거를 확인합니다.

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
