# Third-Party Notices and License Scope (`yw7148/gateway-server`)

이 문서는 `yw7148/gateway-server` 저장소의 MIT 라이선스 적용 범위와
저장소에 포함된 제3자 배포물·외부 의존성·상표 권리 고지를 정리합니다.

## 1. MIT 라이선스 적용 범위 (직접 작성분)

루트 `LICENSE`의 MIT 라이선스(`Copyright (c) 2026 Youngwon (yw7148)`)는 저장소 작성자(`Youngwon`, GitHub 계정 `yw7148`, 2026년 커밋 기준)가 직접 작성한 아래 파일에 적용됩니다.

- `src/**` (`src/main/kotlin/**`, `src/main/resources/**`, `src/test/kotlin/**`)
- `build.gradle`, `settings.gradle`
- `Dockerfile`
- `.github/workflows/ci-release.yml`
- `README.md`, `.gitignore`, `.gitattributes`

---

## 2. 저장소에 포함된 제3자 배포물 (원래 고지 보존)

아래 파일은 Gradle Wrapper 배포물로서 원래의 저작권 및 **Apache License 2.0** 고지가 그대로 보존되며, MIT 라이선스로 재라이선스되지 않습니다.

| 경로 | 원래 저작권 고지 | 라이선스 |
| --- | --- | --- |
| `gradlew` | `Copyright © 2015-2021 the original authors.` | Apache License 2.0 (`SPDX-License-Identifier: Apache-2.0`) |
| `gradlew.bat` | `Copyright 2015 the original author or authors.` | Apache License 2.0 (`SPDX-License-Identifier: Apache-2.0`) |
| `gradle/wrapper/gradle-wrapper.jar` | Gradle Wrapper 바이너리 (`META-INF/LICENSE` 포함) | Apache License 2.0 |
| `gradle/wrapper/gradle-wrapper.properties` | Gradle 8.14.4 Wrapper 설정 | Apache License 2.0 (Gradle 배포물 일부) |

위 파일 내부에 포함된 원래의 저작권 문구, Apache License 2.0 고지 및 `META-INF/LICENSE`는 수정하거나 삭제하지 않고 원본 그대로 유지합니다.

---

## 3. 외부 의존성, 컨테이너 베이스 이미지 및 CI 도구 (MIT 부여 범위 제외)

저장소에 소스 코드가 직접 포함되지 않고 빌드·실행·배포 시 참조되는 외부 구성 요소는 본 저장소의 MIT 라이선스 부여 대상이 아니며, 각 업스트림 라이선스 및 이용 약관을 따릅니다.

- **빌드·런타임 라이브러리 (`build.gradle`)**: Spring Boot (`4.0.10`), Spring Cloud (`2025.1.5`), Kotlin (`2.2.21`), JUnit Platform 등
- **컨테이너 베이스 이미지 (`Dockerfile`)**: `amazoncorretto:17-alpine`
- **GitHub Actions (`.github/workflows/ci-release.yml`)**: `actions/checkout@v4`, `actions/setup-java@v4`, `gradle/actions/setup-gradle@v4`, `docker/setup-qemu-action@v3`, `docker/setup-buildx-action@v3`, `docker/login-action@v3`, `docker/build-push-action@v6`

---

## 4. 상표 및 외부 서비스 명칭 제외

문서·설정·코드에 언급된 제3자 제품, 서비스, 프로토콜 및 상표 명칭(Google, Oracle, Docker Hub, Cloudflare, GitHub, Gradle, Spring, Kotlin, Amazon Corretto, Model Context Protocol/MCP 등)은 각 권리자의 자산입니다. MIT 라이선스는 어떠한 상표권, 상호권 또는 공식 보증·제휴 권리도 부여하지 않습니다.
