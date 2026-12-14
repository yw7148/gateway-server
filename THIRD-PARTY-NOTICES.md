# Third-Party Notices and License Scope (`yw7148/gateway-server`)

이 문서는 `yw7148/gateway-server` 저장소의 MIT 라이선스 적용 범위와
제3자 배포물·외부 구성 요소·상표 권리 고지를 정리합니다.

## 1. MIT 라이선스 적용 범위 (자작 구현·빌드 코드 한정)

루트 `LICENSE`의 MIT 라이선스(`Copyright (c) 2026 Youngwon (yw7148)`)는 작성자(`Youngwon`, GitHub 계정 `yw7148`, 2026년 커밋 기준)가 직접 작성한 아래 구현 코드 및 빌드·컨테이너·워크플로 코드에만 적용됩니다.

- `src/**` (`src/main/kotlin/**`, `src/main/resources/**`, `src/test/kotlin/**`)
- `build.gradle`, `settings.gradle`
- `Dockerfile`, `.github/workflows/ci-release.yml`

`README.md`, `THIRD-PARTY-NOTICES.md` 등 저장소의 문서·소개글·고지 자체는 신규 MIT 부여 대상에 포함되지 않습니다.

---

## 2. 저장소에 포함된 제3자 배포물 (원래 고지 보존 및 MIT 제외)

아래 Gradle Wrapper 파일들은 원래의 권리 및 고지를 그대로 보존하며, MIT 라이선스로 재라이선스되지 않습니다.

- `gradlew`: 파일 상단의 원래 고지(`Copyright © 2015-2021 the original authors.`, `Apache-2.0`, `SPDX-License-Identifier: Apache-2.0`)를 수정 없이 보존
- `gradlew.bat`: 파일 상단의 원래 고지(`Copyright 2015 the original author or authors.`, `Apache-2.0`, `SPDX-License-Identifier: Apache-2.0`)를 수정 없이 보존
- `gradle/wrapper/gradle-wrapper.jar`: 내부 `META-INF/LICENSE`(Apache License Version 2.0)를 포함한 원본 바이너리 그대로 보존
- `gradle/wrapper/gradle-wrapper.properties`: Gradle Wrapper 배포 설정 파일(원본 유지)

---

## 3. 외부 의존성·컨테이너 이미지·CI 도구 (MIT 제외)

`build.gradle`, `Dockerfile`, `.github/workflows/ci-release.yml`에서 참조하는 외부 라이브러리(Spring Boot, Spring Cloud, Kotlin 등), 컨테이너 베이스 이미지(`amazoncorretto:17-alpine`), GitHub Actions 등은 저장소에 소스 코드가 직접 포함되지 않으며, 각 원 권리자의 라이선스 및 이용 약관에 따릅니다.

---

## 4. 상표 및 외부 서비스 명칭 (MIT 제외)

문서·설정·코드에 언급된 제3자 제품, 서비스, 프로토콜 및 상표 명칭(Google, Oracle, Docker Hub, Cloudflare, GitHub, Gradle, Spring, Kotlin, Amazon Corretto, Model Context Protocol/MCP 등)은 각 권리자의 자산입니다. MIT 라이선스는 어떠한 상표권, 상호권 또는 공식 제휴·보증 권리도 부여하지 않습니다.
