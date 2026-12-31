<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/hero-light.svg">
    <img src="./assets/readme/hero-light.svg" width="100%" alt="forticlient-ipsec-cli: FortiClient GUI 없이 터미널에서 공식 COM API로 IKEv2 IPsec VPN을 제어하는 Windows CLI">
  </picture>
</p>

<p align="center"><a href="./README.md">English</a> · <strong>한국어</strong></p>

`forticlient-ipsec-cli`는 FortiClient Electron GUI(`FortiClient.exe`)를 열지 않고 공식 `FortiClient.VPN` COM 자동화 API(`fccomintdll.dll`)로 Windows 터미널에서 IKEv2 IPsec VPN을 연결, 종료, 진단하는 CLI입니다.

## 동작 방식

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/how-it-works-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/how-it-works-light.svg">
    <img src="./assets/readme/how-it-works-light.svg" width="100%" alt="CLI 진입, .env 설정 로드, 필요 시 FCConfig.exe 최초 1회 프로파일 임포트, FortiClient.VPN COM 제어, FA_Scheduler, 활성 IPsec 터널로 이어지는 워크플로우 다이어그램">
  </picture>
</p>

Windows 기본 IKEv2 클라이언트(`IKEEXT`)는 서버 인증서 + EAP만 지원하고, FortiGate에서 흔히 쓰는 사전 공유 키(PSK) + EAP 인증은 지원하지 않습니다. `fcvpn`은 `.env` 설정을 읽고 `FortiClient.VPN` COM 이벤트로 백그라운드 서비스(`FA_Scheduler`)에 직접 연결하므로 `FortiClient.exe`와 `FortiTray.exe`를 거치지 않습니다. 프로파일이 아직 없으면 최초 1회 UAC 승인으로 `FCConfig.exe` 임포트를 수행하고 필요 시 HKLM에 저장된 암호화 자격증명을 HKCU로 복사하며, 다음 실행부터는 UAC나 GUI 없이 바로 연결합니다.

## 빠른 시작

Windows에 **FortiClient VPN**(`FA_Scheduler` 서비스 및 COM 등록용), `uv`, `just`가 설치되어 있어야 합니다.

```powershell
winget install astral-sh.uv Casey.Just
git clone https://github.com/vimkim/forticlient-ipsec-cli.git
cd forticlient-ipsec-cli
just tui
just sync
just up
```

`just tui`는 풀스크린 Textual 설정 폼을 열어 `.env` 항목을 한 화면에서 편집할 수 있습니다(로컬/전역 대상 전환, 온보딩 방식 선택, `Ctrl+R` 비밀값 표시/숨김, 검증, 저장 및 FortiClient 임포트). 기존 순차 마법사 `just init`(`fcvpn init`), 비대화형 CLI 플래그(`fcvpn init --gateway ... --psk ...`), 또는 `.env.example` 복사로도 설정할 수 있습니다. **FortiClient 7.4 IKEv2 EAP** 환경에서 GUI 없이 연결하려면 `VPN_USERNAME`, `VPN_PASSWORD`를 함께 넣어 프로파일 임포트 시 암호화된 자격증명(`SavePass=1`)이 저장되게 하거나, FortiClient GUI에서 **Save Password**를 체크해 1회 연결하세요. `just --choose`로 레시피 목록을 대화형으로 고를 수 있습니다.

어느 디렉토리에서나 `fcvpn`을 실행하려면 전역 도구로 설치하세요.

```powershell
just install
New-Item -ItemType Directory -Force "$env:APPDATA\forticlient-ipsec-cli" | Out-Null
Copy-Item .env "$env:APPDATA\forticlient-ipsec-cli\.env"
```

`just install`은 `%USERPROFILE%\.local\bin`을 사용자 `PATH`에 추가하므로 새 터미널을 열어야 반영됩니다. 클론 없이 바로 설치할 수도 있습니다: `uv tool install git+https://github.com/vimkim/forticlient-ipsec-cli.git`. 개발 중에는 `just install-editable`, 제거할 때는 `just uninstall`을 사용하세요. 원하면 `작업 관리자 -> 시작 앱`에서 **FortiClient Tray** 자동 실행을 꺼 둘 수 있습니다.

## 일상 사용 명령

모든 명령은 전역 CLI(`fcvpn` 또는 `forticlient-ipsec`)와 `just`(`just --choose` 대화형 선택 포함)에서 동일하게 쓸 수 있습니다.

| 명령 (`just`) | 전역 CLI | 설명 |
| --- | --- | --- |
| `just tui` / `just tui-global` | `fcvpn tui` / `fcvpn tui --global` | 풀스크린 Textual TUI 폼으로 로컬 또는 전역 `.env` 생성/수정 |
| `just init` / `just init-global` | `fcvpn init` / `fcvpn init --global` | 마법사, `--tui`, 또는 CLI 플래그(`--gateway`, `--psk`, `--non-interactive`, `--import-profile`)로 `.env` 생성/수정 |
| `just up` | `fcvpn up` | GUI 없이 IPsec VPN 연결 (프로파일이 없으면 자동 임포트) |
| `just up-otp` | `fcvpn up --otp` | 비밀번호 뒤에 붙일 OTP 코드를 입력받아 연결 |
| `just up-saved` | `fcvpn up --no-prompt` | 대화형 입력 없이 `.env` 또는 저장된 자격증명으로 연결 |
| `just down` | `fcvpn down` | 활성 IPsec VPN 터널 종료 |
| `just status` | `fcvpn status` | COM 상태(`IsConnected`, `GetRemainingKeyLife`), 가상 어댑터 IPv4, 라우트, DNS 확인 |
| `just list` | `fcvpn list` | 등록된 FortiClient IPsec 터널 목록 조회 |
| `just doctor` | `fcvpn doctor` | FortiClient 설치, `FA_Scheduler`, COM API, 가상 어댑터, DNS, `.env` 진단 |
| `just logs` / `just logs-follow` | `fcvpn logs` / `fcvpn logs -f` | `FortiClient\logs\trace\` 최신 IPsec/IKE 로그 조회 및 실시간 추적 |
| `just setup` / `just setup-import` | `fcvpn setup` / `fcvpn setup --import-profile` | 준비 상태 확인 및 XML 프로파일 자동/강제 임포트 |
| `just show-config` / `just show-config-xml` | `fcvpn show-config` / `fcvpn show-config --xml` | 비밀값이 마스킹된 설정 요약 및 `FCConfig` XML 미리보기 |

## 환경 변수 설정

`.env` 파일은 아래 순서로 찾습니다.

1. `--env-file <경로>`로 명시한 파일
2. 현재 작업 디렉토리의 `./.env`
3. `%APPDATA%\forticlient-ipsec-cli\.env`
4. `~/.config/forticlient-ipsec-cli/.env`

### 필수 / 주요 변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | 대상 FortiClient IPsec 터널 프로파일 이름 |
| `VPN_GATEWAY` | *(XML 임포트 시 필수)* | VPN 게이트웨이 호스트명 또는 IP |
| `PRESHARED_KEY` | *(XML 임포트 시 필수)* | IKEv2 사전 공유 키 (`VPN_PSK` 별칭 지원) |
| `VPN_USERNAME` / `VPN_PASSWORD` | *(대화형 입력)* | 인증 계정 정보 (`VPN_USER` / `VPN_PASS` 별칭 지원, FortiClient 7.4 헤드리스 연결 시 권장) |

<details>
<summary>고급 IKE/ESP 및 연결 옵션 전체 보기</summary>

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `FORTICLIENT_PSK_ENC` | *(비어 있음)* | Export한 FortiClient XML의 암호화된 `Enc ...` PSK |
| `VPN_PROFILE_FILE` | *(비어 있음)* | Export한 FortiClient `.xml` / `.conf` 프로파일 경로 |
| `VPN_PROFILE_PASSWORD` | *(비어 있음)* | 암호화된 프로파일 import/export 비밀번호 |
| `VPN_IKE_PROPOSALS` | `aes256-sha256-modp2048` | Phase 1 IKE 암호 스위트 제안 |
| `VPN_ESP_PROPOSALS` | `aes256-sha256-modp2048` | Phase 2 IPsec/ESP 암호 스위트 제안 |
| `VPN_IKE_REKEY_TIME` | `86400` | Phase 1 키 수명(초) |
| `VPN_ESP_REKEY_TIME` | `43200` | Phase 2 키 수명(초) |
| `VPN_DH_GROUP` | `14` | Diffie-Hellman 그룹 번호 |
| `VPN_DPD` | `true` | Dead Peer Detection 활성화 여부 |
| `VPN_TIMEOUT` | `30` | 연결 대기 타임아웃(초) |
| `VPN_PROMPT_OTP` | `false` | 비밀번호 뒤에 붙일 OTP 코드 입력을 항상 표시 |
| `VPN_SAVE_PASSWORD` | `false` | `SendXAuthResponse` 호출 시 `save_password` 플래그 전달 |
| `FORTICLIENT_DIR` | `C:\Program Files\Fortinet\FortiClient` | FortiClient 설치 경로 |

</details>

<details>
<summary>대안 프로파일 Import / Export (평문 PSK 미지원 빌드용)</summary>

특정 FortiClient 빌드에서 평문 `PRESHARED_KEY` 임포트가 반영되지 않으면, 정상 동작하는 PC에서 프로파일을 1회 export해 보안 채널로 옮겨 등록할 수 있습니다.

```powershell
# Export existing FortiClient VPN profile (contains secrets; share only via secure channels)
just setup --export-profile .\vpn_ipsec.xml
```

대상 PC의 `.env`에 `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml`(필요 시 `VPN_PROFILE_PASSWORD=...`) 또는 export된 XML의 `<preshared_key>` 값인 `FORTICLIENT_PSK_ENC=Enc ...`를 설정한 뒤 `just up`이나 `just setup-import`를 실행하세요.

</details>

## 문제 해결 및 WSL2

- **FortiClient 7.4 IKEv2 EAP 연결 직후 `OnDisconnect`(`Failed Unknown`)로 종료:** 저장된 자격증명(`SavePass=1`)이 없으면 헤드리스 COM `Connect()`에서 `OnXAuthRequest`가 호출되지 않고 바로 종료됩니다. `.env`에 `VPN_USERNAME`, `VPN_PASSWORD`를 넣고 `just setup-import`를 실행하거나, FortiClient GUI에서 **Save Password**를 체크해 1회 연결하세요.
- **COM `OnXAuthRequest` 대신 `FortiTray.exe` 팝업이 뜨는 경우:** 프로파일이나 게이트웨이 설정에 따라 `FortiTray.exe`가 EAP 프롬프트를 가로챌 수 있습니다. `just logs`로 `ipsec.exe_FortiAuth.log`와 `FortiIKE_1.log`를 확인하세요.
- **WSL2에서 호출하기:** Windows COM 객체는 Windows 네이티브 Python에서만 바인딩되므로 PowerShell을 거쳐 호출하세요.
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## 보안 주의사항

- `.env` 파일과 export한 XML 프로파일은 절대 커밋하지 마세요(`.env`는 `.gitignore`에 들어 있고 `just show-config`, `just show-config-xml`은 비밀값을 마스킹합니다).
- 공개 GitHub Issue나 PR에 `just doctor`, `just status`, `just logs` 출력을 올릴 때는 실제 게이트웨이 호스트명/IP, 내부 라우트 대역, DNS 서버 IP, 사용자 계정을 반드시 마스킹하세요.

## 개발 및 라이선스

```powershell
just check   # runs ruff check, ruff format --check, and pytest
```

이 프로젝트는 [MIT License](LICENSE)를 따릅니다.
