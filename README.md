<p align="right">
  <strong>한국어</strong> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="forticlient-ipsec-cli — FortiClient GUI 없이 터미널에서 제어하는 Windows IKEv2 IPsec VPN 자동화 CLI">
</p>

<p align="center">
  FortiClient Electron GUI(<code>FortiClient.exe</code>)를 띄우지 않고 공식 <strong>IPsec COM 자동화 API (<code>FortiClient.VPN</code>)</strong>를 통해 터미널에서 IKEv2 IPsec VPN을 연결·종료·진단하는 Windows 네이티브 CLI입니다.<br>
  <a href="#빠른-시작-최초-1회-설정">빠른 시작</a> · <a href="#일상-사용-명령">주요 명령</a> · <a href="#환경-변수-설정-env">환경 설정</a> · <a href="#문제-해결--wsl2">문제 해결</a>
</p>

---

## 왜 이 도구가 필요한가?

<p align="center">
  <img src="./assets/readme/how-it-works.svg" width="100%" alt="동작 구조 — FortiClient.exe와 FortiTray.exe를 생략하고 터미널 CLI에서 FortiClient.VPN COM API와 FA_Scheduler 서비스를 거쳐 IPsec 터널을 연결하는 흐름">
</p>

- **Windows 기본 IKEv2 클라이언트의 한계**: Windows 내장 IKEv2(`IKEEXT`)는 서버 인증서 + EAP만 지원하며, FortiGate 등에서 흔히 쓰는 **사전 공유 키(PSK) + EAP** 인증을 지원하지 않습니다.
- **GUI·상시 관리자 권한 없는 일상 제어**: FortiClient의 공식 COM 인터페이스(`FortiClient.VPN` / `fccomintdll.dll`)는 백그라운드 서비스(`FA_Scheduler`)와 직접 통신합니다. 최초 1회 프로파일이 등록되면 이후부터는 GUI나 UAC 승인 창 없이 일반 터미널에서 바로 연결·종료할 수 있습니다.

## 빠른 시작 (최초 1회 설정)

> **사전 요구사항**: Windows 환경에 **FortiClient VPN**(`FA_Scheduler` 서비스 및 COM 등록용)과 `uv`, `just`가 필요합니다.

1. **`uv`와 `just` 설치**
   ```powershell
   winget install astral-sh.uv Casey.Just
   ```

2. **저장소 클론 및 `.env` 설정**
   ```powershell
   git clone https://github.com/vimkim/forticlient-ipsec-cli.git
   cd forticlient-ipsec-cli
   just init
   ```
   대화형 마법사(`just init` / `fcvpn init`)가 `VPN_CONNECTION_NAME`, `VPN_GATEWAY`, `PRESHARED_KEY`, 계정 정보 등을 단계별로 입력받아 `.env`를 생성합니다(또는 `Copy-Item .env.example .env` 후 직접 편집). **FortiClient 7.4 IKEv2 EAP** 환경에서 GUI 없이 `just up`을 사용하려면 `VPN_USERNAME`, `VPN_PASSWORD`도 함께 입력해 프로파일 임포트 시 암호화된 자격증명(`SavePass=1`)이 저장되도록 하세요(또는 FortiClient GUI에서 **Save Password**를 체크해 1회 연결).

3. **의존성 동기화 및 첫 연결**
   ```powershell
   just sync
   just up
   ```
   - PC에 해당 프로파일이 아직 없으면 `just up`이 `.env`로부터 FortiClient XML을 자동 생성하고 **UAC 관리자 승인 창을 1회** 띄워 `FCConfig.exe`로 등록한 뒤 곧바로 연결합니다.
   - **두 번째 실행부터는 UAC나 GUI 없이** `just up` · `just down` · `just status`만 사용하면 됩니다.

4. **(선택) 전역 CLI(`fcvpn`)로 설치하기**
   어느 디렉토리에서나 `fcvpn up` · `fcvpn down` · `fcvpn status`를 실행하려면:
   ```powershell
   just install
   New-Item -ItemType Directory -Force "$env:APPDATA\forticlient-ipsec-cli" | Out-Null
   Copy-Item .env "$env:APPDATA\forticlient-ipsec-cli\.env"
   ```
   - `just install`은 `uv tool install --force --reinstall .`와 `uv tool update-shell`을 실행해 `%USERPROFILE%\.local\bin`에 `fcvpn.exe`, `forticlient-ipsec.exe`를 설치하고 Windows 사용자 `PATH`에 추가합니다. 변경된 `PATH`는 **새 터미널을 열어야** 적용됩니다.
   - 개발 중 코드 변경을 즉시 반영하려면 `just install-editable`, 제거하려면 `just uninstall`을 사용하세요.
   - 저장소 클론 없이 바로 설치할 수도 있습니다: `uv tool install git+https://github.com/vimkim/forticlient-ipsec-cli.git`

5. **(선택) FortiClient 트레이 자동 실행 끄기**
   - `작업 관리자 → 시작 앱`에서 **FortiClient Tray**를 비활성화하면 트레이 상주 없이 `FA_Scheduler` + `fcvpn`/`just`만으로 깔끔하게 운용할 수 있습니다.

## 일상 사용 명령

모든 명령은 전역 CLI(`fcvpn` 또는 `forticlient-ipsec`)와 `just`(및 `just --choose` 대화형 선택)에서 동일하게 사용할 수 있습니다.

| 명령 (`just`) | 전역 CLI | 설명 |
| --- | --- | --- |
| `just init` | `fcvpn init` | 대화형 마법사로 `.env` 설정 파일 생성/수정 (`--global`, `--local`, `--advanced`, `--import-profile`) |
| `just up` | `fcvpn up` | GUI 없이 IPsec VPN 연결 (프로파일 미등록 시 자동 임포트) |
| `just up-otp` | `fcvpn up --otp` | 비밀번호 뒤에 붙일 OTP 코드를 입력받아 연결 |
| `just up-saved` | `fcvpn up --no-prompt` | 대화형 프롬프트 없이 `.env` 또는 저장된 자격증명으로 연결 |
| `just down` | `fcvpn down` | 활성 IPsec VPN 터널 종료 |
| `just status` | `fcvpn status` | COM 연결 상태(`IsConnected`, `GetRemainingKeyLife`), 가상 어댑터 IPv4, 라우트, DNS 확인 |
| `just list` | `fcvpn list` | 등록된 FortiClient IPsec 터널 목록 조회 |
| `just doctor` | `fcvpn doctor` | FortiClient 설치, `FA_Scheduler` 서비스, COM API, 가상 어댑터, DNS, `.env` 일괄 진단 |
| `just logs` / `just logs-follow` | `fcvpn logs` / `fcvpn logs -f` | `FortiClient\logs\trace\` 최신 IPsec/IKE 로그 조회 및 실시간 추적 |
| `just setup` / `just setup-import` | `fcvpn setup` / `fcvpn setup --import-profile` | 준비 상태 확인 및 `.env` 기반 XML 프로파일 자동/강제 임포트 |
| `just show-config` / `just show-config-xml` | `fcvpn show-config` / `fcvpn show-config --xml` | 비밀값이 마스킹된 설정 요약 및 `FCConfig` XML 미리보기 |

## 환경 변수 설정 (`.env`)

`.env` 파일은 아래 순서로 탐색합니다:
1. `--env-file <경로>`로 명시한 파일
2. 현재 작업 디렉토리의 `./.env`
3. `%APPDATA%\forticlient-ipsec-cli\.env`
4. `~/.config/forticlient-ipsec-cli/.env`

### 필수 / 주요 변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | 대상 FortiClient IPsec 터널 프로파일 이름 |
| `VPN_GATEWAY` | _(XML 임포트 시 필수)_ | VPN 게이트웨이 호스트명 또는 IP |
| `PRESHARED_KEY` | _(XML 임포트 시 필수)_ | IKEv2 사전 공유 키 (`VPN_PSK` 별칭 지원) |
| `VPN_USERNAME` / `VPN_PASSWORD` | _(대화형 입력)_ | 인증 계정 정보 (`VPN_USER` / `VPN_PASS` 별칭 지원, FortiClient 7.4 헤드리스 연결 시 권장) |

<details>
<summary>고급 IKE/ESP·연결 옵션 전체 보기</summary>

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `FORTICLIENT_PSK_ENC` | _(비어 있음)_ | Export한 FortiClient XML의 암호화된 `Enc ...` PSK |
| `VPN_PROFILE_FILE` | _(비어 있음)_ | Export한 FortiClient `.xml` / `.conf` 프로파일 경로 |
| `VPN_PROFILE_PASSWORD` | _(비어 있음)_ | 암호화된 프로파일 import/export용 비밀번호 |
| `VPN_IKE_PROPOSALS` | `aes256-sha256-modp2048` | Phase 1 IKE 암호 스위트 제안 |
| `VPN_ESP_PROPOSALS` | `aes256-sha256-modp2048` | Phase 2 IPsec/ESP 암호 스위트 제안 |
| `VPN_IKE_REKEY_TIME` | `86400` | Phase 1 키 수명 (초) |
| `VPN_ESP_REKEY_TIME` | `43200` | Phase 2 키 수명 (초) |
| `VPN_DH_GROUP` | `14` | Diffie-Hellman 그룹 번호 |
| `VPN_DPD` | `true` | Dead Peer Detection 활성화 여부 |
| `VPN_TIMEOUT` | `30` | 연결 대기 타임아웃 (초) |
| `VPN_PROMPT_OTP` | `false` | 비밀번호 뒤에 붙일 OTP 코드 입력 프롬프트 항상 표시 |
| `VPN_SAVE_PASSWORD` | `false` | `SendXAuthResponse` 호출 시 `save_password` 플래그 전달 |
| `FORTICLIENT_DIR` | `C:\Program Files\Fortinet\FortiClient` | FortiClient 설치 경로 |

</details>

<details>
<summary>대안 프로파일 Import / Export (평문 PSK 미지원 빌드용)</summary>

특정 FortiClient 빌드에서 평문 `PRESHARED_KEY` import가 정상 반영되지 않는 경우, 동작하는 PC에서 프로파일을 1회 export하여 보안 채널로 전달해 등록할 수 있습니다.

```powershell
# 기존 PC에서 프로파일 export (비밀값이 포함되므로 반드시 보안 채널로만 공유)
just setup --export-profile .\vpn_ipsec.xml
```

전달받은 PC의 `.env`에 아래 중 하나를 설정한 뒤 `just up` 또는 `just setup-import`를 실행하세요:
- `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml` (필요 시 `VPN_PROFILE_PASSWORD=...` 포함)
- export된 XML의 `<preshared_key>` 값을 복사한 `FORTICLIENT_PSK_ENC=Enc ...`

</details>

## 문제 해결 & WSL2

- **FortiClient 7.4 IKEv2 EAP 연결 직후 `OnDisconnect` (`Failed Unknown`) 종료**: 자격증명이 저장되어 있지 않으면(`SavePass=0`) 헤드리스 COM `Connect()` 시 `OnXAuthRequest`가 호출되지 않고 즉시 종료됩니다. `.env`에 `VPN_USERNAME`과 `VPN_PASSWORD`를 넣고 `just setup-import`를 실행하거나, FortiClient GUI에서 **Save Password**를 체크해 1회만 연결하세요.
- **COM `OnXAuthRequest` 대신 `FortiTray.exe` 인증 팝업이 뜰 때**: 프로파일 또는 게이트웨이 설정에 따라 `FortiTray.exe`가 EAP 인증 프롬프트를 가로챌 수 있습니다. `just logs`로 `ipsec.exe_FortiAuth.log`와 `FortiIKE_1.log`를 확인하세요.
- **WSL2에서 호출하기**: Windows COM 객체는 Windows 네이티브 Python에서만 바인딩됩니다. WSL2 셸에서는 PowerShell을 통해 호출하세요.
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## 보안 주의사항 및 라이선스

- **`.env` 파일과 export한 XML 프로파일을 절대 커밋하지 마세요.** (`.env`는 `.gitignore`로 제외되며 `just show-config` / `just show-config-xml`은 비밀값을 마스킹합니다.)
- 공개 GitHub Issue나 PR에 `just doctor`, `just status`, `just logs` 출력을 공유할 때는 **실제 게이트웨이 호스트명/IP, 내부 라우트 대역, DNS 서버 IP, 사용자 계정을 반드시 마스킹**하세요.

이 프로젝트는 [MIT License](LICENSE)를 따릅니다.
