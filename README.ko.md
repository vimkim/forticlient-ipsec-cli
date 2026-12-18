[English](README.md) | 한국어

# forticlient-ipsec-cli

악명 높은 FortiClient Electron GUI(`FortiClient.exe` / `FortiGui.exe`)를 띄우지 않고, 설치된 FortiClient의 공식 **IPsec COM 자동화 API (`FortiClient.VPN` / `fccomintdll.dll`)**를 `uv` + `just` CLI로 제어하는 Windows 네이티브 도구입니다.

## 왜 이 방식인가?

- **Windows 기본 IKEv2 VPN의 한계**: Windows 내장 IKEv2 클라이언트(`IKEEXT`)는 서버 인증서 + EAP만 지원하며, FortiGate 등에서 자주 쓰는 **PSK(Preshared Key) + EAP** 조합을 지원하지 않습니다.
- **GUI 없는 COM 제어**: FortiClient는 IPsec VPN 전용 공식 COM 인터페이스(`FortiClient.VPN` / `FCCOMInt.XVPN`)를 제공합니다. 최초 1회 프로파일이 등록되면 이후에는 GUI나 관리자 권한 없이 터미널에서 터널 연결·종료·상태 조회가 가능합니다.

## 빠른 시작 (최초 1회 설정)

새 Windows PC에 FortiClient 프로파일이 아직 없어도 FortiClient GUI를 열 필요가 없습니다.

1. **사전 설치**
   - **FortiClient VPN** 설치 (백엔드 `FA_Scheduler` Windows 서비스 및 `fccomintdll.dll` COM 등록용)
   - `uv` 및 `just` 설치:
     ```powershell
     winget install astral-sh.uv Casey.Just
     ```

2. **저장소 클론 및 `.env` 설정**
   ```powershell
   git clone https://github.com/vimkim/forticlient-ipsec-cli.git
   cd forticlient-ipsec-cli
   Copy-Item .env.example .env
   ```
   `.env` 파일에 사용할 `VPN_CONNECTION_NAME`, `VPN_GATEWAY`, `PRESHARED_KEY` 값을 입력합니다. **FortiClient 7.4 IKEv2 EAP** 환경에서 GUI 없이 `just up`을 쓰려면 `VPN_USERNAME`, `VPN_PASSWORD`도 함께 입력해 프로파일 임포트 시 암호화된 자격증명(`SavePass=1`)이 저장되도록 하세요(또는 FortiClient GUI에서 **Save Password** 체크 후 1회 연결).

3. **의존성 동기화 및 연결 (`just up`)**
   ```powershell
   just sync
   just up
   ```
   - PC에 해당 프로파일이 없으면 `just up`이 `.env`로 XML 프로파일을 자동 생성하고 **UAC 관리자 승인 창을 1회** 띄워 `FCConfig.exe`로 자동 등록한 뒤 바로 연결합니다.
   - **두 번째 실행부터는 UAC나 GUI 없이** `just up` / `just down` / `just status`만 사용합니다.

4. **(선택) FortiClient 트레이 자동 실행 끄기**
   - `작업 관리자 → 시작 앱`에서 **FortiClient Tray**를 끄면 트레이/GUI 없이 `FA_Scheduler` + `just`만으로 깔끔하게 동작합니다.

## 대안 프로파일 Import / Export

특정 FortiClient 빌드에서 평문 `PRESHARED_KEY` import가 정상 반영되지 않는 경우, 동작하는 PC에서 프로파일을 1회 export하여 보안 채널로 전달해 등록할 수 있습니다:

```powershell
# 기존 PC에서 프로파일 export (비밀값이 포함되므로 반드시 보안 채널로만 공유)
just setup --export-profile .\vpn_ipsec.xml
```

전달받은 사용자는 `.env`에 아래 중 하나를 설정한 뒤 `just up` 또는 `just setup-import`를 실행하면 됩니다:
- `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml` (필요 시 `VPN_PROFILE_PASSWORD=...` 포함)
- export된 XML의 `<preshared_key>` 값을 복사한 `FORTICLIENT_PSK_ENC=Enc ...`

## 일상 사용 명령 (`just --choose` 지원)

모든 레시피는 인자 없이 `just --choose`에서 바로 선택할 수 있습니다:

- `just sync` — `uv sync`로 Python 의존성 동기화
- `just setup` / `just setup-import` — 서비스·프로파일 점검 및 XML 프로파일 자동/강제 임포트
- `just doctor` — FortiClient 설치, `FA_Scheduler` 서비스, COM API, 가상 어댑터, DNS, `.env` 상태 점검
- `just list` — 등록된 FortiClient IPsec 터널 목록 출력
- `just up` / `just up-otp` / `just up-saved` — GUI 없이 IPsec 연결 (OTP 입력 또는 비대화형 인증 지원)
- `just down` — 활성 IPsec 터널 종료
- `just status` — COM 상태(`IsConnected`, `GetRemainingKeyLife`), `Fortinet Virtual Ethernet Adapter` IPv4, 라우트, DNS 확인
- `just logs` / `just logs-follow` — `FortiClient\logs\trace\` 최신 IPsec/IKE 로그 조회 및 실시간 추적
- `just show-config` / `just show-config-xml` — 비밀값이 마스킹된 설정 요약 및 `FCConfig` XML 미리보기
- `just check` / `just lint` / `just test` / `just fmt` — Ruff 린트/포맷 검사 및 pytest 단위 테스트

## 환경 변수 설정 참고 (`.env`)

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | 대상 FortiClient IPsec 터널 프로파일 이름 |
| `VPN_GATEWAY` | _(XML 임포트 시 필수)_ | VPN 게이트웨이 호스트명 또는 IP |
| `PRESHARED_KEY` | _(XML 임포트 시 필수)_ | IKEv2 사전 공유 키 (`VPN_PSK` 별칭 지원) |
| `VPN_USERNAME` / `VPN_PASSWORD` | _(대화형 입력)_ | 선택적 인증 계정 정보 (`VPN_USER` / `VPN_PASS` 별칭 지원) |
| `FORTICLIENT_PSK_ENC` | _(비어 있음)_ | Export한 FortiClient XML의 암호화된 `Enc ...` PSK |
| `VPN_PROFILE_FILE` | _(비어 있음)_ | Export한 FortiClient `.xml`/`.conf` 파일 경로 |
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

## 문제 해결

- **FortiClient 7.4 IKEv2 EAP에서 연결 직후 `OnDisconnect`로 실패할 때**: FortiClient 7.4 IKEv2 EAP는 자격증명이 저장되어 있지 않으면(`SavePass=0`) headless COM `Connect()` 시 `OnXAuthRequest`가 발생하지 않고 즉시 종료됩니다. `.env`에 `VPN_USERNAME`과 `VPN_PASSWORD`를 넣고 `just setup-import`를 실행하거나, FortiClient GUI에서 **Save Password**를 체크해 1회만 연결하면 이후부터는 GUI·프롬프트 없이 `just up` / `just down`이 정상 동작합니다.
- **COM `OnXAuthRequest` vs `FortiTray.exe` 팝업**: FortiClient 프로파일이나 게이트웨이 설정에 따라 `OnXAuthRequest` COM 이벤트 대신 `FortiTray.exe`가 인증 창을 가로챌 수 있습니다. `just logs`로 `ipsec.exe_FortiAuth.log`와 `FortiIKE_1.log`를 확인하세요.
- **WSL2에서 호출하기**: Windows COM 객체는 Windows 네이티브 Python에서만 바인딩할 수 있습니다. WSL2 셸에서 실행하려면 아래처럼 PowerShell을 통해 호출하세요:
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## 보안 및 개인정보 주의사항

- **`.env` 파일이나 export한 XML 프로파일을 절대 커밋하지 마세요.** (`.env`는 `.gitignore`에 포함되어 있으며 `just show-config` / `just show-config-xml`은 비밀값을 마스킹합니다.)
- 공개 GitHub Issue나 PR에 `just doctor`, `just status`, `just logs` 출력을 첨부할 때는 **실제 게이트웨이 주소/IP, 내부 라우트 대역, DNS 서버 IP, 사용자 계정을 반드시 마스킹(제거)**하세요.

## 라이선스

이 프로젝트는 [MIT License](LICENSE)를 따릅니다.
