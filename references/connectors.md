# 웹사이트 AI 플러그인·커넥터 & 로컬 MCP 연결 가이드

`snu-skill`은 하나의 코어 엔진으로 **터미널/데스크톱 AI**와 **웹사이트 AI(플러그인/커넥터)**를 모두 지원한다.

> **보안 전제**: `snu serve`는 실행한 사용자 본인 1명을 위한 개인용 커넥터 서버다. 인증 토큰을 타인과 공유하지 말아야 하며, 공용 조회 전용으로 띄울 때는 반드시 `--read-only` 옵션을 사용한다.

## 1. 로컬 MCP 연결 (Claude Desktop, Cursor, CLI AI)

UTF-8 바이트 스트림 기반 표준 입출력(`stdio`) MCP 서버로 실행되어 맥·윈도우·리눅스 모두에서 한글 인코딩 깨짐 없이 동작한다:

```bash
python3 /경로/snu-skill/scripts/snu mcp
```

자동 등록(`.bak` 백업 및 기존 설정 보존):
```bash
python3 /경로/snu-skill/install.py --target claude-desktop
python3 /경로/snu-skill/install.py --target cursor
```

## 2. 웹사이트 AI 커넥터 서버 (`snu serve`)

웹사이트 AI에서 연결하려면 HTTPS 터널(Cloudflare Tunnel, Tailscale Funnel, ngrok 등) 주소가 필요하다.

### A. 서버 실행 및 보안 토큰 관리

```bash
# 1) 연결용 보안 Bearer 토큰 확인 (개인 데이터 폴더에 0600으로 저장)
python3 scripts/snu serve --show-token

# 2) 토큰 및 파일 서명 비밀키 재발급(회전)이 필요할 때
python3 scripts/snu serve --rotate-token

# 3) 커넥터 서버 실행 (상태 변경 도구를 막으려면 --read-only 추가)
python3 scripts/snu serve --host 127.0.0.1 --port 8765 --public-url https://내-터널-주소.example.com
```

### B. 제품별 연결 방법

1. **ChatGPT Custom GPT Actions (OpenAPI 3.1 + Bearer API Key)**
   - 스키마 가져오기 URL: `https://내-터널-주소.example.com/openapi.json`
   - 인증 설정: `Authentication` → `API Key` → `Auth Type: Bearer` → 토큰 입력
   - 특징: 렌더링된 페이지 이미지와 다운로드된 PDF에 대해 **1시간 만료 HMAC 서명 URL**(`image_urls`, `pdf_download_url`, `openaiFileResponse`)을 반환하며, 다운로드·뷰 폴더 외의 인증 파일에는 구조적으로 접근할 수 없다.

2. **원격 MCP (Streamable HTTP `/mcp`) — Claude 커스텀 커넥터 / MCP 클라이언트**
   - 엔드포인트: `https://내-터널-주소.example.com/mcp` (`POST`)
   - 인증 헤더: `Authorization: Bearer <토큰>` (쿼리 문자열 토큰은 로그 유출 방지를 위해 허용하지 않음)
   - 참고: 고정 Bearer 헤더 입력을 지원하는 MCP 클라이언트·게이트웨이는 바로 연결할 수 있으며, OAuth 전용 웹 클라이언트에서 연결할 때는 앞단 터널(Cloudflare Access 등) 인증을 함께 사용하는 것을 권장한다.
