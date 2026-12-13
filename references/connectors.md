# 웹사이트 AI 플러그인·커넥터 & 로컬 MCP 연결 가이드

`snu-skill`은 하나의 코어 엔진으로 **터미널/데스크톱 AI**와 **웹사이트 AI(플러그인/커넥터)**를 모두 지원한다.

## 1. 로컬 MCP 연결 (Claude Desktop, Cursor, CLI AI)

표준 입출력(`stdio`) 기반 MCP 서버로 바로 실행된다:

```bash
python3 -B /경로/snu-skill/scripts/snu mcp
```

자동 등록:
```bash
python3 /경로/snu-skill/install.py --target claude-desktop
python3 /경로/snu-skill/install.py --target cursor
```

## 2. 웹사이트 AI 커넥터 서버 (`snu serve`)

클로드 웹(Claude.ai 커스텀 커넥터)이나 챗지피티 웹(ChatGPT MCP 커넥터 / Custom GPT Actions)은 웹에서 접근 가능한 HTTPS 주소가 필요하다.

### A. 서버 실행 및 보안 토큰 확인

```bash
# 1) 연결용 보안 Bearer 토큰 확인 (자동 생성되어 사용자 개인 데이터 폴더에 0600으로 저장됨)
python3 -B scripts/snu serve --show-token

# 2) 커넥터 서버 실행 (예: Cloudflare Tunnel / Tailscale Funnel / ngrok 주소와 연결)
python3 -B scripts/snu serve --host 127.0.0.1 --port 8765 --public-url https://내-터널-주소.example.com
```

### B. 지원하는 두 가지 웹 AI 표준 엔드포인트

1. **원격 MCP (Streamable HTTP) — Claude.ai Web Custom Connector / ChatGPT MCP**
   - 엔드포인트: `https://내-터널-주소.example.com/mcp`
   - 인증 헤더: `Authorization: Bearer <토큰>` (또는 `?token=<토큰>`)
   - 특징: `library_pdf_view`, `library_web_view` 호출 시 추출된 텍스트와 함께 표준 MCP 이미지 콘텐츠(`image/png`)를 반환해 웹 채팅창 안에 논문·책 페이지가 바로 렌더링된다.

2. **OpenAPI 3.1 플러그인 — ChatGPT Custom GPT Actions**
   - 스키마 가져오기 URL: `https://내-터널-주소.example.com/openapi.json`
   - 인증 방식: `API Key` → `Bearer` → `<토큰>`
   - 특징: 렌더링된 페이지 이미지와 다운로드된 PDF에 대해 서명된 보안 URL(`image_urls`, `pdf_download_url`)을 함께 반환하므로 웹 AI가 채팅창 안에서 이미지를 표시하고 파일 다운로드 링크를 제공할 수 있다.
