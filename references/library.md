# 중앙도서관 세부 매뉴얼 (`snu library`)

## 1. 긴 논문·전공책 스마트 탐색 흐름

70~300쪽 분량의 학위논문이나 학술 전자책은 처음부터 전 페이지를 이미지로 뽑지 말고, 아래 2단계로 필요한 쪽만 정확히 펼친다:

```bash
# 1단계: 목차와 키워드가 나오는 PDF 쪽수 확인
"$SNU" library pdf-toc "82SNU_INST511062403920002591" --keyword "벤치마크"

# 2단계: 확인된 쪽수만 고화질 이미지 + 본문 텍스트로 추출
"$SNU" library pdf-view "82SNU_INST511062403920002591" --pages 24-27
```

## 2. 시설 예약·희망도서·상호대차

- 실시간 자료실·열람실 운영 여부 확인: `"$SNU" library hours`
- 시설 예약 진입 링크 목록 확인: `"$SNU" library facilities`
- 주요 서비스 직접 진입 주소 (로그인 세션 공유):
  - 본관·관정관 시설/스터디룸 예약: `https://lib.snu.ac.kr/using/places-carrel/places/`
  - 희망·강의도서 구매 신청: `https://lib.snu.ac.kr/using/purchase-textbook/p-request`
  - 캠퍼스 간 상호대차(관악·연건·평창): `https://lib.snu.ac.kr/using/ill-dds-fric/inter-campus-dds/dds-request/`
  - 국내 타 대학 상호대차: `https://lib.snu.ac.kr/using/ill-dds-fric/domestic-ill/di-request/`

## 3. 선택형 디스코드 전송 옵션

코어 기능은 특정 메신저에 의존하지 않지만, 디스코드 채널로 파일이나 묶음 이미지를 바로 보내고 싶을 때는 아래 방법을 선택적으로 쓸 수 있다:

1. **웹훅(Webhook) 전송 (로컬 CLI 전용, 일반 사용자 누구나 사용 가능)**:
   - 환경변수 `SNU_DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."` 설정 후 명령에 `--discord-channel webhook` 추가 (또는 로컬 CLI에서 `SNU_DISCORD_AUTO_WEBHOOK=1` 명시 설정 시 자동 전송; `0`·`false`·미설정 시 비활성화되며 원격 MCP/웹 커넥터 호출에서는 자동 웹훅이 실행되지 않음)
2. **디스코드 봇 토큰 전송**:
   - 환경변수 `SNU_DISCORD_BOT_TOKEN` 설정 후 `--discord-channel <채널ID>` 지정
3. **서버 CLI 어댑터 전송**:
   - 실행 환경에 `discord-api` 도구가 설치되어 있을 때 `--discord-channel <채널ID>` 지정
