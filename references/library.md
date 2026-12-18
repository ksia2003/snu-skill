# 중앙도서관 세부 매뉴얼 (`snu library`)

## 1. 긴 논문·전공책 스마트 탐색 흐름

70~300쪽 분량의 학위논문이나 학술 전자책은 처음부터 전 페이지를 이미지로 뽑지 말고, 아래 2단계로 필요한 쪽만 정확히 펼친다:

```bash
# 1단계: 목차와 키워드가 나오는 PDF 쪽수 확인
"$SNU" library pdf-toc "82SNU_INST511062403920002591" --keyword "벤치마크"

# 2단계: 확인된 쪽수만 고화질 이미지 + 본문 텍스트로 추출
"$SNU" library pdf-view "82SNU_INST511062403920002591" --pages 24-27
```

## 2. 열람실 좌석·스터디룸 (관정관·본관)

중앙도서관 좌석 예약 사이트(`k-rsv.snu.ac.kr`)를 본인 SSO 로그인으로 직접 쓴다. 사이트가 로그인한 사람에게만 좌석 정보를 보여 줘서 조회도 본인 모드(personal-read 이상)에서만 되고, 예약·취소·반납·연장·이동은 full 모드에서만, 기본은 미리 보기(아무것도 안 보냄)이고 `--execute`(MCP `execute=true`)일 때만 보낸다.

```bash
"$SNU" library seat status                         # 모든 구역 번호, 예약 방식(kind), 지금 남은 좌석
"$SNU" library seat free "7A 2구역" --start 14:00 --hours 3
"$SNU" library seat book 17202 7193 --start 14:00 --hours 3            # 미리 보기
"$SNU" library seat book 17202 7193 --start 14:00 --hours 3 --execute  # 실제 예약
"$SNU" library seat rooms --date tomorrow --people 4                   # 스터디룸 빈 시간
"$SNU" library seat room-book 14103 G405 --date tomorrow --start 13:00 --hours 2 \
    --member 홍길동:2099-12345 --member 김철수:2099-23456 --member 이영희:2099-34567 --purpose 과제
"$SNU" library seat my                              # 내 예약 (id, 상태, 취소·반납·연장·이동 가능 여부)
"$SNU" library seat extend 123456 --hours 1         # 사용 중 연장 (미리 보기)
"$SNU" library seat move 123456 7201                # 사용 중 좌석 이동 (미리 보기)
"$SNU" library seat cancel 123456 / return 123456
```

- 구역 종류: `seat` 좌석 예약(열람실, 당일만, 07:00~23:00, 1~6시간), `room` 방 단위 시간 예약(그룹스터디룸 20·10·8·6인실, 창의미디어스페이스, 미디어캐럴, XR Experience Center, Creative Media Studio, 본관 미디어 랩; 3일 뒤까지, 30분~3시간, 연장 없음), `onsite` 현장 배정만, `not_online` 온라인 예약 불가(캐럴 등), `closed` 리모델링 등 이용 제한.
- 열람실 좌석 예약·취소는 실제 계정으로 한 번 끝까지 확인했다(취소한 예약은 내 예약에 `예약취소`로 남는다). 스터디룸·반납·연장·이동은 사이트 화면과 스크립트로 맞춘 요청이다.
- 열람실 좌석은 예약 뒤 30분 안에 키오스크에서 배정을 확인해야 하고, 안 하면 자동 반납되며 예약 부도·미반납 5회면 10일간 배정이 막힌다.
- 스터디룸은 본인이 자동으로 들어가고, 최소 인원을 채울 동반자의 이름·학번을 학교가 확인한다. 연락처·이메일은 학교에 등록된 값을 그대로 보내고 출력하지 않는다(`--phone`·`--email`로 바꿀 수 있음). 서약서 동의가 필요한 방은 미리 보기가 서약 내용을 돌려주고, 학생이 동의하면 `--agree-pledge`.
- 다른 분관(사회과학·경영·농학·수의학·음악·의학·국제학·치의학·법학 등)의 열람실·스터디룸은 `"$SNU" library spaces`로 위치·시간·규칙·예약 방법(현장, 앱, 신청서 링크)을 본다. 이건 로그인 없이 된다.

## 3. 시설 예약·희망도서·상호대차

- 실시간 자료실·열람실 운영 여부 확인: `"$SNU" library hours`
- 시설 예약 진입 링크 목록 확인: `"$SNU" library facilities`
- 주요 서비스 직접 진입 주소 (로그인 세션 공유):
  - 본관·관정관 시설/스터디룸 예약: `https://lib.snu.ac.kr/using/places-carrel/places/`
  - 희망·강의도서 구매 신청: `https://lib.snu.ac.kr/using/purchase-textbook/p-request`
  - 캠퍼스 간 상호대차(관악·연건·평창): `https://lib.snu.ac.kr/using/ill-dds-fric/inter-campus-dds/dds-request/`
  - 국내 타 대학 상호대차: `https://lib.snu.ac.kr/using/ill-dds-fric/domestic-ill/di-request/`

## 4. 선택형 디스코드 전송 옵션

코어 기능은 특정 메신저에 의존하지 않지만, 디스코드 채널로 파일이나 묶음 이미지를 바로 보내고 싶을 때는 아래 방법을 선택적으로 쓸 수 있다:

1. **웹훅(Webhook) 전송 (로컬 CLI 전용, 일반 사용자 누구나 사용 가능)**:
   - 환경변수 `SNU_DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."` 설정 후 명령에 `--discord-channel webhook` 추가 (또는 로컬 CLI에서 `SNU_DISCORD_AUTO_WEBHOOK=1` 명시 설정 시 자동 전송; `0`·`false`·미설정 시 비활성화되며 원격 MCP/웹 커넥터 호출에서는 자동 웹훅이 실행되지 않음)
2. **디스코드 봇 토큰 전송**:
   - 환경변수 `SNU_DISCORD_BOT_TOKEN` 설정 후 `--discord-channel <채널ID>` 지정
3. **서버 CLI 어댑터 전송**:
   - 실행 환경에 `discord-api` 도구가 설치되어 있을 때 `--discord-channel <채널ID>` 지정

실행 도구마다 실제 전송으로 확인했는지(`request_verified`)와 학교 화면 대조 상태는 [acts.md](acts.md)에 있다.
