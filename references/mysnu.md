# 마이스누 내 성적·졸업요건·학적·등록금·증명서·강의평가 (`snu mysnu`)

본인 기록을 읽는 기능이라 서울대 통합 로그인 세션이 필요하다 (`snu auth login --mobile`로 휴대폰 승인 또는 `snu auth login`, 그다음 `snu auth save`). MCP/OpenAPI에서 읽기 도구는 `personal-read`와 `full` 모드에만 나오고 `public` 모드에서는 막힌다. 분납 신청, 증명서 발급 신청, 강의평가·강좌설문 제출은 `full` 모드에만 있고, 기본은 미리 보기라 `execute`/`--execute`를 줘야 실제로 보낸다.

| 작업 | CLI | MCP/OpenAPI 도구 |
|---|---|---|
| 전체·학기별 평점, 이수학점, 과목별 성적 | `snu mysnu grades [--year 2025] [--term 1\|2\|여름\|겨울] [--course 과목명] [--summary] [--json]` | `mysnu_grades` |
| 졸업요건 충족 현황 (졸업 시뮬레이션 결과) | `snu mysnu graduation [--json]` | `mysnu_graduation` |
| 학적 상태·학년·전공·지도교수·휴학/복학 신청 내역·학사경고 | `snu mysnu record [--json]` | `mysnu_record` |
| 등록금 고지서: 낼 돈·장학 감면·가상계좌·납부 상태·분납 가능 여부·학기별 납부 내역 | `snu mysnu tuition [--year 2026 --term 1\|2\|여름\|겨울] [--no-history] [--json]` | `mysnu_tuition` |
| 등록금 분납 신청·취소 (미리 보기 기본) | `snu mysnu installment apply\|cancel [--reason 사유] [--guardian-consent] [--execute]` | `mysnu_tuition_installment` (full) |
| 전자 발급 가능한 증명서·수수료·옵션 | `snu mysnu cert list [--identity 0]` | `mysnu_cert_list` |
| 증명서 신청·발급 내역 (전자증명서 유효기간) | `snu mysnu cert history [--kind electronic\|internet\|postal] [--since --until]` | `mysnu_cert_history` |
| 발급된 전자증명서 PDF 받기 | `snu mysnu cert download <id> [--out 파일.pdf]` | `mysnu_cert_download` |
| 전자증명서 발급 신청 (무료, 미리 보기 기본) | `snu mysnu cert issue 03 22:1:1 [--purpose A017800001] [--opt optVal4=2025] [--execute]` | `mysnu_cert_issue` (full) |
| 강의평가·조교평가 대상 과목, 기간, 문항 | `snu mysnu eval [과목] [--ta] [--year 2026 --term 1\|2\|여름\|겨울]` | `mysnu_lecture_eval` |
| 강의평가·조교평가 저장·확정 (미리 보기 기본) | `snu mysnu eval-submit <과목> [--answer q1=5 ...] [--default-score 5] [--confirm] [--ta] [--type regular\|mid] [--execute]` | `mysnu_lecture_eval_submit` (full) |
| 강좌 설문 목록·문항 | `snu mysnu survey [설문]` | `mysnu_surveys` |
| 강좌 설문 제출 (미리 보기 기본) | `snu mysnu survey-submit <설문> --answers JSON [--execute]` | `mysnu_survey_submit` (full) |
| 지금 열린 학적변동 신청·내 신청 내역 | `snu mysnu status [--category all]` | `mysnu_status_changes` |
| 복수·부·연합·연계전공 목록 | `snu mysnu majors-multi [검색어] [--kind] [--limit]` | `mysnu_major_programs` |
| 휴학·복학·자퇴·학적부 정정·전과·전공배정 신청/취소 (미리 보기 기본) | `snu mysnu status-apply <form> [...] [--confirm ids] [--attach 파일] [--cancel] [--execute]` | `mysnu_status_apply` (full) |
| 교내 장학 열린 신청·내 신청·선발 내역·월별 일정 | `snu mysnu scholarships [--year]` | `mysnu_scholarships` |
| 교내 장학 모의 판정 | `snu mysnu scholarship-simulate --semesters --gpa --credits [--term] [--income-bracket]` | `mysnu_scholarship_simulate` |
| 장학생·생활비·긴급·외부 장학 신청/취소/삭제 (미리 보기 기본) | `snu mysnu scholarship-apply [kind] [...] [--confirm ids] [--cancel\|--delete] [--execute]` | `mysnu_scholarship_apply` (full) |

## 동작 방식

- 마이스누 학사정보 화면은 SHINE(`shine.snu.ac.kr`)이 JSON으로 답한다. 처음 한 번은 저장된 통합 로그인 쿠키로 브라우저(창 없이)를 열어 마이스누 → 학사정보로 들어가고(10초쯤), 그때 생긴 마이스누·SHINE 세션 쿠키만 데이터 폴더의 `mysnu_state.json`(`0600`)에 저장한다. 다음부터는 브라우저 없이 바로 읽는다(2~3초).
- 저장한 세션은 어느 통합 로그인에서 나왔는지 기억한다. 다시 로그인해 `snu auth save`를 하면 새로 연다. SHINE이 "세션이 종료되었습니다"(`MSG_R002`)를 주면 한 번 다시 연다. 그래도 안 되면 `[재로그인 필요]`로 끝난다.

## 성적 (`mysnu_grades`)

- 마이스누 > 성적 > 나의성적과 같은 값: 전체 평점(4.3 만점)·백분율·총 이수학점, 전공별 학점·평점, 학기별(1·2학기, 여름·겨울학기) 이수학점·평점(`gpa_4_0`, `gpa_4_5` 환산 포함)·전공 학점·비고, 과목별 코드·분반·이름·학점·등급·이수구분(교양/전필/전선)·재수강 여부.
- `credits_by_category`는 F·U를 뺀 과목 학점을 이수구분별로 더한 계산값이다. 공식 총 이수학점은 `overall.credits`이고, 둘이 다르면 `notes`에 적는다.
- 학생교류(타교 이수)와 학점 인정 내역이 있으면 `exchange_credits`, `recognized_credits`로 준다.
- `--year`, `--term`, `--course`로 좁히고, `--summary`(`include_courses=false`)면 학기 요약만 준다.

## 졸업요건 (`mysnu_graduation`)

- 마이스누 > 졸업 > 졸업시뮬레이션 결과조회와 같은 값: 졸업 기준학점, 취득학점, 부족 학점, 영역별 학점(교양·전공필수·전공선택·일반선택·교직·그 외), 판정, 전공별 전공필수/전공선택 기준과 이수 학점·전공 평점·판정, 못 채운 조건 목록(조건 이름, 영역, 부족 내용).
- 이 결과는 학생이 마이스누에서 "실행"을 눌렀던 때 저장된 기록이다. 지금 성적표 총 학점(`live_credits`)과 다르거나 오래 전에 돌린 것이면 `stale: true`와 이유를 준다.
- 시뮬레이션을 새로 실행하는 건 마이스누 기록(스누지니 결과 포함)을 덮어쓰는 동작이라 이 도구는 하지 않는다.
- 대학원생 결과는 학사와 다른 표(`GRD_GRDT730`)를 쓰는데, 실제 계정으로는 학사만 확인했다.

## 학적 (`mysnu_record`)

- 이름·학번·단과대·학과·전공·과정·학생 구분·입학 구분, 학적 상태(재학/휴학)와 휴학 종류, 학년, 등록 학기 수, 휴학 횟수, 재학연한, 전공 목록(복수·부전공, 포기일), 지도교수 이름.
- 휴학·복학 등 학적 변동 신청 내역(학기, 신청일, 내용, 처리 상태)과 지금 신청 창이 열려 있는 학적 변동(휴학·복학·자퇴 등, 안내문 포함), 학사경고 내역(학기, 평점, F·U 과목 수와 학점).
- 주민등록번호, 생년월일, 성별, 국적, 교직원 번호는 SHINE이 보내도 결과에 넣지 않는다.

## 등록금 (`mysnu_tuition`, `mysnu_tuition_installment`)

- 마이스누 > 등록 > 등록금고지서 출력·등록내역조회·분납신청과 같은 요청을 쓴다. 학기를 안 주면 학교가 정한 지금 등록 학기다. `--term 여름|겨울`은 계절학기 고지서 화면을 읽는다(칸 이름은 실제 계절학기 고지서로 아직 확인하지 못해 `fields_verified=false`).
- 입학금·수업료·합계별 고지액·장학 감면·이미 낸 돈·낼 돈(`to_pay`), 선택 납부인 학생회비, 계약학과 여부, 낼 돈이 있을 때만 본인 가상계좌(농협·신한·우리), 학교 화면 기준 등록 대상·휴학 신청자 여부·고지서 출력 기간·납부 기간, 지금 학기 납부 상태, 분납 가능 여부와 이유, 학기별 납부 내역.
- 고지서가 없으면(휴학·미산출) `has_bill=false`와 이유를 준다. 휴학 신청자는 학교 화면에서 고지서 출력이 막혀 있다는 것도 `site.notes`로 알려 준다.
- 납부는 학생이 은행 이체로 직접 한다. 이 도구는 돈을 보내지 않는다. 고지서 PDF는 학교 OZ 뷰어가 저장 사유를 기록해야 저장돼서 내려받지 않는다.
- 분납 신청은 학교가 정한 횟수로 낼 돈을 나눈 회차별 금액(1,000원 단위로 내리고 나머지는 마지막 회차)을 보여 주고, 사유와 보호자 동의 확인이 있어야 보낸다. 전액 장학생·재입학생·휴학 신청자·등록 대상이 아닌 학생은 학교 규칙대로 막는다. 보낸 뒤 신청 내역에서 결과를 확인한다. 요청 모양은 학교 화면 코드에서 읽었고 실제 전송으로는 아직 확인하지 않았다(`request_verified=false`).

## 전자증명서 (`mysnu_cert_*`)

- 마이스누 > 증명서 > 전자증명서 발급·증명발급 신청내역 조회와 같은 요청을 쓴다. 학적이 여럿이면 `identity`로 고른다.
- `list`: 지금 그 신분으로 전자 발급할 수 있는 증명서, 영문 가능 여부, 수수료, 발급 부서, 석차 표시 같은 출력 옵션, 등록금납부확인서의 연도 선택지, 도서 장기 미반납·대여장학금 미납 같은 발급 제한.
- `history`: 신청일·발급일·처리 상태·부수·수수료, 전자증명서는 유효기간(발급 후 30일)과 내려받기 가능 여부. `id`는 학교의 발급 일련번호다.
- `download`: 발급이 끝났고 유효기간 안인 전자증명서 PDF를 다운로드 폴더에 `0600`으로 저장한다. 학교도 유효기간이 지난 파일은 막는다. 전자서명이 든 원본이라 고치면 진본 확인이 깨진다.
- `issue`: 학교 화면과 같은 순서(신청 목록 비우기 → 담기 → 신청)로 전자증명서를 신청하고, 발급 내역에서 새 항목을 찾아 돌려준다. 국문·영문 각 0~5부. 영문은 사용처(`purpose`), 등록금납부확인서는 연도(`optVal4`)가 필요하고 없으면 선택지를 돌려준다. 교육비납입증명서는 연말정산 발급 기간에만, 납부 내역이 있는 연도(`optVal16`)로, 학교 안내문(학자금대출 납부분 공제 제외)을 학생이 확인한 뒤(`--confirm paid_doc_notice`) 신청한다. 수수료가 붙은 증명서와 교원자격증(비밀번호 재입력)은 신청하지 않는다. 실제 신청으로는 아직 확인하지 않았다(`request_verified=false`).
- `postal-info` / `postal`: 마이스누 '인터넷 우편신청'. 우편으로 받을 수 있는 증명서와 수수료, 국내 배송(익일특급) 요금, 봉인(씰링) 장당 요금, 해외 배송 요금표(EMS·UPS 지역별), 해외 나라 코드(`--countries`), 입금 계좌(농협, 서울대학교(학사과))를 읽는다. `postal`은 학교 화면 순서(신청함 비우기 → 담기 → 배송비·봉인 요금 → 저장)로 신청하고 우편 신청 내역에서 새 항목을 확인한다. 받는 사람 이름·우편번호·주소·유선전화·휴대전화·이메일은 학교 화면 필수 항목이다. 돈은 보내지 않는다: 학생이 안내된 금액을 신청자(또는 `--payer`) 이름으로 입금해야 발송된다. 첨부파일 칸은 비워 둔다. 학생 신분만 신청할 수 있다. 신청자 유선전화·휴대전화·이메일은 학교 화면처럼 마이스누 값으로 채우고, 비었거나 바꿀 때는 `--applicant-phone/--applicant-mobile/--applicant-email`(도구는 `applicant`)로 준다. 석차·포상 같은 출력 옵션 문구는 학교가 계산하는 값을 채우지 않으므로 우편에서는 연도·학기 옵션(optVal1~11, 13)만 받는다. 국내 배송명은 화면에 보이는 '익일특급'으로 보낸다(화면 바인딩 값은 확인 못 함). 학교가 신청함에 담은 증명서·부수가 요청과 다르거나 신청함 기준 금액이 미리 보기와 다르면 신청함을 비우고 멈춘다. 실제 신청으로는 아직 확인하지 않았다(`request_verified=false`).
- 인터넷 출력(OZ 프린트) 증명서와 등록금 고지서 PDF는 학교 전용 보고서 뷰어(OZ)로만 만들어져 아직 다루지 않는다.
- 주민등록번호·이름·학번 같은 신분 정보는 결과에 넣지 않는다(신분은 단과대·학과·과정·학적 상태로만 보여 준다).

## 강의평가 (`mysnu_lecture_eval`, `mysnu_lecture_eval_submit`)

- 마이스누 > 수업 > 강의평가와 같은 값: 학기의 평가 차수(정기·중간)와 기간, 대상 과목(과목명·교수·평가 여부·지금 할 수 있는지), 과목을 고르면 문항(`q1`…, 화면 번호 `2-1` 같은 라벨, 점수 척도나 선택지, 필수 여부)과 저장된 답.
- 학기를 안 주면 학교가 정한 지금 평가 학기를 쓴다. 대상이 없으면 "대상 과목이 없어"라고 분명히 말한다. 같은 과목이 정기·중간 둘 다 있으면 키 끝에 `/mid`가 붙고, 열린 쪽(같으면 정기)을 고른다.
- 제출은 학교 화면처럼 저장 → (`--confirm`이면) 확정 두 단계다. 확정하면 고칠 수 없다. 답은 `q3=5`, `2-1=4`처럼 주고, 빈 객관식은 `--default-score`로 채울 수 있다. 저장 뒤 다시 읽어 확인한다. 평가 기간이 아니면 `not_allowed`.
- `--ta`는 조교평가(같은 방식, 다른 척도)다.
- 결과에 학번 같은 개인 키는 넣지 않는다. 실제 계정으로는 지난 학기 조회와 미리 보기만 확인했고, 저장·확정 요청은 화면 코드로 만든 모양이라 실제로 보내 본 적은 없다.

## 강좌 설문 (`mysnu_surveys`, `mysnu_survey_submit`)

- 학교가 강좌별로 여는 설문 목록과 문항, 제출. 지금 열린 설문이 없으면 없다고 말한다. 제출은 미리 보기 기본이다.

## 학적변동 (`mysnu_status_changes`, `mysnu_major_programs`, `mysnu_status_apply`)

- `status`: 마이스누 > 학적 > 학적변동·전과·전공 신청 화면에 지금 열린 신청(이름, 기간, 다룰 `--form`)과 내 신청 내역(진행 상태, 취소 가능 여부). 학과별 다전공 지원서처럼 만들지 않은 양식은 `unsupported`로 이유와 함께 나온다.
- `status-apply`의 양식: `leave`(휴학: 종류·사유는 학교 코드 목록에서 고르고, 복학 예정 학기가 한 번에 쉴 수 있는 학기 수·휴학 연한을 넘는지, 군·출산·유학 날짜, 등록금 반환/이월과 반환 계좌, 첨부 확인), `return`(복학: 학교 기본 학기가 늦게 바뀌면 열린 창의 학기를 따른다), `withdraw`(자퇴), `record_fix`(국문·영문·한자 이름, 국적. 주민등록번호 정정은 받지 않는다), `transfer`(전과: 지원 학과, 주·야간, 학교의 지원 자격 확인), `major_assign`(전공배정: 지망 순서). `--cancel`은 학교가 허용하는 신청만 취소한다.
- 학교 화면의 기간·자격 확인을 먼저 하고, 막히면 학교가 말하는 이유로 멈춘다(`blocked`). 빠진 값은 `needs_input`으로 고를 수 있는 값과 함께 돌려준다.
- 학생 본인이 하는 서약·동의(등록금 반환 서약 5개와 최종 확인, 전과하면 연계 과정이 취소된다는 안내, 개인정보 수집·이용 동의)는 도구가 체크하지 않는다. 미리 보기의 `needs_confirmation`에 id와 문구가 나오고, 학생이 동의한 id를 `--confirm`(MCP `confirmations`)으로 넘겨야 `--execute`가 보낸다. 빠지면 `needs_confirmation`으로 멈추고 아무것도 보내지 않는다.
- 첨부(최대 5개)는 `--execute` 때만 SHINE 파일 서비스로 올리고, 올라간 걸 확인한 뒤 신청한다. MCP/OpenAPI에서는 데이터 폴더의 파일이나 `{name, content_base64}`만 받는다.
- 보낸 뒤에는 신청 내역을 다시 읽어 확인한다. 실제 신청은 개발 중 한 번도 보내지 않았다(`request_verified: false`).

## 교내 장학 (`mysnu_scholarships`, `mysnu_scholarship_simulate`, `mysnu_scholarship_apply`)

- `scholarships`: 지금 열린 교내·외부 장학 신청, 내 신청과 진행 상태, 선발 내역(학기, 구분, 장학명, 금액), 그 해 월별 장학 일정. 국가장학금은 한국장학재단에서 신청한다는 안내와, BK21 협약은 학생이 직접 전자서명해야 한다는 안내가 함께 나온다.
- `scholarship-simulate`: 학교의 장학 모의 판정. 학교가 기준을 올려 두지 않았으면 빈 결과가 나오고, 그렇다고 말한다.
- `scholarship-apply`: `main`(장학생 신청), `living`(생활비 장학, 차수는 열린 창에서), `emergency`(긴급 장학), `outside`(외부 장학). 주거 형태, 학비 부담자, 주소, 보호자, 사유, 첨부를 받는다. 등록된 계좌가 없거나 한국 국적 학생의 예금주가 본인과 다르면 멈춘다. 계좌번호·주소는 결과에 넣지 않는다.
- 개인정보 동의와 국가유공자·북한이탈주민·기초생활수급자 신고(`--declaration`)는 `needs_confirmation` id로 호출한 쪽에 넘긴다. `--cancel`은 제출한 신청을 되돌리고, `--delete`는 작성 중인 신청서를 지운다.
