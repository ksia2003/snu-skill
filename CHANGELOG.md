# Changelog

## [Unreleased]

### Added
- **Course Registration Acts (`snu sugang act` / `sugang_act`, `snu sugang my` / `sugang_my`)**: Adds and removes interest courses (관심강좌), cart and pre-registration cart items, and registers or drops courses, including 예비수강신청. Every act is a preview by default: it sends nothing and returns the exact URL and form it would send with the course's seats and warnings; `--execute` sends it. Where the site asks for its security digits, the tool saves the site's image under `downloads/` (`0600`) and returns it (MCP embeds the image) with `needs_security_code`; the person reads the digits and the caller sends them with `--code`. The digits are never read or bypassed. A retake prompt stops with `needs_retake_confirmation` until `--confirm-retake`. Results are `done`, `refused` (with the site's message), or `taken_over` when another login ended the session. `my` lists interest courses, cart, pre-registration cart, registrations and pre-registrations. The registration site session is opened once in a headless browser from the saved SSO login and only its cookies are cached (`sugang_state.json`, `0600`), tied to that SSO login and reopened once when it ends; opening it logs out other registration-site sessions of the same account, and the answer says so. The remove/drop request shape and the logged-in list pages were read from the site's scripts and are marked unverified. `sugang_act` is exposed only in full mode; `sugang_my` and `sugang_history_check` in personal-read and full (public 19, personal-read 38, full 44).
- **Timetable Check (`snu sugang plan` / `sugang_plan`, `snu sugang history` / `sugang_history_check`)**: `plan` takes up to 15 sections and returns each one's time, credits and seats, clashes by day with the overlapping minutes, the credit total against a cap (`--cap`, default 18), full sections, sections without a time yet, and the syllabus prerequisite; a course given without a section returns its sections to pick from. `history` (login) adds the student's mySNU grades: whether the same course code or title was taken before, whether an undergraduate retake is allowed (C+ or below and F, retake grade capped at A0), and whether a listed prerequisite appears on the transcript (matched by name, a hint only).
- **Sub-Major Filter (`snu sugang majors` / `sugang_majors`, `snu sugang search --major` / `sugang_search` `major`)**: Lists a department's own majors (e.g. 전기정보공학부 → 인공지능반도체) and the union/linked majors, and filters a catalog search by one, by name, part of a name or code. Union majors work without `--dept`.
- **MCP Image Types and Array Arguments**: Embedded tool images now carry their real type (PNG, JPEG or GIF), and tool arguments of type array are validated (list, item type, item length, at most 50 items unless the schema says fewer).
- **mySNU Grades, Graduation Check and Student Record (`snu mysnu grades|graduation|record` / `mysnu_grades`, `mysnu_graduation`, `mysnu_record`)**: Reads your own records from mySNU's academic screens (SHINE) after SSO login. `grades`: overall GPA (4.3 scale), percentage and credits, per-major credits and GPA, per term (regular, summer, winter) credits, GPA with 4.0/4.5 conversions and remarks, and each course's code, credits, grade, category (교양/전필/전선) and retake flag, plus credits by category without F/U and exchange/recognized credits; filter with `--year`, `--term`, `--course`, or `--summary` for term totals only. `graduation`: the stored graduation self-check result with required and earned credits, credits short, credits by area, per-major required/elective progress and verdict, and every unmet condition; it compares the stored result with the live transcript and flags it as `stale` with the reason, since re-running the simulation would overwrite the stored result. `record`: enrollment status (재학/휴학 and leave type), year, registered semesters, leave count, limits, college/department/major, majors list, advisor name, leave/return application history with progress, the status-change applications open right now, and academic warnings. Resident registration number, birth date, gender, nationality and staff numbers are never returned. The SHINE session is opened once in a headless browser from the saved SSO cookies and only the mySNU/SHINE cookies are cached (`mysnu_state.json`, `0600`), tied to that SSO login and reopened once when SHINE says the session ended. Personal-read and full modes only.
- **Campus Shuttle Timetable (`snu campus shuttle` / `campus_shuttle`)**: Reads the school's shuttle pages live (no login) and returns every Gwanak shuttle route (통학셔틀 to 서울대입구역, 대학동, 사당역, 낙성대; 교내순환 순환도로 and 호암경유 역방향; 야간 도서관셔틀; 심야셔틀; staff buses with `--all`), its stops and its timetable, plus the Gwanak↔Siheung shuttle (Mon–Fri departures). Each route gets the next departure or the current headway for `--at` (default now, KST); which timetable applies (학기 / 계절학기 / 방학) comes from the official academic calendar and can be set with `--period`. After-midnight times count toward the previous evening's service. A query narrows by route or stop (`대학동`, `2공`, `심야`, `시흥`) and adds the city and village buses that pass that stop; `장애` returns the wheelchair-lift vehicle service. Where the school's two shuttle pages disagree, both versions are shown. Weekend and holiday service is not published, and the answer says so.
- **Campus Building Lookup (`snu campus building` / `campus_building`)**: Finds a Gwanak building by number (`301`, `75-1`), classroom code (`301-118`, `26-B101`, `43-1-101`, with a floor guess), name, nickname (`학관`, `중도`, `신공`, `로스쿨`) or a shop inside it (`약국`, `편의점`, `투썸`). Returns the Korean and English names with where each name comes from, the zone on the official printed campus map, the restaurants, cafés and shops inside (read live from the school's amenities page) and Kakao Map / Naver Map search links. The directory (`snu_core/campus_buildings.py`) comes from the official campus map indexes; the interactive map site refuses scripted clients, so it is linked rather than read.
- **Department & College Notices (`snu portal dept-notices` / `portal_dept_notices`, `snu portal dept-boards` / `portal_dept_boards`)**: Reads 121 public notice boards (all 16 colleges plus 학부대학, 7 graduate schools, departments and interdisciplinary majors, 관악학생생활관, 학생처, 경력개발센터, 국제협력본부) without login. `--dept` takes a name, part of one or a common short name (`화생공`, `컴공`, `공대`) and falls back to the college board for departments that post there or whose own site can't be read, naming the department and the reason in `proxied_for`, `note` and the CLI output; an exact department name only picks that department (`의예과` no longer picks 수의예과); `--query` searches titles on one department's boards or across every board. Results are newest first with `YYYY-MM-DD` dates, the board and the link; posters' names are never read. Boards that fail are listed in `failed_boards` while the rest still answer. One reader per board engine (SNU WordPress RSS, SNU standard CMS, KBoard, Gnuboard, eGovFrame, the medical campus CMS, JSON list APIs whose poster fields are never read, and a few single-site layouts) and one data line per board in `snu_core/dept_boards.py`. Requests are HTTPS-only, locked to the board's own host, capped at 4 MiB and run a few boards at a time. Boards that show only month-day dates get their year from the list order. The dormitory site is read one request at a time, 1.6 s apart, because it answers fast repeat requests with another category's page.
- **Course Catalog Department & Classification Filters (`snu sugang search --dept/--class` / `sugang_search` `department`, `classification`)**: Lists the courses a department or college offers (e.g. `--dept 화생공 --class 전공` for "what major courses open next term?"), with the keyword now optional. Department names resolve from the official name, the name without its suffix, abbreviations (`화생공`, `컴공`), a few everyday aliases (`수학` → 수리과학부), the English name or the catalog code, using a built-in code snapshot and asking the site per college only when the snapshot has no match; ambiguous names return the candidates with their codes. 교과구분 accepts `교양`, `전필`, `전선`, `전공` (= 전필 + 전선) and the site's other categories.
- **mySNU 전체공지 Search (`snu portal notices <keyword> --category mysnu` / `portal_notices`)**: A keyword now searches the titles of the whole mySNU 전체공지 board (no login) instead of only the handful of urgent posts on the login page, newest first, with `YYYY-MM-DD` dates, the board's own category (`board_prefix`, e.g. 긴급/작업공지, 예비군) and the site-wide hit count (`mysnu_board_total`); `--page` moves through older matches and `--limit` above 20 asks for 50 posts per page. The combined `all` search includes these results. Without a keyword the urgent list is shown as before. Writer names on the board are not read.
- **Past-Date Deadline Replay (`snu etl upcoming --as-of` / `etl_upcoming` `as_of`)**: Replays the cross-course deadline dashboard as of a past KST moment (`YYYY-MM-DD` or `YYYY-MM-DD HH:MM`), so a past term's deadlines can be checked while no term is active. Replay mode fetches every assignment and filters by `due_at` (Canvas `upcoming`/`overdue` buckets are relative to the real now), rebuilds whether each item was submitted from its current `submitted_at`, ignores Canvas's current `missing` flag, and labels the output as a replay with a note that scores, late flags and the assignment list itself are current. Items submitted only after that moment show when they were later submitted.

### Changed
- **Course Catalog Paging in Winter (`snu sugang search --page`)**: A later page of a search with no term given now also moves from the empty seasonal catalog to the next regular term, so paging through a department's list stays on the same term. The listing says how to see more when there are more results.
- **Deadline Listing (`snu etl upcoming`)**: Overdue items now read "N시간 지남" instead of a negative "남음" count.
- **Course Catalog Default Term in Winter (`snu sugang search` / `syllabus` / `seats`)**: When no term is given during the winter session and the winter catalog has no match, the search now tries the next year's 1학기 (published in December, the term students are planning for) before the 2학기 that just ended. The note reads "겨울학기에는 없어서 정규학기로 바꿔 찾음" instead of claiming the seasonal term was not opened.
- **Campus Notices (`snu portal notices`)**: Dates from all three boards are shown as `YYYY-MM-DD`, and the combined (`all`) list is sorted newest first, so months-old pinned course-registration posts no longer sit above today's notices.

### Fixed
- **Academic Calendar Future Year (`snu portal calendar --year`)**: Asking for a year the school site has not published yet now says so plainly (and that the current year already covers the next January–February) instead of a "blocked redirect" security error.
- **Course Search Listing**: Sections with no teacher or no class time yet show "담당 미정" and "수업시간: 미정 (수강편람에 아직 없음)" instead of a bare credit count or nothing.
- **Library Hours / Facilities (`snu library hours` / `facilities`)**: The date reads `2026-12-14` instead of `20261214`, and facility links no longer carry a raw `&#038;` that broke the account page URL.

## [1.0.2] - 2026-12-14

### Fixed
- **Python 3.10 Permanent Redirects (`snu_core/security.py`)**: `SafeRedirectHandler` now follows HTTP `308` redirects on Python 3.10, whose standard redirect handler predates `308` support and raised `HTTPError` instead.
- **CI Timing Stability (`tests/`)**: The `strip_html` linear-scaling test now takes best-of-7 samples with a 12x bound (still well under the ~16x a quadratic scanner would show), so shared CI runners no longer fail it by jitter.

## [1.0.1] - 2026-12-14

### Fixed
- **Academic Calendar Month Headings (`snu portal calendar`)**: January and February headings no longer repeat the year (`2027년 2027년 1월` → `2027년 1월`); the SNU site already includes the year in those month labels.
- **Course Catalog Single-Line Fields (`snu sugang syllabus` / `sugang_syllabus`)**: HTML line breaks (`<br>`, including escaped `&lt;br&gt;`) in fields such as the grading scale are now turned into spaces instead of being shown raw in text and JSON output.

## [1.0.0] - 2026-12-14

### Added
- **Cross-Platform CI Workflow (`.github/workflows/ci.yml`)**: Automated test matrix across Ubuntu, macOS, and Windows on Python 3.10, 3.11, 3.12, and 3.13 with zero third-party packages, Python 3.10 AST syntax verification, version parity checks, and `git ls-files -z` repository hygiene checks.
- **Bilingual Quick Start (`README.md`)**: Added an English Quick Start section alongside the Korean documentation for international SNU students and researchers.

### Fixed
- **Central Library Silent JWT Renewal & Session Cookie Persistence (`snu_core/auth.py`, `snu_core/adapters/browser.py`)**:
  - Restored live session cookies (`PHPSESSID`, `JSESSIONID`) directly into `--profile` `server-browser` instances via stdin `batch` `cookies set` (preserving RFC 6265 host-only vs domain scope without CLI argument exposure) instead of no-op `state load` after browser idle shutdowns.
  - Allowed intermediate `nsso.snu.ac.kr/sso/usr/login/link` Pass-Ni auto-POST relays to complete silent SSO handoffs instead of aborting on first sight of `nsso.snu.ac.kr`, and retried `spLogin.php` button discovery until DOM render completes.
  - Preserved valid Central Library Primo JWT (`auth.json`) during background `refresh_etl_session()` renewals while keeping strict account-switch invalidation on interactive logins.

## [0.4.8] - 2026-12-14

### Added
- **Campus Life & mySNU Portal (`snu portal` / `snu_core.portal`)**:
  - `portal_calendar`: Official SNU Academic Calendar (`학년도` March–February rollover, month and keyword filters).
  - `portal_notices`: Unified campus notices combining mySNU urgent/system notices (`my.snu.ac.kr`), SNU official general/job/bidding boards (`www.snu.ac.kr`), and course-registration notices (`sugang.snu.ac.kr`) with keyword search and full detail/attachment views.
  - `portal_dining`: Daily breakfast/lunch/dinner menus, prices, operating hours, and peak hours across all 14 SNU Cooperative campus cafeterias (`snuco.snu.ac.kr`).
- **Course Catalog & Real-Time Seats (`snu sugang` / `snu_core.sugang`)**:
  - `sugang_search`: Course search by title, course code, professor, academic year, semester (`1`, `summer`, `2`, `winter`), degree (`undergrad`/`grad`), grade year, and seat availability, with automatic seasonal-to-regular semester fallback.
  - `sugang_syllabus`: Full syllabus metadata, enrollment restrictions (`openLtRemk`), grading breakdown, generative AI policy, weekly lecture schedule, SNU Central Library textbook `record_id` linkage, and syllabus attachment links.
  - `sugang_seats`: Real-time enrollment, quota, current-student quota, remaining seats, cart (`장바구니`) competition ratio, and section-level restrictions.
  - `sugang_download` & `snu sugang view`: Safe streaming download of attached syllabus files (`shine.snu.ac.kr`) into `downloads/` (`0600`) with magic-byte validation and one-step PDF page rendering.

### Security
- Capped intermediate `30x` redirect response bodies (`64 KiB`) and enforced pre-connection redirect host allowlists (`SafeRedirectHandler`).
- Added `csrftoken`, `_csrf`, `xsrf_token`, and `xsrftoken` redaction across all output channels.
- Replaced regex HTML tag stripping with a strictly linear `O(n)` single-pass scanner (`_linear_strip_html_tags`).

## [0.3.20] - 2026-12-14

### Added
- **SNU New eTL (`snu etl` / `snu_core.etl`)**:
  - Public eTL system notices, SNUON open courses, and e-Class catalog search (`etl_public`).
  - Enrolled courses (`etl_courses`), cross-course upcoming deadline dashboard (`etl_upcoming`), per-course assignment/quiz status (`etl_assignments`), course announcements (`etl_notices`), weekly modules & files (`etl_materials`), safe material download (`etl_download`), and one-step PDF lecture slide viewing (`snu etl view`).
  - Optional Canvas personal access token registration via hidden prompt or stdin (`snu auth etl-token`).

### Security
- Hardened proxy-free DNS-pinned HTTPS transport, atomic dual-session commit/rollback across Primo and eTL accounts, allowlist-only HTTP request logging, and `O(n)` multi-encoding/quoted secret redaction.

## [0.2.5] - 2026-12-13

### Added
- **Universal Architecture & SNU Central Library (`snu auth`, `snu library`, `snu mcp`, `snu serve`)**:
  - CLI skill launcher (`scripts/snu`, `scripts/snu.cmd`), non-destructive multi-tool installer (`install.py`), UTF-8 `stdio` MCP server (`snu mcp`), and remote Web AI Connector (`snu serve`: Streamable HTTP `/mcp`, OpenAPI 3.1 `/openapi.json`, expiring HMAC-signed `/files/...`, and 3-tier `--access-mode public|personal-read|full`).
  - Central Library catalog/ebook/article/thesis/course-reserve search, domestic ebook platform search (Bookcube, Yes24, Kyobo), live branch hours, facilities, loan status/renewal/holds/requests, off-campus proxy URL conversion, direct PDF download, TOC/keyword page finder (`pdf-toc`), page image/text renderer (`pdf-view`), and multi-page web-only reader capture (`web-view`).
