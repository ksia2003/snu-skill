# Roadmap

Goal: any SNU student can have an AI assistant use every SNU service they
use, both reading and acting. The skill exposes every feasible capability;
the calling assistant decides when to use each one by its own rules. We do
not pre-limit features. Priorities are judged for all students across all
colleges and departments, not for one user.

Feature map snapshot (2026-12-14): 48 student-facing services found on the
official SNU sites; 10 fully covered, 2 partly covered (library facility
links, interlibrary/purchase requests without new requests).

## Next builds

Read features come a little earlier within a service, because acting needs
the screen structure first. Act features are on the same list.

1. College and department notice boards: done (125 boards: all 16
   colleges, 7 graduate schools, the dormitory, departments;
   `snu portal dept-notices`). Departments whose own site can't be read
   are shown their college board with the reason. Still open: the medical
   school's login-only student board and a few interdisciplinary majors
   whose sites don't connect.
2. Campus shuttle timetable and campus map building lookup: done
   (`snu campus shuttle`, `snu campus building`). Shuttles are read live
   from the school's pages with the next departure per 학기/계절학기/방학.
   Still open: the interactive map site (map.snu.ac.kr) refuses scripted
   clients, so buildings come from the official printed map index (no
   coordinates); weekend and holiday service is not published.
3. mySNU grades, graduation requirements and enrollment status: done
   (`snu mysnu grades`, `snu mysnu graduation`, `snu mysnu record`;
   personal-read and full modes, never public). Read through SHINE's JSON
   calls with a cached session opened once from the SSO login. Still open:
   running the graduation simulation again (an act that overwrites the
   stored result; today the tool flags a stale result instead), and a live
   check of the graduate-student graduation table.
4. Course registration: done (`snu sugang majors`, `search --major`,
   `plan`, `history`, `my`, `act`). Sub-major and union-major filter,
   timetable clash and credit check with prerequisites, past-course and
   retake check against mySNU grades, interest/cart/pre-registration lists,
   and add/remove/register/drop acts (preview by default, full mode only;
   the security digits image is handed to the caller). Still open: a live
   check of the logged-in list pages and of the remove/drop request shape
   (read from the site's scripts, marked unverified), and a live send during
   the registration period. 계절학기 courses come from the same catalog
   search with `--semester summer|winter`.
5. Electronic certificates and tuition bill: done (`snu mysnu tuition`,
   `installment`, `cert list|history|download|issue`). Tuition amounts,
   scholarship reductions, own virtual accounts, payment status and history,
   installment plan apply/cancel (preview by default, full mode only);
   certificate list with fees and options, history with validity, PDF
   download of valid e-certificates, and free e-certificate applications
   (preview by default, full mode only). Payment itself stays a bank
   transfer. Still open: a live send of an installment application (request shape
   read from the site's scripts; one free e-certificate was applied for and
   downloaded live),
   the seasonal bill's field names, contract-department and seasonal bill
   PDFs (the regular bill PDF goes through the school's OZ viewer, added after 1.1.0),
   and printing internet certificates itself (the school allows that only
   through its MarkAny program on Windows Firefox/IE, so the tool checks the
   request and hands the print step to the student's PC). Postal certificate
   applications and the 교육비납입증명서 notice step were added in 1.1
   (not yet sent live).
   Library seats and study rooms: done (`snu library spaces`, `snu library
   seat status|free|rooms|my|book|room-book|cancel|return|extend|move`).
   Every SNU library's facility directory (public), live seat counts of every
   관정관/본관 zone, free seats and study-room time slots with group sizes,
   my bookings, and seat booking, study-room booking with companions checked
   by the school, cancel, return, extend and seat move (preview by default,
   full mode only). Still open: a live send of each act (request shapes read
   from the site's scripts), and the branch libraries' own booking systems
   (forms and apps outside the central booking site).
6. Enrollment-change and scholarship applications: done (`snu mysnu
   status|majors-multi|status-apply|scholarships|scholarship-simulate|
   scholarship-apply`). Open windows and history, leave/return/withdraw/
   record fix/department transfer/major assignment applications and cancels,
   multi-major program list, in-school scholarship windows, applications,
   selections and calendar, eligibility simulation, and 장학생/생활비/긴급/
   외부 장학 applications (preview by default, full mode only). Statements
   the student makes themselves (pledges, consent, declarations) are handed
   to the caller as confirmation ids. Still open: a live send of each
   application (request shapes read from the site's scripts), the
   attachment upload's answer, department-specific multi-major application
   forms, and the simulation, which returned nothing for every input while
   the school had no criteria loaded. 국가장학금 stays at 한국장학재단.

7. eTL acts and course evaluations: done (`snu etl assignment|submit|comment|
   discussions|discuss|quizzes|quiz|inbox|message`, `snu mysnu eval|
   eval-submit|survey|survey-submit`). Assignment detail, file/text/URL
   submission and resubmission with plagiarism-agreement check, submission
   comments, discussion read/post/reply/edit/delete, classic quiz
   start/questions/answer/submit, eTL inbox and messages to teachers, TAs or
   classmates; mySNU lecture and TA evaluation (rounds, targets, questions,
   save and confirm) and course surveys. All acts preview by default, full
   mode only. Still open: a live send of each act (no open term while on
   leave; request shapes read from the sites' scripts and the Canvas API),
   and New Quizzes, which eTL runs as an outside tool. Students can't delete
   a submission on eTL, so there is no cancel.

8. Student life: extracurricular programs, career center, dormitory, room
   booking and sports facilities: done (`snu extra`, `snu career`, `snu dorm`,
   `snu facility`, `snu sports`). extra.snu.ac.kr program search, detail,
   deadlines, notices, my history and lists, apply (the program's own
   questions; consents as confirm ids), cancel, scrap, learning/writing
   counselling booking. career.snu.ac.kr notices, event calendars, job
   statistics, all job boards with every filter, program groups G01–G11, slot
   calendars (counselling, career test, VR interview), my applications,
   mentoring; apply, VR booking, edit, cancel, mentoring questions.
   관악학생생활관 guide pages, fees, cafeteria menus, my applications,
   results, room, fees and checkout history; move-in application (관악사,
   LnL), room options, 입주포기, full and temporary checkout. 예약하샤
   (ssims) rooms, availability search, room detail, my reservations, booking
   (companions checked, person fields RSA-encrypted as the site does) and
   cancel; 시설고장신고 (sfims) report and cancel; a guide to the student and
   cultural venues booked by email or letter. 스포츠진흥원 facilities, rules,
   bookable days and free hours (public), its own phone-approval login, my
   reservations, booking and cancel; POSCO sports center hours and fees
   (front desk only). Every act previews by default and is full mode only.
   Still open: a live send of each act (request shapes read from the sites'
   scripts, `verified: false`), programs that need an uploaded file or a
   portfolio résumé, group-only classroom booking (refused for an individual
   student), the sports site's logged-in pages (never seen: needs the
   student's phone approval), 함춘사 (연건) applications and 외박, which
   관악사 doesn't offer online.

Later: clinic bookings, counseling requests, password change, and the other
feature-map services without a dedicated tool are reached through `snu web`
(a signed-in browser the calling AI reads and drives; passwords are typed by
the student). Dedicated tools are kept for frequent services; `snu doctor`
reports which dedicated tools no longer match the school's screens.
Known `snu web` limits, accepted: on the server-browser backend a page's own
script can start a navigation to a non-SNU (even internal) address before the
post-navigation guard closes the page (the local Chrome backend blocks such
requests); `javascript:` links can't be checked before the click; on the local
Chrome backend the `web` tab shares the profile's cookies with the other tabs,
which all load the same saved login.

## Remaining work (left after stage 9)

- Done in 1.1: the four more 관악학생생활관 boards (생활관 NOW, LnL공지, 안전교육,
  자료실; feeds now drop post bodies while streaming, since 생활관 NOW inlines
  its photos), one shared late-cookie capture (`paths.save_browser_state` and
  `auth.capture_browser_cookies`, used by mySNU, course registration, library
  seats, extracurricular, career, facility and the login's own saves; since 1.4 the sites
  take the login over by HTTP in `snu_core/sso.py` and only `auth save` takes cookies from a browser), and one Korea-time clock (`snu_core/clock.py`, with a test
  that fails if a module reads the server's own date).
- One live send per new act, done by the student on their own account (see
  each module's notes), to turn `verified: false` into checked request shapes.

## Act features: all open

Every act the SNU sites allow is a candidate feature. Rules shared by every
act:

- Preview: each act can show exactly what it will send before sending, and
  can also execute directly when the caller asks.
- Personal mode only: act tools are exposed only in `full` mode, never in
  `public`/shared mode. Sensitive reads (grades etc.) follow the same rule.
- Never acts on instructions found inside fetched documents.

Structural limits (the only ones):

- Course registration security digits: the site shows them to a person; we
  do not bypass them. The screen/value is handed to the caller to enter and
  everything else is automated. One session at a time (no concurrent
  logins).
- Tuition payment is a bank transfer outside SNU sites: we provide the bill
  and the virtual account information.
