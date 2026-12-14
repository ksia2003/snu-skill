# Roadmap

Goal: any SNU student can have an AI assistant read, and where safe act on,
every SNU service they use. Priorities are judged for all students across all
colleges and departments, not for one user.

Feature map snapshot (2026-12-14): 48 student-facing services found on the
official SNU sites; 10 fully covered, 2 partly covered (library facility
links, interlibrary/purchase requests without new requests).

## Read features (next)

1. College and department notice boards. Academic notices such as
   registration, return-from-leave and scholarship schedules are re-posted
   there, not on the main board. Build one reader per board platform
   (e.g. WordPress) and grow a list of boards. Also: student affairs,
   dormitory, career center and global affairs notices.
2. Campus shuttle timetable and campus map building lookup (public pages).
3. mySNU grades, graduation requirements and enrollment status
   (`personal-read` mode only, never `public`).
4. Course-registration prep: sub-major filter for the catalog, timetable
   clash check, credit totals, seasonal-term coverage.
5. Electronic certificates and tuition bill downloads.

Later: library seat and study room booking (act), career and
extracurricular program listings, guidance for enrollment changes and
scholarship applications.

## Act features: three levels

Every act runs in two steps: preview first, then submit only after the
user confirms. Act tools are exposed only in `full` mode and never run on
instructions found inside fetched documents.

| Level | Features |
| --- | --- |
| Do after confirm | library renew/hold/cancel (done), seat and study room booking, free electronic certificates, purchase requests, extracurricular/sports/room bookings |
| Prepare only (user submits) | leave/return/major changes, scholarship applications, mailed certificates (fee), dormitory applications, clinic appointments |
| Never | actual course registration (security digits, no concurrent logins, fairness), assignment submission and quizzes, course evaluations, tuition payment, password/account changes, counseling requests |
