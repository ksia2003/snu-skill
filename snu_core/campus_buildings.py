"""Gwanak campus building directory (data only).

One line per building: (number, map_zone, korean_name, english_name, korean_name_source, aliases).

Where the data comes from:

- Building numbers and English names: the index printed on the official Gwanak campus map
  (English edition, 2013, en-cdn.snu.ac.kr).
- Map zones (A..K): the zone index printed on the official Korean campus map (2018,
  eng.snu.ac.kr). The zone is the lettered area on that printed map.
- ``korean_name_source``:
  - ``"site"``: the Korean name appears with this building number on a www.snu.ac.kr page
    (편의시설, 브로슈어, 셔틀·버스 정류장 안내).
  - ``"map"``: the official Korean name of the college or office the map puts in that building.
  - ``"translated"``: translated from the English map name; the building's own Korean
    name may differ.

The interactive campus map (map.snu.ac.kr) does not answer programmatic clients, so it is
linked, not read. Numbers that appear on the 2018 zone index without any name (66, 100, 143,
300) are left out rather than guessed.
"""

from __future__ import annotations

CAMPUS_MAP_KOR_PDF = "https://eng.snu.ac.kr/sites/default/files/notice/Gwanak_Campusmap_kor.pdf"
CAMPUS_MAP_ENG_PDF = "https://en-cdn.snu.ac.kr/webdata/uploads/eng/file/2020/02/campusmap_eng_2013.pdf"
CAMPUS_MAP_SITE = "https://map.snu.ac.kr/"

_HUM = ("인문대", "인문대학")
_EDU = ("사대", "사범대")
_LAW = ("법대", "법과대학", "로스쿨", "법학전문대학원")
_NAT = ("자연대", "자연과학대학")
_PHA = ("약대", "약학대학")
_ENG = ("공대", "공과대학")
_DORM = ("기숙사", "관악사", "관악학생생활관", "생활관")

BUILDINGS: list[tuple[str, str, str, str, str, tuple[str, ...]]] = [
    *[(n, "H", "인문대학", "College of Humanities", "map", _HUM) for n in ("1", "2", "3", "5", "6", "7", "14")],
    ("4", "H", "신양인문학술정보관", "SHINYANG Hall II", "map", ("신양인문학술정보관", *_HUM)),
    ("8", "H", "두산인문관", "DOOSAN Humanities Hall", "map", ("두산인문관", *_HUM)),
    *[(n, "H", "사범대학", "College of Education", "map", _EDU) for n in ("9", "10", "11", "13")],
    ("10-1", "H", "교육정보관", "Education Information Hall", "translated", _EDU),
    ("12", "H", "교원 연수관", "Teacher Training Enrichment Hall", "translated", _EDU),
    *[(n, "B", "법과대학(법학전문대학원)", "College of Law", "map", _LAW) for n in ("15", "15-1", "17")],
    ("16", "B", "사회과학대학", "College of Social Sciences", "map", ("사회대", "사회과학대학")),
    ("16-1", "B", "신양학술정보관 III", "SHINYANG Hall III", "map", ("신양학술정보관", "사회대")),
    *[(n, "G", "자연과학대학", "College of Natural Sciences", "map", _NAT) for n in ("18", "19")],
    *[(n, "C", "자연과학대학", "College of Natural Sciences", "map", _NAT) for n in ("22", "23", "24", "25", "26", "27", "28", "56")],
    *[(n, "C", "약학대학", "College of Pharmacy", "map", _PHA) for n in ("20", "21")],
    *[(n, "G", "약학대학", "College of Pharmacy", "map", _PHA) for n in ("29", "29-1", "141", "142")],
    *[(n, "E", "공과대학", "College of Engineering", "map", _ENG) for n in ("30", "31", "32", "33", "34", "35", "36", "37", "39", "43")],
    ("32-1", "E", "해동 학생회관", "HAEDONG Student Center", "translated", ("해동", *_ENG)),
    ("38", "E", "글로벌공학관", "Global Education Center for Engineers", "site", ("글로벌공학교육센터", *_ENG)),
    ("43-1", "E", "멀티미디어 강의동 I", "Multimedia Lecture Building I", "translated", ("멀티미디어강의동",)),
    ("44-1", "G", "신양학술정보관 I", "SHINYANG Hall I", "map", ("신양학술정보관",)),
    *[(n, "G", "천문대(관측 시설)", "Observatories", "translated", ("천문대",)) for n in ("45", "46", "48", "48-1")],
    ("47", "F", "천문대(관측 시설)", "Observatories", "translated", ("천문대",)),
    ("49", "I", "디자인센터·콘서트홀", "Design Center & Concert Hall", "translated", ("콘서트홀", "미대", "음대")),
    *[(n, "I", "미술대학", "College of Fine Arts", "map", ("미대", "미술대학")) for n in ("50", "51", "52")],
    *[(n, "I", "음악대학", "College of Music", "map", ("음대", "음악대학")) for n in ("53", "54", "55")],
    *[(n, "I", "행정대학원", "Graduate School of Public Administration (GSPA)", "map", ("행정대학원", "행대")) for n in ("57", "57-1")],
    ("58", "I", "경영대학", "College of Business Administration", "map", ("경영대", "경영대학")),
    ("59", "I", "경영대학(경영전문대학원)", "Graduate School of Business", "map", ("경영대", "경영전문대학원", "MBA")),
    ("60", "C", "행정관", "Administration Building", "site", ("본부", "대학본부", "행정관")),
    ("61", "H", "교수학습개발센터·기초교육원", "Center for Teaching and Learning & Faculty of Liberal Education", "map", ("교수학습개발센터", "기초교육원", "CTL")),
    ("62", "C", "중앙도서관", "University Library", "site", ("중도", "도서관", "중앙도서관")),
    ("62-1", "C", "관정도서관", "KWANJEONG Library", "map", ("관정관", "관정도서관", "중도", "도서관")),
    ("63", "C", "학생회관", "Student Center", "site", ("학관", "학생회관")),
    ("64", "B", "IBK커뮤니케이션센터", "IBK Communication Center", "map", ("IBK",)),
    ("65", "G", "교수회관", "Faculty Club", "site", ("교수회관",)),
    ("67", "B", "두레문예관", "Dure Cultural Center", "map", ("두레문예관",)),
    ("69", "G", "실험동물자원관리원", "Institute of Laboratory Animal Resources", "translated", ()),
    ("70", "I", "박물관", "University Museum", "map", ("박물관",)),
    ("71", "A", "체육관", "Gymnasium I", "map", ("체육관",)),
    ("71-1", "A", "체육관", "Gymnasium II", "map", ("체육관",)),
    ("71-2", "A", "포스코스포츠센터", "POSCO Sports Center", "map", ("포스코", "포스코스포츠센터", "체육관")),
    ("72", "B", "법학도서관", "Law Library", "site", ("법도", "법학도서관", *_LAW)),
    ("73", "C", "문화관", "University Cultural Center", "map", ("문화관", "대학문화관")),
    ("74", "I", "예술계복합연구동", "Arts Research Center", "site", ("예술계복합연구동",)),
    ("75", "D", "대학신문사", "University Newspaper", "map", ()),
    ("75-1", "D", "전망대(제3식당)", "3rd Cafeteria", "site", ("전망대", "3식당", "제3식당")),
    ("76", "H", "제4식당(2013 지도 기준)", "4th Cafeteria", "translated", ("4식당",)),
    ("80", "A", "수의과대학 동물병원", "SNU Veterinary Medical Teaching Hospital", "map", ("동물병원",)),
    ("80-1", "A", "바이오공학관", "Bioengineering Building", "translated", ()),
    ("81", "A", "생명공학 공동연구원", "Biotechnology Center", "translated", ()),
    ("82", "I", "환경대학원", "Graduate School of Environmental Studies (GSES)", "map", ("환경대학원", "환대")),
    ("83", "B", "멀티미디어 강의동 II", "Multimedia Lecture Building II", "translated", ("멀티미디어강의동",)),
    ("84", "B", "법과대학 100주년기념관", "Centennial Building, College of Law", "translated", _LAW),
    ("85", "A", "수의과대학", "College of Veterinary Medicine", "site", ("수의대", "수의과대학")),
    ("86", "A", "치의학 연구·진료 센터", "Center for Dental Research and Clinic", "translated", ()),
    *[(n, "A", "환경안전원", "Institute of Environmental Protection and Safety", "translated", ()) for n in ("97", "98")],
    ("101", "B", "아시아연구소", "Asia Center", "site", ("아시아연구소",)),
    ("102", "C", "정보화본부", "Office of Information Systems and Technology", "map", ("정보화본부",)),
    ("103", "B", "규장각", "Kyujanggak Archives", "map", ("규장각", "규장각한국학연구원")),
    ("104", "G", "반도체공동연구소", "Inter-University Semiconductor Research Center", "map", ("반도체공동연구소",)),
    ("104-1", "", "반도체연구소", "", "site", ("반도체연구소",)),
    ("105", "G", "유전공학연구소", "Institute for Molecular Biology & Genetics", "site", ("유전공학연구소",)),
    ("109", "H", "농협(자하연식당)", "Cafeteria Jahayon", "site", ("자하연", "자하연식당", "농협")),
    ("111", "H", "111동(카페)", "Café", "site", ()),
    ("113", "I", "동원생활관", "Dongwon Dining Hall", "site", ("동원관", "동원생활관")),
    ("121", "K", "총장 공관", "Presidential Residence", "translated", ()),
    ("122", "K", "교수아파트", "Faculty Apartments", "map", ()),
    ("125", "K", "호암교수회관", "HOAM Faculty House", "site", ("호암", "호암교수회관")),
    ("125-1", "K", "호암 컨벤션센터", "HOAM Convention Center", "translated", ("호암",)),
    ("125-2", "K", "호암교수회관", "HOAM Faculty House", "map", ("호암",)),
    *[(n, "K", "게스트하우스", "Guest House", "translated", ()) for n in ("126", "127")],
    ("129", "C", "상산수리과학관", "Sangsan Mathematical Science Building", "map", ("상산수리과학관", "수리과학부")),
    ("130", "E", "전기공학 연구동", "Electrical Engineering & Science Research Institute", "translated", ()),
    ("131", "E", "신소재공동연구소", "Research Institute of Advanced Materials", "site", ("신소재공동연구소", "신소재연구소")),
    ("132", "G", "뉴미디어통신공동연구소", "Institute of New Media and Communications", "site", ("뉴미디어통신공동연구소", "뉴미디어공동연구소")),
    ("133", "F", "자동화시스템공동연구소", "Automation and Systems Research Institute", "translated", ()),
    ("135", "G", "에너지자원신기술연구소", "Research Institute of Energy and Resources", "site", ("에너지자원신기술연구소", "에너지자원연구소")),
    ("137", "A", "언어교육원", "Language Education Institute", "site", ("언어교육원", "언교원")),
    ("137-1", "A", "언어교육원", "Language Education Institute", "site", ("언어교육원", "언교원")),
    ("137-2", "A", "언어교육원(대림국제관)", "DAELIM International House", "site", ("언어교육원", "대림국제관")),
    ("138", "G", "컴퓨터연구소", "Institute of Computer Technology", "translated", ()),
    ("139", "G", "기초과학공동기기원", "Inter-University Center for Natural Science Research", "site", ("기초과학공동기기원",)),
    ("139-1", "G", "기초과학공동기기원", "Inter-University Center for Natural Science Research", "site", ("기초과학공동기기원",)),
    *[(n, "I", "국제대학원", "Graduate School of International Studies (GSIS)", "map", ("국제대학원", "국제대")) for n in ("140", "140-1", "140-2")],
    ("150", "A", "입학본부", "Office of Admissions", "map", ("입학본부",)),
    ("151", "A", "미술관(MoA)", "Museum of Art (MoA)", "map", ("미술관", "MoA", "모아")),
    ("152", "A", "국제협력본부(CJ인터내셔널센터)", "Office of International Affairs (CJ International Center)", "map", ("국제협력본부", "CJ인터내셔널센터")),
    ("152-1", "A", "롯데국제교육관", "LOTTE International Hall", "site", ("롯데국제교육관", "롯데관", "경력개발센터")),
    ("153", "A", "우정원", "WOOJEONGWON", "site", ("우정원", "인권센터")),
    ("200", "D", "농업생명과학대학", "College of Agriculture and Life Sciences", "site", ("농생대", "농업생명과학대학")),
    ("201", "D", "농생명과학공동기기원", "National Instrumentation Center for Environmental Management", "translated", ("NICEM",)),
    ("203", "D", "SPC 연구동", "SPC Research Building", "translated", ()),
    ("220", "I", "자유전공학부(2013 지도 기준)", "College of Liberal Studies", "map", ("220동",)),
    ("221", "I", "보건대학원", "Graduate School of Public Health (GSPH)", "map", ("보건대학원", "보건대")),
    ("222", "I", "생활과학대학", "College of Human Ecology", "map", ("생과대", "생활과학대학")),
    ("301", "F", "신공학관", "College of Engineering", "site", ("신공", "신공학관", "제1공학관", *_ENG)),
    ("302", "F", "제2공학관", "College of Engineering", "site", ("2공", "제2공학관", *_ENG)),
    ("310", "F", "엔지니어하우스", "Engineer House", "translated", ()),
    ("311", "F", "화학공정신기술연구소", "Institute of Chemical Processes", "translated", ()),
    *[(n, "F", "정밀기계설계공동연구소", "Institute of Advanced Machinery and Design", "translated", ()) for n in ("312", "313")],
    ("314", "F", "차세대자동차연구센터", "Advanced Automotive Research Center", "translated", ()),
    ("316", "F", "구조실험동", "Structure Experiment Building", "translated", ()),
    ("500", "D", "자연과학대학", "College of Natural Sciences", "site", _NAT),
    ("501", "", "자연과학관", "", "site", ("자연과학관", *_NAT)),
    *[(n, "J", "관악학생생활관(대학원생활관)", "Gwanak-sa Graduate House", "map", _DORM) for n in ("900", "901", "902", "903", "904", "905", "906", "918")],
    *[(n, "K", "관악학생생활관", "Gwanak-sa (dormitory)", "map", _DORM) for n in ("907", "909")],
    ("908", "K", "관악학생생활관(글로벌생활관)", "Gwanak-sa (dormitory)", "site", ("글로벌생활관", *_DORM)),
    ("919", "J", "관악학생생활관(학부생활관, 기숙사 신관)", "Gwanak-sa Undergraduate House", "site", ("기숙사 신관", *_DORM)),
    ("920", "J", "관악학생생활관 학생회관", "Gwanak-sa Student Center", "translated", _DORM),
    *[(n, "J", "관악학생생활관(학부생활관)", "Gwanak-sa Undergraduate House", "map", _DORM) for n in ("921", "922", "923", "924", "925", "926")],
    *[(n, "K", "관악학생생활관(가족생활관)", "Gwanak-sa Family House", "map", ("가족생활관", *_DORM)) for n in ("931", "932", "933", "934", "935")],
    ("936", "K", "교직원 아파트", "Staff Apartments", "translated", ()),
    ("940", "K", "연구공원 본관", "Main Research Center", "translated", ("연구공원",)),
    *[(n, "K", "어린이집", "Child Educare Center", "translated", ()) for n in ("941", "941-1")],
    *[(n, "K", "연구공원 연구동", "R&D Centers", "translated", ("연구공원",)) for n in ("942", "943", "944", "945")],
    ("946", "K", "BK국제관", "BK International House", "site", ("BK국제관", "BK", *_DORM)),
    ("950", "K", "국제백신연구소", "International Vaccine Institute", "map", ("국제백신연구소", "IVI")),
]
