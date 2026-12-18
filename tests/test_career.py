"""Career Development Center (career.snu.ac.kr): offline tests with a fake site and made-up values."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sso_fakes  # noqa: E402
from snu_core import auth, career as C, security

SELF_NAME = "본인테스트"
SELF_ID = "209900000"
SELF_MAIL = "nobody@example.invalid"


# ---------------------------------------------------------------------------
# fixtures (made-up)
# ---------------------------------------------------------------------------

NOTICE_LIST = """
<section>
<div class="list_top"><p>총 <span>21</span>건</p></div>
<table class="t_list"><tbody>
<tr><td class="num"><span class="noti">공지</span></td>
<td><a href="/center/community/notice/view?no=0000000099&amp;page=1" class="tit">상단 고정 공지</a></td>
<td class="name">센터</td><td class="date"><span>2099.03.01</span></td><td class="view"><span>1,234</span></td></tr>
<tr><td class="num">20</td>
<td><a href="/center/community/notice/view?no=0000000098" class="tit">일반 공지</a></td>
<td class="name">담당자</td><td class="date"><span>2099.02.28</span></td><td class="view"><span>5</span></td></tr>
</tbody></table>
<b>페이지</b>&nbsp;<span>1 / 3</span>
</section>
"""

NOTICE_VIEW = """
<table class="t_view">
<tr><th>제목</th><td colspan="5">테스트 공지</td></tr>
<tr><th>작성자</th><td>센터</td><th>작성일</th><td>2099-03-01</td><th>조회수</th><td>12</td></tr>
<tr><td colspan="6" class="bt_none"><p>본문 첫 줄</p><p>둘째 줄</p><img src="/upload/a.png"></td></tr>
<tr><th>첨부</th><td colspan="5"><a href="/common/download?f=1" class="file">안내문.pdf</a></td></tr>
<tr><td><span class="prev">이전글</span><a href="/center/community/notice/view?no=0000000097"><p>이전 공지</p></a></td></tr>
</table>
"""

RECRUIT_MONTH = """
<table><tr>
<td><div class="popup_view" data-date="2099-03-05"><p class="type txt title part_CA30">[설명회]<br>가상전자</p>
<dl><dd>전 학년</dd><dd>14:00~15:00<br>경력개발센터 세미나실</dd></dl></div></td>
<td><div class="popup_view" data-date="2099-03-06"><p class="type txt title part_CA20">[상담]<br>예시은행</p>
<dl><dd>10:00~12:00<br>상담실</dd></dl></div></td>
<td><div class="popup_view" data-date="2099-04-01"><p class="type txt title part_CA20">[상담]<br>다음달</p></div></td>
</tr></table>
"""

CENTER_MONTH = """<td><div class='popup_view' data-date='2099-03-10'><p class='type'>[행사]</p><ul><li>모의 워크숍</li></ul></div></td>"""

RECRUIT_DAY = """
<div class="title"><span class="txt">[설명회]</span><p>가상전자</p></div>
<dl><dd>전 학년</dd></dl><dl><dt>시간</dt><dd>14:00~15:00</dd></dl><dl><dt>장소</dt><dd>세미나실</dd></dl>
"""

STAT_PAGE = """<select><option value='2' data-year="2099">2099</option><option value='1' data-year="2098">2098</option></select>"""
STAT_LIST = """<a data-params='{"cate":"가상대학"}'>가상대학</a><a data-params='{"cate":"예시대학"}'>예시대학</a>"""
STAT_V1 = """<script>var graphData = '[{"CATE":"가상학과","A":"10","B":"6","C":"2","H":"2"}]';</script>"""
STAT_V4 = """<script>var graphData = '{"B_T":"0.6","C_T":"0.2","H_T":"0.2","B_M":"0.5","B_W":"0.7"}';</script>"""

JOB_LIST = """
<section>
<select name="BUSINESS_TYPE"><option value="">전체</option><option value="11">컨설팅</option><option value="12">IT 컨설팅</option></select>
<select name="JOB_TYPE"><option value="">전체</option><option value="21">기획</option><option value="22">전략기획</option><option value="23">연구</option></select>
<div class="list_top"><p>총 <span>2</span>건</p></div>
<table class="t_list"><tbody>
<tr><td data-th="번호">2</td>
<td data-th="제목"><a href="/student/employment/open/view?category=2&amp;parent=open&amp;id=501" class="tit"><p>2099 신입 채용</p><span class="new">N</span></a></td>
<td data-th="기업명">가상전자</td><td data-th="기업분류">대기업</td><td data-th="작성일">2099-02-01</td><td data-th="마감일">2000-02-10</td><td data-th="조회수">10</td></tr>
<tr><td data-th="번호">1</td>
<td data-th="제목"><a href="/student/employment/open/view?category=2&amp;parent=open&amp;id=502" class="tit"><p>상시 연구원</p></a></td>
<td data-th="기업명">예시연구소</td><td data-th="기업분류">기타</td><td data-th="작성일">2099-02-02</td><td data-th="마감일">채용시까지</td><td data-th="조회수">3</td></tr>
</tbody></table>
<li class="last_btn"><a href="/student/employment/open?page=7">끝</a></li>
</section>
"""

JOB_VIEW = """
<table class="t_view">
<tr><th>기업명</th><td>가상전자</td><th>기업분류</th><td>대기업</td></tr>
<tr><th>채용URL</th><td><a href="https://jobs.example.com/apply">바로가기</a></td><th>이메일</th><td>hr@example.com</td></tr>
<tr><th>사업자번호</th><td>-</td></tr>
</table>
<table class="t_view">
<tr><th>제목</th><td colspan="5">2099 신입 채용</td></tr>
<tr><td colspan="6" class="con_box">모집 요강<br>자세히: <a href="https://example.com/more">링크</a></td></tr>
<tr><th>첨부</th><td><a href="/common/download?f=9" class="file">공고.pdf</a></td></tr>
</table>
"""


def program_page(group: str, code: str, path: str) -> str:
    return (f'<section><h2>안내</h2><a href="#" onclick="program.regist(\'{group}\',\'{code}\',\'Y\')">신청</a>'
            f'<form id="registMoveForm" action="{path}"></form></section>')


def slots_page(*rows: tuple[str, str, str, str]) -> str:
    out = []
    for cls, ymd, code, room in rows:
        times = {"VT10": "10시~11시", "VT20": "11시~12시", "VT30": "13시~14시", "TB60": "14:00 - 15:00"}
        p = {"ymd": ymd, "time": times.get(code, code), "timecd": code, "group_code": "G11"}
        if room:
            p["vrRoom"] = room
        out.append(f"<label class=\"{cls}\" data-param='{json.dumps(p, ensure_ascii=False)}'>x</label>")
    return "<table>" + "".join(out) + "</table>"


def my_table(*rows: str) -> str:
    return ('<section><div class="list_top"><p>총 <span>1</span>건</p></div><table class="t_list"><thead><tr><th>번호</th><th>프로그램</th>'
            '<th>신청일</th><th>관리</th></tr></thead><tbody>' + ("".join(rows) or '<tr><td colspan="4">신청 내역이 없습니다.</td></tr>')
            + "</tbody></table></section>")


PERSONAL_HIDDEN = (f'<input type="hidden" name="user_name" value="{SELF_NAME}"><input type="hidden" name="hakbun" value="{SELF_ID}">'
                   '<input type="hidden" name="deptnm1" value="가상학부">')

VR_FORM = f"""
<section>
<form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G11">{PERSONAL_HIDDEN}
<input name="vr_room" type="hidden" value="VR10"><input type="hidden" name="consl_time" value="VT10">
<table>
<tr><th>학년*</th><td><select name="schl_year" class="{{'required':true}}" title="학년"><option>선택</option><option value="학부 1">학부 1</option><option value="학부 4">학부 4</option></select></td></tr>
<tr><th>성별</th><td><ul><li><label><input type="radio" name="user_gender" value="male" title="성별" class="{{'required':true}}"> 남</label></li>
<li><label><input type="radio" name="user_gender" value="female" title="성별"> 여</label></li></ul></td></tr>
<tr><th>예약일</th><td><input type="text" name="consl_ymd" value="2099-03-03" readonly="readonly"></td></tr>
<tr><th>이메일</th><td><input type="text" name="email" class="{{'required':true,'ime':'email'}}" title="이메일" value=""></td></tr>
<tr><th>핸드폰</th><td><input type="text" name="mphon" class="{{'required':true,'ime':'tel'}}" title="핸드폰" value=""></td></tr>
</table>
<h2>개인정보 이용동의*</h2>
<label><input type="checkbox" name="per_info_agre" id="agree"> 동의합니다.</label>
<div class="text_box2">수집 항목: 이름, 연락처 (예시)</div>
</form>
<script>$(".btn").click(function(){{ program.insert('VR',''); }});</script>
</section>
"""

EXAM_FORM = f"""
<section>
<form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G01"><input type="hidden" name="program_code" value="901">{PERSONAL_HIDDEN}
<input type="hidden" name="ans_4_arr" value=""><input name="consl_time" type="hidden" value="">
<h2>결정되었거나 고려하고 있는 진로는 무엇입니까?</h2>
<ul><li><label><input type="checkbox" name="ans_4" value="1" title="결정되었거나 고려하고 있는 진로는 무엇입니까?" class="{{'required':true}}"> 연구직</label></li>
<li><label><input type="checkbox" name="ans_4" value="2" title="결정되었거나 고려하고 있는 진로는 무엇입니까?"> 공무원</label></li></ul>
<h2>이전에 심리검사 경험이 있습니까?</h2>
<ul><li><label><input type="radio" name="ans_5" id="ans_5_1" value="0" title="경험" class="{{'required':true}}"> 있다</label>
<input type="text" name="ans_5_etc" class="{{'required':true}}" title="시기 및 내용"></li>
<li><label><input type="radio" name="ans_5" value="1" title="경험"> 없다</label></li></ul>
<h2>해석상담 신청</h2>
<ul><li><label><input type="radio" name="ans_7" value="0" title="해석상담 신청"> 신청함</label></li>
<li><label><input type="radio" name="ans_7" value="1" title="해석상담 신청"> 신청안함</label></li></ul>
<input type="text" name="consl_ymd" title="해석상담 신청일" readonly="readonly">
</form>
<h2>개인정보 이용동의</h2>
<label><input type="checkbox" name="per_info_agre" id="agree"> 동의합니다.</label>
<script>program.insert('A1', '/student/program/exam');</script>
<script>var self = {{ "first" : function(){{ $("[name='ans_5_etc']").attr("disabled", !$("#ans_5_1").is(":checked")); }} }};</script>
</section>
"""

CLINIC_FORM = f"""
<section>
<form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G06"><input type="hidden" name="program_code" value="902">{PERSONAL_HIDDEN}
<table>
<tr><th>기업명/직무</th><td><input type="text" name="dummy04" class="{{'required':true,'maxlength':30}}" title="기업명/직무"></td></tr>
<tr><th>카테고리</th><td><select name="category_code" class="{{'required':true}}"><option value="">선택</option><option value="K">국문</option><option value="E">영문</option></select></td></tr>
<tr><th>첨부파일</th><td><input type="text" class="filename {{'required':true}}" readonly><input type="file" name="file[]"></td></tr>
</table>
<h2>확인</h2>
<label><input type="checkbox" name="agree_c3" id="agree_c3"> 학기당 2회이며 신청 즉시 기록됩니다. 해당 내용을 확인하였습니다.</label>
</form>
<script>program.insert('C3', '/student/domestic/clinic');</script>
</section>
"""

EDIT_FORM = f"""
<section>
<form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="program_apply_index" value="777">{PERSONAL_HIDDEN}
<table>
<tr><th>기업명/직무</th><td><input type="text" name="dummy04" class="{{'required':true}}" value="예전 회사"></td></tr>
<tr><th>카테고리</th><td><select name="category_code" class="{{'required':true}}"><option value="">선택</option><option value="K" selected>국문</option><option value="E">영문</option></select></td></tr>
</table>
</form>
<script>program.update('C3', '');</script>
</section>
"""

MENTOR_FORM = f"""
<section>
<form name="mentoringquRegistFrm" id="mentoringquRegistFrm">
<input type="hidden" name="mento_no" value="141"><input type="hidden" name="name" value="{SELF_NAME}">
<input type="hidden" name="email" value="{SELF_MAIL}"><input type="hidden" name="hakbun" value="{SELF_ID}">
<table>
<tr><th>제목</th><td><input type="text" name="title" class="{{'required':true,'maxlength':200}}" title="제목"></td></tr>
<tr><th>관심분야</th><td><select name="interests" class="{{'required':true}}"><option value="">선택</option><option value="A1">경영</option><option value="A2">연구</option></select></td></tr>
<tr><td colspan="4"><ul><li><label><input type="radio" name="content_gubun" value="1" title="멘토링"> 직무</label></li></ul></td></tr>
<tr><td colspan="4"><textarea id="editor" name="content" class="{{'required':true}}" title="내용"></textarea></td></tr>
</table>
</form>
</section>
"""


class FakeClient:
    def __init__(self, pages: dict, post_reply: dict | None = None) -> None:
        self.pages = pages
        self.calls: list[tuple[str, dict, bool]] = []
        self.posts: list[dict] = []
        self.post_reply = post_reply if post_reply is not None else {"response": "success", "msg": "완료되었습니다."}
        self.csrf = "tok"

    def _get(self, path, params):
        v = self.pages[path]
        return v(params) if callable(v) else v

    def page(self, path, params=None, *, login=True):
        self.calls.append((path, dict(params or {}), login))
        return self._get(path, dict(params or {}))

    def form_html(self, path, fields, *, referer="", login=False):
        self.calls.append((path, dict(fields), login))
        return self._get(path, dict(fields))

    def post(self, path, fields, *, files=None, multipart=True, referer=""):
        self.posts.append({"path": path, "fields": list(fields), "files": list(files or []), "multipart": multipart, "referer": referer})
        return self.post_reply


def vr_site(**extra) -> FakeClient:
    pages = {
        "/student/vr/vr/month": slots_page(("on click", "2099-03-03", "VT10", "VR10"), ("close", "2099-03-03", "VT20", "VR10"),
                                           ("off", "2099-03-03", "VT30", "VR20"), ("on click", "2099-03-03", "VT10", "VR20")),
        "/student/vr/vr/regist": VR_FORM,
        "/student/mypage/vr": my_table('<tr><td>1</td><td>VR 면접</td><td>2099-03-01</td><td><a href="#" onclick="program.cancelVrData(\'31\')">취소</a></td></tr>'),
    }
    pages.update(extra)
    return FakeClient(pages)


def leak(obj) -> bool:
    s = json.dumps(obj, ensure_ascii=False)
    return any(x in s for x in (SELF_NAME, SELF_ID, SELF_MAIL))


# ---------------------------------------------------------------------------
# public reads
# ---------------------------------------------------------------------------


class PublicReads(unittest.TestCase):
    def test_notice_list_and_search_params(self):
        c = FakeClient({"/center/community/notice": NOTICE_LIST})
        r = C.career_notices(2, keyword="채용", field="title", client=c)
        self.assertEqual(r["total"], 21)
        self.assertEqual(r["last_page"], 3)
        self.assertEqual([i["no"] for i in r["items"]], ["0000000099", "0000000098"])
        self.assertTrue(r["items"][0]["pinned"])
        self.assertEqual(r["items"][0]["views"], 1234)
        self.assertEqual(r["items"][1]["date"], "2099-02-28")
        path, params, login = c.calls[0]
        self.assertEqual(params, {"page": 2, "search_field": "SBJT", "q": "채용"})
        self.assertFalse(login)

    def test_notice_list_rejects_bad_field(self):
        with self.assertRaises(security.InputValidationError):
            C.career_notices(1, keyword="x", field="nope", client=FakeClient({}))

    def test_notice_view(self):
        c = FakeClient({"/center/community/notice/view": NOTICE_VIEW})
        r = C.career_notice(97, client=c)
        self.assertEqual(r["no"], "0000000097")
        self.assertEqual(r["title"], "테스트 공지")
        self.assertEqual(r["views"], 12)
        self.assertIn("본문 첫 줄\n둘째 줄", r["body"])
        self.assertEqual(r["attachments"], [{"name": "안내문.pdf", "url": "https://career.snu.ac.kr/common/download?f=1"}])
        self.assertEqual(r["images"], ["https://career.snu.ac.kr/upload/a.png"])
        self.assertEqual(r["prev"]["title"], "이전 공지")

    def test_recruit_month_and_day(self):
        c = FakeClient({"/student/employment/schedule": RECRUIT_MONTH, "/student/employment/schedule/view": RECRUIT_DAY})
        r = C.career_events("recruit", month="2099-03", client=c)
        self.assertEqual(r["count"], 2)
        ev = r["days"][0]["events"][0]
        self.assertEqual(ev, {"type": "설명회", "company": "가상전자", "target": "전 학년", "time": "14:00~15:00", "place": "경력개발센터 세미나실"})
        self.assertEqual(r["days"][1]["events"][0]["type"], "상담")
        d = C.career_events("recruit", date="2099-03-05", client=c)
        self.assertEqual(d["events"], [{"type": "설명회", "company": "가상전자", "target": "전 학년", "time": "14:00~15:00", "place": "세미나실"}])

    def test_center_month(self):
        c = FakeClient({"/center/community/schedule": CENTER_MONTH})
        r = C.career_events("center", month="2099-03", client=c)
        self.assertEqual(r["days"], [{"date": "2099-03-10", "events": [{"type": "행사", "title": "모의 워크숍"}]}])

    def test_job_stats(self):
        c = FakeClient({"/student/jobstat/univ": STAT_PAGE, "/student/jobstat/univ_list": STAT_LIST,
                        "/student/jobstat/univ_view1": STAT_V1, "/student/jobstat/univ_view4": STAT_V4})
        r = C.career_job_stats("univ", college="가상", client=c)
        self.assertEqual(r["year"], "2099")
        self.assertEqual(r["colleges"], ["가상대학", "예시대학"])
        self.assertEqual(r["departments"][0]["employed_pct"], 60.0)
        self.assertEqual(r["college_rates"]["all"]["employed_pct"], 60.0)
        self.assertEqual(r["college_rates"]["female"]["employed_pct"], 70.0)
        with self.assertRaises(security.InputValidationError):
            C.career_job_stats("univ", year="1999", client=c)

    def test_job_stats_server_error_means_no_data(self):
        def boom(_):
            raise RuntimeError("경력개발센터 사이트가 HTTP 500로 응답했어.")
        c = FakeClient({"/student/jobstat/grad": STAT_PAGE, "/student/jobstat/grad_list": boom})
        r = C.career_job_stats("grad", client=c)
        self.assertEqual(r["colleges"], [])
        self.assertIn("없어", r["message"])


# ---------------------------------------------------------------------------
# jobs
# ---------------------------------------------------------------------------


class Jobs(unittest.TestCase):
    def test_list_with_fixed_filters_needs_no_lookup(self):
        c = FakeClient({"/student/employment/open": JOB_LIST})
        r = C.career_jobs("open", region="서울", company_class="외국계", work_style="정규직", deadline_type="rolling", keyword="연구", client=c)
        self.assertEqual(len(c.calls), 1)
        params = c.calls[0][1]
        self.assertEqual((params["WORKAREA_LARGE"], params["CO_CLSF"], params["WORK_STYLE"], params["END_DATE_TYPE"]), ("9", "005", "001", "2"))
        self.assertEqual(r["total"], 2)
        self.assertEqual(r["last_page"], 7)
        first = r["items"][0]
        self.assertEqual((first["id"], first["category"], first["title"], first["new"], first["기업명"]), (501, 2, "2099 신입 채용", True, "가상전자"))

    def test_name_filters_and_ambiguity(self):
        c = FakeClient({"/student/employment/open": JOB_LIST})
        C.career_jobs("open", business_type="IT 컨설팅", job_type="연구", client=c)
        self.assertEqual((c.calls[-1][1]["BUSINESS_TYPE"], c.calls[-1][1]["JOB_TYPE"]), ("12", "23"))
        C.career_jobs("open", job_type="기획", client=c)  # 기획 and 전략기획: the exact name wins
        self.assertEqual(c.calls[-1][1]["JOB_TYPE"], "21")
        with self.assertRaises(security.InputValidationError):
            C.career_jobs("open", business_type="컨설", client=c)  # two partial matches

    def test_only_open_drops_past_deadlines(self):
        c = FakeClient({"/student/employment/open": JOB_LIST})
        r = C.career_jobs("open", only_open=True, client=c)
        self.assertEqual([i["id"] for i in r["items"]], [502])

    def test_filters_listing(self):
        r = C.career_job_filters("open", client=FakeClient({"/student/employment/open": JOB_LIST}))
        self.assertEqual([o["code"] for o in r["filters"]["job_type"]], ["21", "22", "23"])
        self.assertEqual(len(r["filters"]["region"]), 29)

    def test_bad_board(self):
        with self.assertRaises(security.InputValidationError):
            C.career_jobs("nope", client=FakeClient({}))

    def test_job_view(self):
        c = FakeClient({"/student/employment/open/view": JOB_VIEW})
        r = C.career_job("open", 501, client=c)
        self.assertEqual(c.calls[0][1], {"category": 2, "parent": "open", "id": 501})
        self.assertEqual(r["company"], "가상전자")
        self.assertEqual(r["apply_url"], "https://jobs.example.com/apply")
        self.assertEqual(r["apply_email"], "hr@example.com")
        self.assertNotIn("business_number", r)
        self.assertEqual(r["title"], "2099 신입 채용")
        self.assertIn("모집 요강", r["body"])
        self.assertEqual(r["links_in_body"], ["https://example.com/more"])
        self.assertEqual(r["attachments"][0]["name"], "공고.pdf")


# ---------------------------------------------------------------------------
# programs, slots, my pages, mentors
# ---------------------------------------------------------------------------


class Programs(unittest.TestCase):
    def test_program_page_states(self):
        open_p = C.parse_program_page(program_page("G01", "901", "/student/program/exam/regist"), "G01")
        self.assertEqual(open_p["items"][0]["status"], "open")
        self.assertEqual(open_p["items"][0]["program_code"], "901")
        closed = C.parse_program_page(program_page("G03", "0", "/x"), "G03")
        self.assertEqual(closed["items"][0]["status"], "not_in_period")
        ext = C.parse_program_page('<section><a href="https://extra.snu.ac.kr/ptfol/x.do?a=1">비교과</a></section>', "G04")
        self.assertEqual(ext["extra_links"], ["https://extra.snu.ac.kr/ptfol/x.do?a=1"])

    def test_programs_overview(self):
        pages = {p: '<section><h2>안내만</h2></section>' for g in C.PROGRAM_GROUPS.values() for p in g["pages"]}
        pages["/student/program/exam"] = program_page("G01", "901", "/student/program/exam/regist")
        r = C.career_programs(client=FakeClient(pages))
        self.assertEqual(r["open_now"], ["G01"])
        g05 = next(p for p in r["programs"] if p["group"] == "G05")
        self.assertEqual(g05["status"], "external")

    def test_slots(self):
        c = vr_site()
        r = C.career_slots("VR", month="2099-03", client=c)
        self.assertEqual((r["free_count"], r["full_count"]), (2, 1))
        self.assertEqual(c.calls[0][1]["thisDate"], "2099-03-01")
        free = C.career_slots("G11", date="2099-03-03", only_free=True, client=c)
        self.assertEqual({s["room"] for s in free["days"][0]["slots"]}, {"VR10", "VR20"})

    def test_slots_need_program_code_for_g02(self):
        c = FakeClient({"/student/program/consulting": program_page("G02", "903", "/x"),
                        "/student/program/consulting/month": slots_page(("on click", "2099-03-04", "TB60", ""))})
        C.career_slots("G02", month="2099-03", client=c)
        self.assertEqual(c.calls[-1][1]["PROGRAM_CODE"], "903")
        with self.assertRaises(security.InputValidationError):
            C.career_slots("G06", client=c)

    def test_my_program_rows(self):
        row = '<tr><td>1</td><td>개인상담</td><td>2099-03-01</td><td><a href="#" onclick="program.cancleData(\'777\')">취소</a></td></tr>'
        c = FakeClient({"/student/mypage/program": my_table(row)})
        r = C.career_my("program", year="2099", term="1", client=c)
        self.assertEqual(r["rows"][0]["application_id"], 777)
        self.assertEqual(r["rows"][0]["프로그램"], "개인상담")
        self.assertEqual(c.calls[0][1]["selyear"], "2099")
        empty = C.career_my("vr", client=FakeClient({"/student/mypage/vr": my_table()}))
        self.assertEqual(empty["rows"], [])
        with self.assertRaises(security.InputValidationError):
            C.career_my("program", term="3", client=c)

    def test_mentors(self):
        card = ('<li class="cont_box type2"><p class="tab_txt_01">국내기업</p><p class="name">김**</p><p class="company">가상전자</p>'
                '<p class="tit">학과</p><ul><li>가상학과</li></ul><a onclick="mentoring.registqu(\'141\')">질문</a></li>')
        c = FakeClient({"/student/mentoring/mentoring": f'<section><div class="list_top"><p>총 <span>1</span>건</p></div><ul>{card}</ul></section>'})
        r = C.career_mentors(category="국내기업", client=c)
        self.assertEqual(r["mentors"][0]["mentor_no"], 141)
        self.assertEqual(r["mentors"][0]["학과"], "가상학과")
        self.assertEqual(c.calls[0][1]["comp_company"], "1")


# ---------------------------------------------------------------------------
# form engine
# ---------------------------------------------------------------------------


class Forms(unittest.TestCase):
    def test_parse_vr_form(self):
        f = C.parse_form(VR_FORM)
        names = [x["name"] for x in f["fields"]]
        self.assertIn("schl_year", names)
        self.assertEqual(f["form_type"], "VR")
        self.assertEqual(f["consents"][0]["id"], "privacy_consent")
        self.assertTrue(f["consents"][0]["inside_form"])
        self.assertIn("동의합니다", f["consents"][0]["statement"])
        self.assertIn("수집 항목", f["consents"][0]["details"])
        q = {x["name"]: x for x in C.describe_form(f)}
        self.assertNotIn("user_name", q)  # hidden
        self.assertEqual([o["value"] for o in q["schl_year"]["options"]], ["학부 1", "학부 4"])
        self.assertEqual(q["user_gender"]["question"], "성별")

    def test_exam_consent_outside_and_arr(self):
        f = C.parse_form(EXAM_FORM)
        self.assertFalse(f["consents"][0]["inside_form"])
        pairs, missing, problems, _ = C.fill_form(f, {"ans_4": ["연구직", "공무원"], "ans_5": "없다"})
        d = dict(pairs)
        self.assertEqual(d["ans_4_arr"], "12")
        self.assertEqual([v for k, v in pairs if k == "ans_4"], ["1", "2"])
        self.assertNotIn("ans_5_etc", d)  # disabled unless "있다"
        self.assertEqual((missing, problems), ([], []))
        pairs, missing, _, _ = C.fill_form(f, {"ans_4": "1", "ans_5": "있다"})
        self.assertIn("ans_5_etc: 시기 및 내용", missing)

    def test_fill_problems(self):
        f = C.parse_form(VR_FORM)
        _, missing, problems, _ = C.fill_form(f, {"학년": "박사", "email": "not-mail", "없는 문항": "x"})
        self.assertTrue(any("고를 수 없어" in p for p in problems))
        self.assertTrue(any("이메일" in p for p in problems))
        self.assertTrue(any("찾지 못했어" in p for p in problems))
        self.assertIn("mphon: 핸드폰", missing)

    def test_byte_limit(self):
        f = C.parse_form(CLINIC_FORM)
        _, _, problems, _ = C.fill_form(f, {"dummy04": "가" * 11})
        self.assertTrue(any("30바이트" in p for p in problems))

    def test_failure_codes(self):
        cases = {"이미 신청하셨습니다.": "already_applied", "학기당 2회까지": "limit", "신청기간이 아닙니다": "outside_period",
                 "정원이 마감되었습니다": "full", "이미 예약된 시간입니다": "taken", "알 수 없음": "refused"}
        for msg, code in cases.items():
            self.assertEqual(C._site_result({"response": "fail", "msg": msg})["reason"], code, msg)
        self.assertTrue(C._site_result({"response": "success"})["ok"])


# ---------------------------------------------------------------------------
# acts
# ---------------------------------------------------------------------------

VR_ANSWERS = {"학년": "4", "성별": "여"}


class ProgramApply(unittest.TestCase):
    def test_vr_preview_lists_questions_and_needs_consent(self):
        c = vr_site()
        r = C.career_program_apply("VR", date="2099-03-03", time_code="VT10", room="2", answers=VR_ANSWERS,
                                   email="someone@example.com", mobile="010-0000-0000", client=c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertEqual(r["needs_confirmation"][0]["id"], "privacy_consent")
        self.assertEqual(r["slot"]["room"], "VR20")
        self.assertFalse(r["request"]["verified"])
        self.assertEqual(c.posts, [])
        regist = [p for p in c.calls if p[0] == "/student/vr/vr/regist"][0][1]
        self.assertEqual(regist, {"GROUP_CODE": "G11", "vrRoom": "VR20", "consl_ymd": "2099-03-03", "consl_time": "VT10"})
        self.assertFalse(leak(r))

    def test_vr_execute_sends_once_and_rereads(self):
        c = vr_site()
        r = C.career_program_apply("G11", date="2099-03-03", time_code="VT10", room="VR10", answers=VR_ANSWERS,
                                   email="someone@example.com", mobile="010-0000-0000", confirm=["privacy_consent"], execute=True, client=c)
        self.assertTrue(r["ok"])
        self.assertEqual(r["status"], "applied")
        self.assertEqual(len(c.posts), 1)
        sent = c.posts[0]
        self.assertEqual(sent["path"], "/api/program/vrInsert")
        d = dict(sent["fields"])
        self.assertEqual((d["vr_room"], d["consl_ymd"], d["consl_time"], d["per_info_agre"]), ("VR10", "2099-03-03", "VT10", "on"))
        self.assertEqual((d["schl_year"], d["user_gender"]), ("학부 4", "female"))
        self.assertEqual(d["user_name"], SELF_NAME)  # the site's prefilled value is sent ...
        self.assertFalse(leak(r))  # ... but never shown
        self.assertEqual(r["my_applications"][0]["application_id"], 31)

    def test_preview_never_posts_even_when_ready(self):
        c = vr_site()
        r = C.career_program_apply("G11", date="2099-03-03", time_code="10", answers=VR_ANSWERS, email="someone@example.com",
                                   mobile="010-0000-0000", confirm="privacy_consent", client=c)
        self.assertEqual(r["status"], "preview")
        self.assertEqual(r["slot"]["time_code"], "VT10")
        self.assertEqual(c.posts, [])

    def test_full_slot_is_refused_before_sending(self):
        c = vr_site()
        r = C.career_program_apply("G11", date="2099-03-03", time_code="VT20", room="VR10", answers=VR_ANSWERS, email="someone@example.com",
                                   mobile="010-0000-0000", confirm=["privacy_consent"], execute=True, client=c)
        self.assertEqual(r["status"], "not_ready")
        self.assertTrue(any("마감" in p for p in r["problems"]))
        self.assertEqual(c.posts, [])

    def test_answers_are_checked(self):
        for bad in ("x", {"a": {"b": 1}}, {"a": "x" * 9000}, {f"k{i}": "v" for i in range(61)}, {"a": True}):
            with self.assertRaises(security.InputValidationError):
                C._check_answers(bad)
        self.assertEqual(C._check_answers({"q": 3, "c": ["1", 2]}), {"q": "3", "c": ["1", "2"]})

    def test_slot_required_for_vr(self):
        with self.assertRaises(security.InputValidationError):
            C.career_program_apply("G11", client=vr_site())

    def test_site_refusal_is_mapped(self):
        c = vr_site()
        c.post_reply = {"response": "fail", "msg": "이미 예약된 시간입니다."}
        r = C.career_program_apply("G11", date="2099-03-03", time_code="VT10", room="VR10", answers=VR_ANSWERS, email="someone@example.com",
                                   mobile="010-0000-0000", confirm=["privacy_consent"], execute=True, client=c)
        self.assertFalse(r["ok"])
        self.assertTrue(r["executed"])
        self.assertEqual(r["reason"], "taken")

    def test_exam_without_interpretation_slot(self):
        c = FakeClient({"/student/program/exam": program_page("G01", "901", "/student/program/exam/regist"),
                        "/student/program/exam/regist": EXAM_FORM})
        r = C.career_program_apply("G01", answers={"ans_4": "연구직", "ans_5": "없다", "ans_7": "신청안함"},
                                   confirm=["privacy_consent"], execute=True, client=c)
        self.assertEqual(r["status"], "applied", r)
        d = c.posts[0]["fields"]
        self.assertNotIn("per_info_agre", dict(d))  # the box sits outside the form: the site never sends it
        self.assertEqual(dict(d)["consl_ymd"], "")
        with self.assertRaises(security.InputValidationError):
            C.career_program_apply("G01", answers={"ans_7": "신청함"}, client=c)

    def test_closed_or_external_group(self):
        c = FakeClient({"/student/program/group": program_page("G03", "0", "/x")})
        with self.assertRaises(security.InputValidationError):
            C.career_program_apply("G03", client=c)
        with self.assertRaises(security.InputValidationError) as e:
            C.career_program_apply("G05", client=c)
        self.assertIn("extra.snu.ac.kr", str(e.exception))

    def test_clinic_needs_file_and_its_own_consent(self):
        c = FakeClient({"/student/domestic/clinic": program_page("G06", "902", "/student/domestic/clinic/regist"),
                        "/student/domestic/clinic/regist": CLINIC_FORM})
        r = C.career_program_apply("clinic", answers={"기업명/직무": "가상전자/기획", "카테고리": "국문"}, confirm=["privacy_consent"], client=c)
        self.assertEqual(r["status"], "not_ready")
        self.assertTrue(any(m.startswith("attachments") for m in r["missing"]))
        self.assertEqual(r["needs_confirmation"][0]["id"], "clinic_once_per_case")
        fake_file = [{"name": "cv.pdf", "data": b"%PDF-", "size": 5, "content_type": "application/pdf"}]
        with mock.patch.object(C, "_load_attachments", return_value=fake_file) as load:
            r = C.career_program_apply("G06", answers={"dummy04": "가상전자/기획", "category_code": "K"}, confirm=["clinic_once_per_case"],
                                       attachments=["uploads/cv.pdf"], execute=True, client=c)
        load.assert_called_once_with(["uploads/cv.pdf"], allow_arbitrary_local=False)
        self.assertEqual(r["status"], "applied")
        sent = c.posts[0]
        self.assertEqual([k for k, v in sent["fields"] if isinstance(v, dict)], ["file[]"])  # in the file input's place
        self.assertEqual(dict(sent["fields"])["agree_c3"], "on")


class CancelEditMentoring(unittest.TestCase):
    ROW = '<tr><td>1</td><td>클리닉</td><td>2099-03-01</td><td><a href="#" onclick="program.cancleData(\'777\')">취소</a></td></tr>'

    def test_cancel_preview_execute_and_not_found(self):
        c = FakeClient({"/student/mypage/program": my_table(self.ROW)})
        r = C.career_program_cancel(777, client=c)
        self.assertEqual(r["status"], "preview")
        self.assertEqual(c.posts, [])
        r = C.career_program_cancel(777, execute=True, client=c)
        self.assertEqual(r["status"], "cancelled")
        self.assertEqual(c.posts[0]["path"], "/api/program/programCancle")
        self.assertEqual(c.posts[0]["fields"], [("program_apply_index", "777")])
        self.assertFalse(c.posts[0]["multipart"])
        r = C.career_program_cancel(778, execute=True, client=c)
        self.assertEqual(r["status"], "not_found")
        self.assertEqual(len(c.posts), 1)

    def test_vr_cancel_endpoint(self):
        c = vr_site()
        C.career_program_cancel(31, kind="vr", execute=True, client=c)
        self.assertEqual(c.posts[0]["path"], "/api/program/vrCancle")

    def test_cancel_without_site_button(self):
        row = '<tr><td>1</td><td>클리닉</td><td>2099-03-01</td><td><a href="/student/mypage/program/view?program_apply_index=779">보기</a></td></tr>'
        r = C.career_program_cancel(779, execute=True, client=FakeClient({"/student/mypage/program": my_table(row)}))
        self.assertEqual(r["status"], "not_cancellable")

    def test_edit_uses_only_own_row_link(self):
        row = '<tr><td>1</td><td>클리닉</td><td>2099-03-01</td><td><a href="/student/mypage/program/view?program_apply_index=779">수정</a></td></tr>'
        c = FakeClient({"/student/mypage/program": my_table(row), "/student/mypage/program/view": EDIT_FORM})
        r = C.career_program_edit(779, answers={"카테고리": "영문"}, execute=True, client=c)
        self.assertEqual(r["status"], "updated", r)
        d = dict(c.posts[0]["fields"])
        self.assertEqual((d["category_code"], d["dummy04"], d["program_apply_index"]), ("E", "예전 회사", "777"))
        self.assertEqual(c.posts[0]["path"], "/api/program/programUpdate")
        self.assertFalse(leak(r))
        none = C.career_program_edit(1, client=FakeClient({"/student/mypage/program": my_table(self.ROW)}))
        self.assertEqual(none["status"], "not_found")
        nolink = C.career_program_edit(777, client=FakeClient({"/student/mypage/program": my_table(self.ROW)}))
        self.assertEqual(nolink["status"], "not_supported")

    def test_mentoring_ask(self):
        c = FakeClient({"/student/mentoring/mentoring/registqu": MENTOR_FORM})
        r = C.career_mentoring_ask(141, title="진로 질문", content="안녕하세요 <b>\n\n둘째", interests="경영", client=c)
        self.assertEqual(r["status"], "preview", r)
        q = {x["name"]: x["question"] for x in r["questions"]}
        self.assertEqual((q["content"], q["content_gubun"]), ("내용", "상세 질문 분야"))
        self.assertFalse(leak(r))
        r = C.career_mentoring_ask(141, title="진로 질문", content="안녕하세요 <b>\n\n둘째", interests="경영", execute=True, client=c)
        self.assertEqual(r["status"], "posted")
        d = dict(c.posts[0]["fields"])
        self.assertEqual(d["content"], "<p>안녕하세요 &lt;b&gt;</p>\n\n<p>둘째</p>\n")  # CKEditor 4 getData() layout
        self.assertEqual((d["interests"], d["mento_no"]), ("A1", "141"))
        missing = C.career_mentoring_ask(141, title="", client=c)
        self.assertEqual(missing["status"], "not_ready")

    def test_mentoring_delete(self):
        row = '<tr><td>1</td><td><a href="/student/mypage/mentoqu/view?no=55">내 질문</a></td><td>2099-03-01</td><td></td></tr>'
        view = '<form id="deleteMentoringFrm"><input type="hidden" name="no" value=""><input type="hidden" name="gubun" value="Q"></form>'
        c = FakeClient({"/student/mypage/mentoqu": my_table(row), "/student/mypage/mentoqu/view": view})
        r = C.career_mentoring_delete(55, client=c)
        self.assertEqual(r["status"], "preview")
        r = C.career_mentoring_delete(55, execute=True, client=c)
        self.assertEqual(r["status"], "deleted")
        self.assertEqual(c.posts[0]["fields"], [("no", "55"), ("gubun", "Q")])
        self.assertEqual(C.career_mentoring_delete(56, execute=True, client=c)["status"], "not_found")


# ---------------------------------------------------------------------------
# transport: login gate, CSRF, host check
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, body: str, url: str) -> None:
        self.body, self.url = body.encode("utf-8"), url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def geturl(self):
        return self.url

    def read(self, n=-1):
        return self.body


class _Opener:
    def __init__(self, handler) -> None:
        self.handler, self.reqs = handler, []

    def open(self, req, timeout=None):
        self.reqs.append(req)
        out = self.handler(req)
        if isinstance(out, Exception):
            raise out
        body, url = out
        return _Resp(body, url)


class _Client(C.CareerClient):
    pass


GATE = "<script>location.href='/student/login/login?redirect_url=%2Fstudent%2Fmypage';</script>"


class Transport(unittest.TestCase):
    def setUp(self):
        # a private data folder (no saved site session) and an SSO that says the login has ended
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for p in (mock.patch.dict(os.environ, {"SNU_DATA_DIR": tmp.name}), _sso_fakes.signed_out()):
            p.start()
            self.addCleanup(p.stop)

    def make(self, handler):
        logins = []
        opener = _Opener(handler)

        def establish():
            logins.append(1)
            return [{"name": "user_data", "value": "x", "domain": "career.snu.ac.kr", "path": "/"}]

        return _Client(establish=establish, opener_factory=lambda cookies: opener), opener, logins

    def test_login_gate_retries_once_then_auth_required(self):
        c, opener, logins = self.make(lambda req: (GATE, req.full_url))
        with self.assertRaises(auth.AuthRequiredError):
            c.page("/student/mypage/program")
        self.assertEqual(len(logins), 2)

    def test_csrf_meta_is_sent_on_post(self):
        def handler(req):
            if req.get_method() == "GET":
                return ('<meta name="X-CSRF-TOKEN" content="abc123"><body>ok</body>' + "x" * 3000, req.full_url)
            return ('{"response":"success","msg":""}', req.full_url)

        c, opener, _ = self.make(handler)
        c.page("/student/vr/vr/regist")
        out = c.post("/api/program/vrCancle", [("program_apply_index", "1")], multipart=False)
        self.assertEqual(out["response"], "success")
        req = opener.reqs[-1]
        self.assertEqual(req.get_header("X-csrf-token"), "abc123")
        self.assertEqual(req.get_header("X-requested-with"), "XMLHttpRequest")
        self.assertEqual(req.data, b"program_apply_index=1")

    def test_post_is_never_retried(self):
        c, opener, logins = self.make(lambda req: (GATE, req.full_url))
        with self.assertRaises(auth.AuthRequiredError):
            c.post("/api/program/programCancle", [("program_apply_index", "1")], multipart=False)
        self.assertEqual(len([r for r in opener.reqs if r.get_method() == "POST"]), 1)

    def test_off_host_redirect_means_login(self):
        c, _, logins = self.make(lambda req: ("<html>sso</html>", "https://sso.example.invalid/login"))
        with self.assertRaises(auth.AuthRequiredError):
            c.page("/student/mypage/vr")

    def test_http_500_is_an_error_not_a_login(self):
        err = urllib.error.HTTPError("https://career.snu.ac.kr/x", 500, "err", {}, None)
        c, _, logins = self.make(lambda req: err)
        with self.assertRaisesRegex(RuntimeError, "HTTP 500"):
            c.page("/student/jobstat/grad_list")
        self.assertEqual(len(logins), 1)

    def test_multipart_encoding(self):
        body, ctype = C._encode_multipart([("title", "제목")], [("file[]", {"name": 'a"b.pdf', "data": b"PDF", "content_type": "application/pdf"})])
        self.assertTrue(ctype.startswith("multipart/form-data; boundary="))
        self.assertIn('name="title"\r\n\r\n제목'.encode(), body)
        self.assertIn(b'filename="a%22b.pdf"', body)
        self.assertIn(b"PDF\r\n", body)


if __name__ == "__main__":
    unittest.main()
