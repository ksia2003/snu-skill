"""Request shapes of the extracurricular (extra.snu.ac.kr) and career-center (career.snu.ac.kr) acts, pinned
against the sites' own page scripts. Every test runs the act with execute=True against a fake site (or a
transport patched to stop before anything leaves the machine) and checks the whole request: URL, key order,
fixed values and line-break handling. All ids and values are made up."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from snu_core import career as C
from snu_core import extracurricular as ex

FAKE_ID = "2099-12345"  # made-up student id the fake pages carry
FAKE_PHONE = "010-0000-0000"
FAKE_MAIL = "someone@example.com"
ENC = "0123456789abcdef0123456789abcdef"


class Stop(Exception):
    """Raised by a patched transport so a request is captured but never sent."""


# ---------------------------------------------------------------------------
# extra.snu.ac.kr fakes
# ---------------------------------------------------------------------------


class ExtraFake:
    def __init__(self, routes: dict, user_id: str = FAKE_ID):
        self.routes = routes
        self.user_id = user_id
        self.gets: list = []
        self.posts: list = []
        self.gates: list = []

    def _answer(self, key, params):
        v = self.routes.get(key)
        if v is None:
            raise AssertionError(f"unexpected request {key}")
        return v(params) if callable(v) else v

    def get(self, path, params=None, **kw):
        self.gets.append((path, params, kw))
        return self._answer(path, params)

    def post(self, path, data=None, *, want="html", **kw):
        self.posts.append({"path": path, "data": list(data), "want": want, **kw})
        return self._answer(("POST", path), data)

    def pass_gate(self, action):
        self.gates.append(action)
        return {"action": action}


def detail_html(button: str, extra: str = "") -> str:
    return (
        '<div class="lica_smry"><p class="tit">가짜 프로그램</p><p class="desc">설명</p></div>'
        f'<div class="lica_apply">{button}</div>{extra}'
    )


APPLY_BTN = '<a href="#" class="btn aplBtn" data-params=\'{"encSddpbSeq":"%s","nsbjtAplStaCd":"0001","blackYn":"0"}\'>신청하기</a>' % ENC


def q_hidden(i: int, seq: str, text: str, typ: str) -> tuple[str, list[tuple[str, str]]]:
    vals = [("tableName", "T"), ("dataSeq", seq), ("groupCd", "inputTypeADList"), ("childCd", FAKE_ID),
            ("childVal", text), ("childVal2", typ), ("adStatus", "2")]
    html = "".join(f'<input type="hidden" name="inputTypeADList[{i}].{k}" value="{v}" />' for k, v in vals)
    return html, [(f"inputTypeADList[{i}].{k}", v) for k, v in vals]


Q0, Q0_PAIRS = q_hidden(0, "901", "참석 가능?", "CODE")
Q1, Q1_PAIRS = q_hidden(1, "902", "연락처", "TEXT")
Q2, Q2_PAIRS = q_hidden(2, "903", "동기", "MULTI")
Q3, Q3_PAIRS = q_hidden(3, "904", "알게 된 경로", "CHECK")

FORM_HTML = (
    '<html><head><meta name="OWASP_CSRFTOKEN" content="TOK-FORM-PAGE"></head><body>'
    '<form name="f" id="nsbjtPtcptAplForm"><input type="hidden" name="sssibSeq" value="0" />'
    '<input type="hidden" name="sddpbSeq" value="1234567" /><div class="form_wrap">'
    + Q0
    + '<div class="form_box" id="1"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">참석 가능?<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><select name='inputTypeADList[0].childVal6' class='{\"required\" : true}' onchange='skipTo(this);'>"
    "<option value=''>선택</option><option value='911' data-skipTo='' >가능</option><option value='912' data-skipTo='' >불가능</option></select></div></div>"
    + Q1
    + '<div class="form_box" id="2"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">연락처<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><input type=\"text\" name=\"inputTypeADList[1].childVal6\" value=\"\" class=\"{'required' : true}\" /></div></div>"
    + Q2
    + '<div class="form_box" id="3"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">동기<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><textarea name=\"inputTypeADList[2].childVal11\" class=\"{'required' : true}\"></textarea></div></div>"
    + Q3
    + '<div class="form_box" id="4"><input type="hidden" name="oriReq" value="N" /><p class="form_tit"><label for="">알게 된 경로</label></p>'
    "<div class=\"form_ans\"><ul><li><label class=\"check\"><input type='checkbox' name='inputTypeADList[3].checkVal' value='921' /><span class=\"txt\">메일</span></label></li>"
    "<li><label class=\"check\"><input type='checkbox' name='inputTypeADList[3].checkVal' value='922' /><span class=\"txt\">게시판</span></label></li></ul></div></div>"
    "</div>"
    '<select name="pageSel"><option value="a">A</option><option value="b" selected>B</option></select>'
    '<input type="text" name="offField" value="x" disabled />'
    "</form>"
    '<div class="terms_wrap"><p class="terms_title">개인정보 수집 및 이용에 대한 동의 (필수)</p><div class="terms_box">가짜 안내</div>'
    '<p><label class="check"><input type="checkbox" id="pinfoChk" name="pinfoUseYn" value="Y"><span class="txt">동의합니다.</span></label></p>\n</div>'
    '<script>if ( "Y" == "Y" && "Y" == "Y" ) { var pinfoChk = $( "#pinfoChk" ); }</script>'
    "</body></html>"
)

MY_PROGRAMS_HTML = """
<table class="t_list"><thead><tr><th>프로그램명</th><th>분반명</th><th>신청일</th><th>상태</th><th>수강취소</th></tr></thead>
<tbody><tr><td><a href="#" class="detailBtn" data-params='{"sddpbSeq":"1234567"}'>가짜 프로그램</a></td><td>1반</td><td>2099.03.02</td><td>신청</td>
<td><a href="#" class="pgmCancelBtn" data-params='{"sddpbSeq":1234567,"dicaDPgmAplStaCd":"0003","flag":true,"memo":null}'>취소</a></td></tr></tbody></table>
<script>$(".pgmCancelBtn").on("click", function(){ var params = $(this).data("params"); params.stuid = '%s'; params.userId = '%s'; });</script>
""" % (FAKE_ID, FAKE_ID)


def extra_routes(detail):
    return {
        "/ptfol/pgm/view.do": f'<form><input type="hidden" name="encSddpbSeq" value="{ENC}"/></form>',
        ex.DETAIL_PATH: detail,
        ex.APPLY_FORM_PATH: FORM_HTML,
        ("POST", ex.APPLY_SAVE_PATH): {"result": "1"},
        ex.MY_PROGRAMS_PATH: MY_PROGRAMS_HTML,
    }


class ExtraApplyShape(unittest.TestCase):
    def test_body_is_the_forms_serialize_with_csrf_last(self):
        c = ExtraFake(extra_routes(detail_html(APPLY_BTN)))
        answers = {"0": "911", "1": "010\n1234", "2": "줄1\n줄2", "3": ["922"]}
        r = ex.extra_apply("PGM011234567", answers=answers, confirm=["privacy"], execute=True, client=c)
        self.assertEqual(r["status"], "applied", r)
        self.assertFalse(r["request_verified"])
        self.assertEqual(r["request_note"], ex.SCREEN_NOTE)
        self.assertEqual(c.gates, ["programaply", "programaplyfix"])  # NetFunnel before the form and before the save
        self.assertEqual(len(c.posts), 1)
        p = c.posts[0]
        self.assertEqual((p["path"], p["want"]), (ex.APPLY_SAVE_PATH, "json"))
        self.assertTrue(p["referer"].startswith(ex.ORIGIN + ex.APPLY_FORM_PATH + "?"))
        self.assertIn("encSddpbSeq=" + ENC, p["referer"])
        expected = (
            [("sssibSeq", "0"), ("sddpbSeq", "1234567")]
            + Q0_PAIRS + [("oriReq", "Y"), ("inputTypeADList[0].childVal6", "911")]
            + Q1_PAIRS + [("oriReq", "Y"), ("inputTypeADList[1].childVal6", "0101234")]  # a text input drops line breaks
            + Q2_PAIRS + [("oriReq", "Y"), ("inputTypeADList[2].childVal11", "줄1\r\n줄2")]  # serialize sends CRLF
            + Q3_PAIRS + [("oriReq", "N"), ("inputTypeADList[3].checkVal", "922")]
            + [("pageSel", "b")]  # an untouched select sends its selected option; the disabled input is left out
            + [("OWASP_CSRFTOKEN", "TOK-FORM-PAGE")]  # appended to the form on document.ready, so it comes last
        )
        self.assertEqual(p["data"], expected)
        self.assertNotIn("pinfoUseYn", dict(p["data"]))  # the consent box is outside the form

    def test_preview_redacts_id_and_token(self):
        c = ExtraFake(extra_routes(detail_html(APPLY_BTN)))
        r = ex.extra_apply("PGM011234567", answers={"0": "911", "1": "010", "2": "x"}, confirm=["privacy"], client=c)
        self.assertEqual(r["status"], "preview")
        self.assertEqual(c.posts, [])
        dumped = json.dumps(r, ensure_ascii=False)
        self.assertNotIn(FAKE_ID, dumped)
        self.assertNotIn("TOK-FORM-PAGE", dumped)
        self.assertEqual(r["would_send"]["form"][-1][0], "OWASP_CSRFTOKEN")


class ExtraCancelShape(unittest.TestCase):
    def test_detail_button_params_go_as_is(self):
        btn = '<a href="#" class="btn pgmCancelBtn" data-params=\'{"sddpbSeq":"1234567","dicaDPgmAplStaCd":"0003","status":3}\'>신청취소</a>'
        state = {"n": 0}

        def detail(_):
            state["n"] += 1
            return detail_html(btn if state["n"] == 1 else '<a href="#" class="btn alreadyCancelBtn">취소완료</a>')

        c = ExtraFake(extra_routes(detail))
        r = ex.extra_cancel("PGM011234567", execute=True, client=c)
        self.assertEqual(r["status"], "cancelled", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["want"], p["referer"]), (ex.APPLY_SAVE_PATH, "json", ex.ORIGIN + ex.DETAIL_PATH))
        self.assertEqual(p["data"], [("sddpbSeq", "1234567"), ("dicaDPgmAplStaCd", "0003"), ("status", "3")])

    def test_history_button_adds_stuid_and_userid_from_page_script(self):
        state = {"n": 0}

        def detail(_):
            state["n"] += 1
            return detail_html("" if state["n"] == 1 else '<a href="#" class="btn alreadyCancelBtn">취소완료</a>')

        c = ExtraFake(extra_routes(detail), user_id="")  # the id comes from the list page itself
        r = ex.extra_cancel("PGM011234567", execute=True, client=c)
        self.assertEqual(r["status"], "cancelled", r)
        self.assertEqual(r["would_send"]["from"], "history")
        p = c.posts[0]
        self.assertEqual(p["referer"], ex.ORIGIN + ex.MY_PROGRAMS_PATH)
        self.assertEqual(p["data"], [("sddpbSeq", "1234567"), ("dicaDPgmAplStaCd", "0003"), ("flag", "true"), ("memo", ""),
                                     ("stuid", FAKE_ID), ("userId", FAKE_ID)])
        self.assertNotIn(FAKE_ID, json.dumps(r, ensure_ascii=False))


class ExtraScrapShape(unittest.TestCase):
    def test_body_follows_scrpChk(self):
        box = '<label class="scrap"><input type="checkbox" data-params=\'{"pgmSeq":1234567,"smsSeq":null,"pgmType":"PGM01"}\'/></label>'
        script = ('<script>function scrpChk(obj){ var p = $(obj).data("params"); $.ajax({ url: "/ptfol/pgm/scrpProc.do", '
                  'data: { "pgmSeq" : p.pgmSeq, "dataSeq" : p.smsSeq, "scrpDivCd" : p.pgmType, "stuid" : "%s", "chkVal" : v } }); }</script>' % FAKE_ID)
        routes = extra_routes(detail_html(APPLY_BTN, box + script))
        routes[("POST", ex.SCRAP_PATH)] = {"result": 1}
        c = ExtraFake(routes, user_id="")
        r = ex.extra_scrap("PGM011234567", on=True, execute=True, client=c)
        self.assertEqual(r["status"], "done", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["want"], p["referer"]), (ex.SCRAP_PATH, "json", ex.ORIGIN + ex.DETAIL_PATH))
        self.assertEqual(p["data"], [("pgmSeq", "1234567"), ("dataSeq", ""), ("scrpDivCd", "PGM01"), ("stuid", FAKE_ID), ("chkVal", "Y")])
        self.assertNotIn(FAKE_ID, json.dumps(r, ensure_ascii=False))


# -- counselling --------------------------------------------------------------

LEARN = ex.COUNSEL_KINDS["learning"][0]


def counsel_week(dept_options: str, params: dict) -> str:
    return (
        f"<select name='counslDeptFgSh' id='d'>{dept_options}</select>"
        '<input type="hidden" id="cuslKndCd" name="cuslKndCd" value="K01"/>'
        '<table class="week_tbl"><thead><tr><th>시간</th><th ><p>3.10</p>(화)</th></tr></thead>'
        '<tbody><tr><th><span class="time">10:00</span></th>'
        f"<td class=\"\"><ul><li><a href=\"#;\" class=\"cou_label col01 nowBtn \" data-params='{json.dumps(params)}'>"
        '<span class="cou_icon_w"><strong></strong><em class="cou_icon"></em>10:00<br/>상담사가&nbsp;</span><div class="over_box"></div></a></li></ul></td>'
        "</tr></tbody></table>"
    )


DIALOG = f"""
<form id="clMngtForm" name="clMngtForm"><input type="hidden" name="dataSeq" value=""/><input type="hidden" name="counslOpenSeq" value="900"/>
<input type="hidden" name="counslDt" value="20990310"/><input type="hidden" name="counslTmSeq" value="2"/><input type="hidden" name="counslOrgnPersNo" value="E1"/>
<input type="hidden" name="counslAplyStFg" value="U171100001"/><input type="hidden" name="stuid" value="{FAKE_ID}"/><input type="hidden" name="empid" value="E1"/>
<table><tr><th>상담 공지사항</th><td>가짜 공지</td></tr></table>
<textarea name="counslDmndCtnt" title="내용입력" class="{{'required':true,'maxlength':1000}}"></textarea>
<textarea name="counslAplyResn" title="내용입력" class="{{'required':true,'maxlength':100}}"></textarea>
<label class="check"><input type="checkbox" name="check01" class="{{'required':true}}"/><span class="txt">유의사항을 확인하였습니다.</span></label>
</form>
"""

DIALOG_BODY = [("dataSeq", ""), ("counslOpenSeq", "900"), ("counslDt", "20990310"), ("counslTmSeq", "2"), ("counslOrgnPersNo", "E1"),
               ("counslAplyStFg", "U171100001"), ("stuid", FAKE_ID), ("empid", "E1"),
               ("counslDmndCtnt", "첫줄\r\n둘째줄"), ("counslAplyResn", "시간 관리"), ("check01", "on")]


class ExtraCounselBookShape(unittest.TestCase):
    PARAMS = {"dataSeq": "900_E1_20990310_2", "empid": "E1", "offCusl": "N", "cuslTyCd": "T1", "tagetChkMsg": "학부생만"}

    def book(self, dept_options, params, save_path):
        routes = {
            f"/ptfol/cusl/cldr/{LEARN}/snu/index.do": counsel_week(dept_options, params),
            ("POST", f"/ptfol/cusl/cldr/{LEARN}/snu/dialog/nowIndex.do"): DIALOG,
            ("POST", save_path): {"result": "1"},
        }
        c = ExtraFake(routes)
        slot = next(s["slot"] for s in ex.extra_counsel_slots("learning", date="2099-03-10", client=c)["slots"] if s["bookable"])
        r = ex.extra_counsel_book("learning", slot, answers={"counslDmndCtnt": "첫줄\n둘째줄", "counslAplyResn": "시간 관리"},
                                  confirm=["check01"], execute=True, client=c)
        self.assertEqual(r["status"], "booked", r)
        self.assertFalse(r["request_verified"])
        return c, r

    def test_dialog_opened_by_post_then_saved_to_selected_dept(self):
        c, r = self.book(f"<option value='{LEARN}'>학습</option><option value='DEPT9' selected>다른</option>", self.PARAMS,
                         "/ptfol/cusl/cldr/DEPT9/snu/dialog/nowProc.do")
        page = f"{ex.ORIGIN}/ptfol/cusl/cldr/{LEARN}/snu/index.do"
        opened, saved = c.posts
        self.assertEqual((opened["path"], opened["want"], opened["referer"]), (f"/ptfol/cusl/cldr/{LEARN}/snu/dialog/nowIndex.do", "html", page))
        self.assertEqual(opened["data"], [("cuslKndCd", "K01"), ("dataSeq", "900_E1_20990310_2"), ("offCusl", "N"), ("empid", "E1"),
                                          ("cuslTyCd", "T1"), ("viewType", "false")])
        self.assertEqual((saved["path"], saved["want"], saved["referer"]), ("/ptfol/cusl/cldr/DEPT9/snu/dialog/nowProc.do", "json", page))
        self.assertEqual(saved["data"], DIALOG_BODY)  # no OWASP_CSRFTOKEN field: the dialog is loaded after document.ready
        dumped = json.dumps(r, ensure_ascii=False)
        self.assertNotIn(FAKE_ID, dumped)
        self.assertNotIn("900_E1_20990310_2", dumped)

    def test_offline_slot_and_central_dept_urls(self):
        c, _ = self.book(f"<option value='{LEARN}'>학습</option>", dict(self.PARAMS, offCusl="Y"), "/ptfol/cusl/cldr/dialog/offProc.do")
        self.assertEqual(c.posts[-1]["path"], "/ptfol/cusl/cldr/dialog/offProc.do")
        c, _ = self.book("<option value='SY00000001' selected>본부</option>", self.PARAMS, "/ptfol/cusl/cldr/dialog/nowProc.do")
        self.assertEqual(c.posts[-1]["path"], "/ptfol/cusl/cldr/dialog/nowProc.do")


MINE = """
<table class="t_list"><thead><tr><th>번호</th><th>예약일시</th><th>상태</th><th>취소</th></tr></thead><tbody>
<tr><td>1</td><td>2099.03.10 10:00</td><td>예약완료</td><td><a href="#" onclick="fnCancel('77','0002','55','snu','U170300001'); return false;">취소</a></td></tr>
<tr><td>2</td><td>2099.03.11 10:00</td><td>예약완료</td><td><a href="#" onclick="fnCancel(78, 0001, 56, 'unit', ''); return false;">취소</a></td></tr>
<tr><td>3</td><td>2099.03.12 10:00</td><td>예약완료</td><td><a href="#" onclick="fnCancel('79','0003','57','unit',''); return false;">취소</a></td></tr>
<tr><td>4</td><td>2099.03.13 10:00</td><td>예약완료</td><td><a href="#" onclick="fnCancel(&quot;80&quot;,&quot;0002&quot;,&quot;58&quot;,&quot;psgy&quot;,&quot;&quot;); return false;">취소</a></td></tr>
</tbody></table>
"""


class ExtraCounselCancelShape(unittest.TestCase):
    def cancel(self, bid, path):
        c = ExtraFake({ex.MY_LISTS["counselling"]["path"]: MINE, ("POST", path): {"result": "1"}})
        r = ex.extra_counsel_cancel(bid, execute=True, client=c)
        self.assertEqual(r["status"], "cancelled", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["want"], p["referer"]), (path, "json", ex.ORIGIN + ex.MY_LISTS["counselling"]["path"]))
        return p["data"]

    def test_snu_calendar_booking(self):
        self.assertEqual(self.cancel("77", "/ptfol/cusl/cldr/U170300001/snu/dialog/nowProc.do"),
                         [("sclmgSeq", "55"), ("cuslGrpCd", "0002"), ("dataSeq", "77"), ("counslAplyStFg", "U171100003")])

    def test_unit_booking_with_bare_number_args(self):
        # fnCancel(78, 0001, ...): grp is the number 1, and `grp == '0001'` is true in JS, so the file/title fields go too
        self.assertEqual(self.cancel("78", "/ptfol/cusl/unit/stu/proc.do"),
                         [("sclmgSeq", "56"), ("cuslGrpCd", "1"), ("dataSeq", "78"), ("cuslStaCd", "0001"), ("stuid", "0"),
                          ("aplyFileSeq", "0"), ("aplyCont", "stuResvCncl"), ("title", "stuResvCncl")])

    def test_unit_booking_other_group(self):
        self.assertEqual(self.cancel("79", "/ptfol/cusl/unit/stu/proc.do"),
                         [("sclmgSeq", "57"), ("cuslGrpCd", "0003"), ("dataSeq", "79"), ("cuslStaCd", "0001"), ("stuid", "0")])

    def test_psychology_booking(self):
        self.assertEqual(self.cancel("80", "/ptfol/cusl/unit/stu/psgyDelete.do"),
                         [("sclmgSeq", "58"), ("cuslGrpCd", "0002"), ("dataSeq", "80")])


class ExtraTransportShape(unittest.TestCase):
    def test_post_carries_ajax_and_csrf_headers_and_crlf_body(self):
        c = ex.ExtraClient(logged_in=False, use_cache=False)
        c._ensure()
        c.csrf = "TOK-HDR"
        seen = {}

        def capture(url, data, headers):
            seen.update(url=url, data=data, headers=dict(headers))
            raise Stop()

        with mock.patch.object(c, "_open", side_effect=capture):
            with self.assertRaises(Stop):
                c.post(ex.SCRAP_PATH, [("a", "1\r\n2"), ("b", "")], want="json")
        h = seen["headers"]
        self.assertEqual(seen["url"], ex.ORIGIN + ex.SCRAP_PATH)
        self.assertEqual(seen["data"], b"a=1%0D%0A2&b=")
        self.assertEqual(h["Content-Type"], "application/x-www-form-urlencoded; charset=UTF-8")
        self.assertEqual((h["X-OWASP-CSRFTOKEN"], h["ajax"], h["X-Requested-With"]), ("TOK-HDR", "true", "XMLHttpRequest"))


# ---------------------------------------------------------------------------
# career.snu.ac.kr fakes
# ---------------------------------------------------------------------------


class CareerFake:
    def __init__(self, pages: dict, reply: dict | None = None):
        self.pages = pages
        self.reply = reply or {"response": "success", "msg": "완료되었습니다."}
        self.calls: list = []
        self.posts: list = []
        self.csrf = "tok"

    def page(self, path, params=None, *, login=True):
        self.calls.append((path, dict(params or {})))
        v = self.pages[path]
        return v(dict(params or {})) if callable(v) else v

    def form_html(self, path, fields, *, referer="", login=False):  # pragma: no cover - not used by acts
        raise AssertionError("unexpected form_html")

    def post(self, path, fields, *, files=None, multipart=True, referer=""):
        self.posts.append({"path": path, "fields": list(fields), "files": list(files or []), "multipart": multipart, "referer": referer})
        return self.reply


def program_page(group: str, code: str, path: str) -> str:
    return (f'<section><a href="#" onclick="program.regist(\'{group}\',\'{code}\',\'Y\')">신청</a>'
            f'<form id="registMoveForm" action="{path}"></form></section>')


def slots_page(group: str, ymd: str, code: str, time: str, room: str = "") -> str:
    p = {"ymd": ymd, "time": time, "timecd": code, "group_code": group}
    if room:
        p["vrRoom"] = room
    return f"<table><label class=\"on click\" data-param='{json.dumps(p, ensure_ascii=False)}'>x</label></table>"


def my_table(row: str) -> str:
    return ('<section><table class="t_list"><thead><tr><th>번호</th><th>프로그램</th><th>신청일</th><th>관리</th></tr></thead>'
            f"<tbody>{row}</tbody></table></section>")


PERSONAL = ('<input type="hidden" name="user_name" value="가짜이름"><input type="hidden" name="hakbun" value="%s">'
            '<input type="hidden" name="deptnm1" value="가상학부"><input type="hidden" name="deptnm2" value="">' % FAKE_ID)
PERSONAL_PAIRS = [("user_name", "가짜이름"), ("hakbun", FAKE_ID), ("deptnm1", "가상학부"), ("deptnm2", "")]

VR_FORM = f"""
<section><form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G11">{PERSONAL}
<input name="vr_room" type="hidden" value="VR20">
<table>
<tr><th>학년*</th><td><select name="schl_year" class="{{'required':true}}" title="학년"><option value="학부 1">학부 1</option><option value="학부 4">학부 4</option></select></td></tr>
<tr><th>성별</th><td><ul><li><label><input type="radio" name="user_gender" value="male" title="성별" class="{{'required':true}}"> 남</label></li>
<li><label><input type="radio" name="user_gender" value="female" title="성별"> 여</label></li></ul></td></tr>
<tr><th>예약일</th><td><input type="text" name="consl_ymd" value="2099-03-03" readonly="readonly"><input type="hidden" name="consl_time" value="VT20">
<select disabled><option>11시~12시</option></select></td></tr>
<tr><th>이메일</th><td><input type="text" name="email" class="{{'required':true,'ime':'email'}}" title="이메일" value=""></td></tr>
<tr><th>핸드폰</th><td><input type="text" name="mphon" class="{{'required':true,'ime':'tel'}}" title="핸드폰" value=""></td></tr>
</table>
<h2>개인정보 이용동의*</h2>
<label><input type="checkbox" name="per_info_agre" id="agree"> 동의합니다.</label>
</form><script>program.insert('VR','');</script></section>
"""

CONS_FORM = f"""
<section><form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G02"><input type="hidden" name="program_code" value="903">{PERSONAL}
<input name="ans_1_arr" type="hidden" value=""><input name="ans_6_arr" type="hidden" value=""><input name="ans_12_arr" type="hidden" value="">
<input name="ans_18_arr" type="hidden" value=""><input type="hidden" name="survey_group" value="1">
<table>
<tr><th>학년</th><td><select name="schl_year" class="{{'required':true}}" title="학년"><option value="">선택</option><option value="1">1학년</option><option value="4">4학년</option></select></td></tr>
<tr><th>성별</th><td><label><input type="radio" name="schl_sex" value="M" title="성별" class="{{'required':true}}"> 남</label><label><input type="radio" name="schl_sex" value="F" title="성별"> 여</label></td></tr>
<tr><th>이메일</th><td><input type="text" name="email" class="{{'required':true,'ime':'email'}}" title="이메일"></td></tr>
<tr><th>상담일</th><td><input type="text" name="consl_ymd" value="2099-03-05" readonly><input type="hidden" name="consl_time" value="TB60"></td></tr>
</table>
<h2>상담을 신청하게 된 동기는 무엇입니까?</h2>
<ul><li><label><input type="checkbox" title="동기" name="ans_18" value="0" id="ans_18_1" class="{{'required':true}}" /> 진로</label></li>
<li><label><input type="checkbox" title="동기" name="ans_18" value="1" id="ans_18_2" class="{{'required':true}}" /> 학업</label></li>
<li><label><input type="checkbox" title="동기" name="ans_18" value="4" id="ans_18_5" class="{{'required':true}}" /> 기타</label>
<input type="text" placeholder="입력해주세요" title="기타" name="ans_18_etc" id="ans_18_etc" class="{{'required':false}}"></li></ul>
<h2>하고 싶은 말</h2>
<textarea name="ans_19" title="하고 싶은 말"></textarea>
<h2>개인정보 이용동의*</h2>
<label><input type="checkbox" name="per_info_agre" id="agree"> 동의합니다.</label>
</form>
<script>program.insert('B1','/student/program/consulting');</script>
<script>
   $("#ans_18_5").on('click', function(){{
        if( $(this).is(':checked') ) {{
            $("#ans_18_etc").attr('class','{{\\'required\\':true}}');
        }} else {{
            $("#ans_18_etc").attr('class','{{\\'required\\':false}}');
        }}
   }});
</script></section>
"""

EXAM_FORM = f"""
<section><form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G01"><input type="hidden" name="program_code" value="901">{PERSONAL}
<input type="hidden" name="ans_4_arr" value=""><input name="consl_time" type="hidden" value="">
<h2>진로</h2>
<ul><li><label><input type="checkbox" name="ans_4" value="1" title="진로" class="{{'required':true}}"> 연구직</label></li>
<li><label><input type="checkbox" name="ans_4" value="2" title="진로"> 공무원</label></li></ul>
<h2>검사 경험</h2>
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
<section><form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="group_code" value="G06"><input type="hidden" name="program_code" value="902">{PERSONAL}
<table>
<tr><th>기업명/직무</th><td><input type="text" name="dummy04" class="{{'required':true,'maxlength':30}}" title="기업명/직무"></td></tr>
<tr><th>카테고리</th><td><select name="category_code" class="{{'required':true}}"><option value="">선택</option><option value="K">국문</option></select></td></tr>
<tr><th>첨부파일</th><td><input type="text" class="filename {{'required':true}}" readonly><input type="file" name="file[]" multiple></td></tr>
</table>
<label><input type="checkbox" name="per_info_agre" id="agree_c3"> 학기당 2회이며 신청 즉시 기록됩니다.</label>
</form><script>program.insert('C3', '/student/domestic/clinic');</script></section>
"""


class CareerApplyShape(unittest.TestCase):
    def test_g11_vr_booking(self):
        c = CareerFake({"/student/vr/vr/month": slots_page("G11", "2099-03-03", "VT20", "11시~12시", "VR20"),
                        "/student/vr/vr/regist": VR_FORM, "/student/mypage/vr": my_table("")})
        r = C.career_program_apply("G11", date="2099-03-03", time_code="VT20", room="VR20", answers={"학년": "4", "성별": "남"},
                                   email=FAKE_MAIL, mobile=FAKE_PHONE, confirm=["privacy_consent"], execute=True, client=c)
        self.assertEqual(r["status"], "applied", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["multipart"], p["files"]), ("/api/program/vrInsert", True, []))
        self.assertEqual(p["fields"], [("group_code", "G11")] + PERSONAL_PAIRS + [
            ("vr_room", "VR20"), ("schl_year", "학부 4"), ("user_gender", "male"), ("consl_ymd", "2099-03-03"), ("consl_time", "VT20"),
            ("email", FAKE_MAIL), ("mphon", FAKE_PHONE), ("per_info_agre", "on")])
        self.assertTrue(p["referer"].startswith(C.ORIGIN + "/student/vr/vr/regist?"))

    def test_g02_counseling_fills_ans_18_arr_in_page_order(self):
        pages = {"/student/program/consulting": program_page("G02", "903", "/student/program/consulting/regist"),
                 "/student/program/consulting/month": slots_page("G02", "2099-03-05", "TB60", "14:00 - 15:00"),
                 "/student/program/consulting/regist": CONS_FORM, "/student/mypage/program": my_table("")}
        c = CareerFake(pages)
        base = dict(date="2099-03-05", time_code="TB60", email=FAKE_MAIL, confirm=["privacy_consent"], client=c)
        r = C.career_program_apply("G02", answers={"학년": "4", "성별": "여", "ans_18": ["기타", "진로"], "ans_19": "가\n나"}, **base)
        self.assertEqual(r["status"], "not_ready")  # ticking 기타 makes its text box required (the page's own click rule)
        self.assertTrue(any(m.startswith("ans_18_etc") for m in r["missing"]))
        r = C.career_program_apply("G02", answers={"학년": "4", "성별": "여", "ans_18": ["기타", "진로"], "ans_18_etc": "이직\n고민", "ans_19": "가\n나"},
                                   execute=True, **base)
        self.assertEqual(r["status"], "applied", r)
        regist = [p for p in c.calls if p[0] == "/student/program/consulting/regist"][-1][1]
        self.assertEqual(regist, {"GROUP_CODE": "G02", "PROGRAM_CODE": "903", "consl_ymd": "2099-03-05", "consl_time": "TB60"})
        p = c.posts[0]
        self.assertEqual(p["path"], "/api/program/programInsert")
        self.assertEqual(p["fields"], [("group_code", "G02"), ("program_code", "903")] + PERSONAL_PAIRS + [
            ("ans_1_arr", ""), ("ans_6_arr", ""), ("ans_12_arr", ""), ("ans_18_arr", "04"), ("survey_group", "1"),
            ("schl_year", "4"), ("schl_sex", "F"), ("email", FAKE_MAIL), ("consl_ymd", "2099-03-05"), ("consl_time", "TB60"),
            ("ans_18", "0"), ("ans_18", "4"), ("ans_18_etc", "이직고민"), ("ans_19", "가\n나"), ("per_info_agre", "on")])

    def test_g01_exam_without_slot(self):
        c = CareerFake({"/student/program/exam": program_page("G01", "901", "/student/program/exam/regist"),
                        "/student/program/exam/regist": EXAM_FORM, "/student/mypage/program": my_table("")})
        r = C.career_program_apply("G01", answers={"ans_4": ["공무원", "연구직"], "ans_5": "있다", "ans_5_etc": "작년\n봄", "ans_7": "신청안함"},
                                   confirm=["privacy_consent"], execute=True, client=c)
        self.assertEqual(r["status"], "applied", r)
        self.assertEqual(c.posts[0]["fields"], [("group_code", "G01"), ("program_code", "901")] + PERSONAL_PAIRS + [
            ("ans_4_arr", "12"), ("consl_time", ""), ("ans_4", "1"), ("ans_4", "2"), ("ans_5", "0"), ("ans_5_etc", "작년봄"),
            ("ans_7", "1"), ("consl_ymd", "")])  # per_info_agre sits outside the form: never sent
        r = C.career_program_apply("G01", answers={"ans_4": "연구직", "ans_5": "없다", "ans_7": "신청안함"},
                                   confirm=["privacy_consent"], execute=True, client=c)
        self.assertNotIn("ans_5_etc", dict(c.posts[1]["fields"]))  # disabled by the page unless 있다 is picked

    def test_g06_clinic_file_in_place_and_consent_value(self):
        c = CareerFake({"/student/domestic/clinic": program_page("G06", "902", "/student/domestic/clinic/regist"),
                        "/student/domestic/clinic/regist": CLINIC_FORM, "/student/mypage/program": my_table("")})
        f1 = {"name": "cv.pdf", "data": b"%PDF-1", "size": 6, "content_type": "application/pdf"}
        f2 = {"name": "cl.pdf", "data": b"%PDF-2", "size": 6, "content_type": "application/pdf"}
        with mock.patch.object(C, "_load_attachments", return_value=[f1, f2]):
            r = C.career_program_apply("G06", answers={"dummy04": "가상전자/기획", "category_code": "K"},
                                       confirm=["clinic_once_per_case"], attachments=["a", "b"], execute=True, client=c)
        self.assertEqual(r["status"], "applied", r)
        self.assertEqual(c.posts[0]["fields"], [("group_code", "G06"), ("program_code", "902")] + PERSONAL_PAIRS + [
            ("dummy04", "가상전자/기획"), ("category_code", "K"), ("file[]", f1), ("file[]", f2), ("per_info_agre", "on")])

    def test_empty_file_input_becomes_an_empty_part(self):
        pairs = C._place_files([("a", "1"), ("file[]", C.FILE_SLOT), ("b", "2")], [])
        self.assertEqual(pairs, [("a", "1"), ("file[]", C.EMPTY_FILE), ("b", "2")])
        body, ctype = C._encode_multipart(pairs)
        boundary = ctype.split("boundary=")[1]
        self.assertIn(f'--{boundary}\r\nContent-Disposition: form-data; name="file[]"; filename=""\r\n'
                      "Content-Type: application/octet-stream\r\n\r\n\r\n".encode(), body)


EDIT_FORM = f"""
<section><form name="programRegistFrm" id="programRegistFrm">
<input type="hidden" name="program_apply_index" value="777">{PERSONAL}
<input type="hidden" name="ans_2_arr" value="old">
<table>
<tr><th>기업명/직무</th><td><input type="text" name="dummy04" class="{{'required':true}}" value="예전 회사"></td></tr>
<tr><th>카테고리</th><td><select name="category_code" class="{{'required':true}}"><option value="">선택</option><option value="K" selected>국문</option><option value="E">영문</option></select></td></tr>
</table>
<h2>희망 분야</h2>
<ul><li><label><input type="checkbox" name="ans_2" value="a" title="희망 분야"> 가</label></li>
<li><label><input type="checkbox" name="ans_2" value="b" title="희망 분야" checked> 나</label></li></ul>
<label><input type="checkbox" name="per_info_agre" id="agree" checked> 동의합니다.</label>
</form><script>program.update('C3', '');</script></section>
"""


class CareerEditCancelShape(unittest.TestCase):
    ROW = '<tr><td>1</td><td>클리닉</td><td>2099-03-01</td><td><a href="/student/mypage/program/view?program_apply_index=777">수정</a> <a href="#" onclick="program.cancleData(\'777\')">취소</a></td></tr>'

    def site(self):
        return CareerFake({"/student/mypage/program": my_table(self.ROW), "/student/mypage/program/view": EDIT_FORM})

    def test_edit_refills_every_arr_and_keeps_page_state(self):
        c = self.site()
        r = C.career_program_edit(777, answers={"카테고리": "영문"}, execute=True, client=c)
        self.assertEqual(r["status"], "updated", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["multipart"]), ("/api/program/programUpdate", True))
        self.assertEqual(p["fields"], [("program_apply_index", "777")] + PERSONAL_PAIRS + [
            ("ans_2_arr", "b"), ("dummy04", "예전 회사"), ("category_code", "E"), ("ans_2", "b"), ("per_info_agre", "on")])
        C.career_program_edit(777, answers={"ans_2": ["나", "가"]}, execute=True, client=c)
        d = c.posts[1]["fields"]
        self.assertEqual(dict(d)["ans_2_arr"], "ab")
        self.assertEqual([v for k, v in d if k == "ans_2"], ["a", "b"])

    def test_cancel_is_urlencoded(self):
        c = self.site()
        r = C.career_program_cancel(777, execute=True, client=c)
        self.assertEqual(r["status"], "cancelled", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["fields"], p["multipart"]), ("/api/program/programCancle", [("program_apply_index", "777")], False))


MENTOR_FORM = f"""
<section><form name="mentoringquRegistFrm" id="mentoringquRegistFrm">
<input type="hidden" name="no" value=""><input type="hidden" name="file_gb_id" value="mentoqu">
<input type="hidden" name="id" value="fakeuser"><input type="hidden" name="name" value="가짜이름"><input type="hidden" name="email" value="{FAKE_MAIL}">
<input type="hidden" name="hakbun" value="{FAKE_ID}"><input type="hidden" name="deptnm1" value="가상학부"><input type="hidden" name="deptnm2" value="">
<input type="hidden" name="mento_no" value="141">
<table>
<tr><th>제목</th><td><input type="text" name="title" class="{{'required':true,'maxlength':200}}" title="제목"></td></tr>
<tr><th>관심분야</th><td><select name="interests" class="{{'required':true}}"><option value="">선택</option><option value="A1">경영</option></select></td></tr>
<tr><th>업종</th><td><select name="business_type" class="{{'required':true}}"><option value="">선택</option><option value="11">컨설팅</option></select></td></tr>
<tr><th>직종</th><td><select name="job_type" class="{{'required':true}}"><option>선택</option><option value="21">기획</option></select></td></tr>
<tr><td colspan="4"><ul><li><label><input type="radio" name="content_gubun" value="1" title="멘토링"> 직무</label></li></ul></td></tr>
<tr><td colspan="4"><textarea id="editor" name="content" class="{{'required':true}}" title="내용"></textarea></td></tr>
</table>
<div class="uploadBox"></div>
</form></section>
"""


class CareerMentoringShape(unittest.TestCase):
    def test_ask_sends_editor_html_and_added_files_last(self):
        c = CareerFake({"/student/mentoring/mentoring/registqu": MENTOR_FORM, "/student/mypage/mentoqu": my_table("")})
        f1 = {"name": "q.pdf", "data": b"%PDF", "size": 4, "content_type": "application/pdf"}
        with mock.patch.object(C, "_load_attachments", return_value=[f1]):
            r = C.career_mentoring_ask(141, title="진로\n질문", content="첫 문단\n둘째 줄\n\n다음 <문단>", interests="경영",
                                       business_type="컨설팅", job_type="기획", attachments=["x"], execute=True, client=c)
        self.assertEqual(r["status"], "posted", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["multipart"]), ("/api/mentorings/mentoquInsert", True))
        self.assertEqual(p["referer"], C.ORIGIN + "/student/mentoring/mentoring/registqu?no=141")
        self.assertEqual(p["fields"], [
            ("no", ""), ("file_gb_id", "mentoqu"), ("id", "fakeuser"), ("name", "가짜이름"), ("email", FAKE_MAIL), ("hakbun", FAKE_ID),
            ("deptnm1", "가상학부"), ("deptnm2", ""), ("mento_no", "141"), ("title", "진로질문"), ("interests", "A1"),
            ("business_type", "11"), ("job_type", "21"),
            ("content", "<p>첫 문단<br />\n둘째 줄</p>\n\n<p>다음 &lt;문단&gt;</p>\n"),  # CKEditor 4 getData() layout
            ("file[]", f1)])  # "파일 추가" appends its file input at the end of the form
        self.assertNotIn(FAKE_ID, json.dumps(r, ensure_ascii=False))

    def test_delete_sends_delete_form(self):
        row = '<tr><td>1</td><td><a href="/student/mypage/mentoqu/view?no=55">내 질문</a></td><td>2099-03-01</td><td></td></tr>'
        view = '<form id="deleteMentoringFrm"><input type="hidden" name="no" value=""><input type="hidden" name="gubun" value="Q"></form>'
        c = CareerFake({"/student/mypage/mentoqu": my_table(row), "/student/mypage/mentoqu/view": view})
        r = C.career_mentoring_delete(55, execute=True, client=c)
        self.assertEqual(r["status"], "deleted", r)
        self.assertFalse(r["request_verified"])
        p = c.posts[0]
        self.assertEqual((p["path"], p["fields"], p["multipart"]), ("/api/mentorings/mentoringDelete", [("no", "55"), ("gubun", "Q")], True))


class CareerTransportShape(unittest.TestCase):
    def test_multipart_post_headers_and_body(self):
        c = C.CareerClient()
        c._opener = object()  # skip the login; the patched send stops before any network use
        c.csrf = "TOK-CAREER"
        seen = {}
        real_send = C.CareerClient._send

        def capture(self, opener, path, params, *, data=None, content_type="", **kw):
            if data is None:  # pragma: no cover
                return real_send(self, opener, path, params, data=data, content_type=content_type, **kw)
            seen.update(path=path, data=data, ctype=content_type, kw=kw, csrf=self.csrf)
            raise Stop()

        with mock.patch.object(C.CareerClient, "_send", capture):
            with self.assertRaises(Stop):
                c.post("/api/program/programInsert", [("ans_19", "가\n나"), ('a"b', "x"), ("file[]", dict(C.EMPTY_FILE))],
                       multipart=True, referer=C.ORIGIN + "/student/program/exam/regist")
        self.assertEqual(seen["path"], "/api/program/programInsert")
        self.assertEqual(seen["kw"].get("want"), "json")
        b = seen["ctype"].split("boundary=")[1]
        self.assertEqual(seen["data"], (
            f'--{b}\r\nContent-Disposition: form-data; name="ans_19"\r\n\r\n가\r\n나\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="a%22b"\r\n\r\nx\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="file[]"; filename=""\r\nContent-Type: application/octet-stream\r\n\r\n\r\n'
            f"--{b}--\r\n").encode("utf-8"))

    def test_send_puts_csrf_headers_on_post(self):
        c = C.CareerClient()
        c.csrf = "TOK-CAREER"
        reqs = []

        class Opener:
            def open(self, req, timeout=30):
                reqs.append(req)
                raise Stop()

        with self.assertRaises(Stop):
            c._send(Opener(), "/api/program/programCancle", None, data=b"program_apply_index=1",
                    content_type="application/x-www-form-urlencoded; charset=UTF-8", want="json")
        h = {k.lower(): v for k, v in reqs[0].header_items()}
        self.assertEqual((h["x-csrf-token"], h["csrftoken"], h["x-requested-with"]), ("TOK-CAREER", "TOK-CAREER", "XMLHttpRequest"))
        self.assertEqual(reqs[0].get_method(), "POST")


if __name__ == "__main__":
    unittest.main()
