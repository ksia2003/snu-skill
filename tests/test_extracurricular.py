"""SNU extracurricular site (extra.snu.ac.kr): offline tests with a fake client and made-up pages."""

from __future__ import annotations

import json
import unittest

from snu_core import extracurricular as ex
from snu_core import security

SELF_ID = "2099-00000"  # made-up student id the fake site puts into hidden fields
ENC = "0123456789abcdef0123456789abcdef"


class FakeClient:
    def __init__(self, routes: dict, user_id: str = SELF_ID):
        self.routes = routes
        self.user_id = user_id
        self.gets: list = []
        self.posts: list = []
        self.gates: list = []

    def _answer(self, path, params):
        v = self.routes.get(path)
        if v is None:
            raise AssertionError(f"unexpected path {path}")
        return v(params) if callable(v) else v

    def get(self, path, params=None, **kw):
        self.gets.append((path, params))
        return self._answer(path, params)

    def post(self, path, data=None, *, want="html", **kw):
        self.posts.append((path, data))
        return self._answer(("POST", path), data)

    def pass_gate(self, action):
        self.gates.append(action)
        return {"action": action}


LIST_HTML = """
<div class="lica_wrap"><ul>
<li><div class="lica_gp"><div class="label_box"><span>모집중</span></div><span class="dday">D-3</span>
<ul class="major_type"><li>가짜운영부서</li><li>교육(특강/세미나)</li></ul>
<a href="#" class="tit" onclick="global.write('PGM011234567', './view.do'); return false;">가짜 특강</a>
<p class="desc">요약 설명</p><span class="keyword">#코딩</span>
<input type='checkbox' name='coreAblyCdCmnSub' value='ABLY_CLSR_CD' checked />
<dl class="apl_date"><dt>신청</dt><dd>2099.03.01. 09:00 ~ 2099.03.05. 18:00</dd></dl>
<dl class="edu_date"><dt>활동</dt><dd>2099.03.10. 10:00 ~ 2099.03.10. 12:00</dd></dl>
<ul class="cnt_gp"><li><strong>7</strong><span>신청</span></li><li><strong>20</strong><span>정원</span></li><li><strong>1</strong><span>대기</span></li></ul>
</div></li>
</ul></div>
<ul class="pageList"><li class="on"><a href="#">1</a></li><li><a href="#" onclick="global.index(2); return false;">2</a></li>
<li><a href="#" onclick="global.index(9); return false;" >마지막으로</a></li></ul>
"""

VIEW_HTML = f'<form><input type="hidden" name="encSddpbSeq" value="{ENC}"/></form>'


def detail_html(button: str) -> str:
    return f"""
<div class="lica_smry"><p class="tit">가짜 프로그램</p><p class="desc">설명</p><span class="people">정원 10명</span>
<div class="pgm_info"><dl><dt>신청기간</dt><dd>2099.03.01. 09:00 ~ 2099.03.05. 18:00</dd></dl><dl><dt>선정방법</dt><dd>선착순</dd></dl></div></div>
<div class="smry_target"><div class="target_dl"><dl><dt>신청신분</dt><dd>학생</dd></dl></div><div class="target_detail"></div></div>
<div class="lica_apply">{button}</div>
<script>var x = '<span>신청 <strong>3</strong>명</span> / ' + '<span>정원 <strong>10</strong>명</span>'; sub.push("ABLY_MYMG_CD");</script>
<p class="cont_tit">프로그램 주요내용</p><div class="td_box">AI 사용 없이 직접 써 주세요.</div>
"""


APPLY_BTN = '<a href="#" class="btn aplBtn" data-params=\'{"encSddpbSeq":"%s","nsbjtAplStaCd":"0001","blackYn":"0"}\'>신청하기</a>' % ENC
CANCEL_BTN = '<a href="#" class="btn pgmCancelBtn" data-params=\'{"sddpbSeq":"1234567","dicaDPgmAplStaCd":"0003","status":"3"}\'>신청취소</a>'
CANCELLED_BTN = '<a href="#" class="btn alreadyCancelBtn">취소완료</a>'


def q_hidden(i: int, seq: str, text: str, typ: str) -> str:
    return (
        f'<input type="hidden" name="inputTypeADList[{i}].tableName" value="T" />'
        f'<input type="hidden" name="inputTypeADList[{i}].dataSeq" value="{seq}" />'
        f'<input type="hidden" name="inputTypeADList[{i}].groupCd" value="inputTypeADList" />'
        f'<input type="hidden" name="inputTypeADList[{i}].childCd" value="{SELF_ID}" />'
        f'<input type="hidden" name="inputTypeADList[{i}].childVal" value="{text}" />'
        f'<input type="hidden" name="inputTypeADList[{i}].childVal2" value="{typ}" />'
        f'<input type="hidden" name="inputTypeADList[{i}].adStatus" value="2" />'
    )


FORM_HTML = (
    '<form name="f" id="nsbjtPtcptAplForm"><input type="hidden" name="sssibSeq" value="0" />'
    '<input type="hidden" name="sddpbSeq" value="1234567" /><div class="tit_box"><p>가짜 프로그램</p><span>본인 / '
    + SELF_ID + "</span></div><!-- <form id=\"x\"> --><!-- </form> --><div class=\"form_wrap\">"
    + q_hidden(0, "901", "참석 가능?", "CODE")
    + '<div class="form_box" id="1"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">참석 가능?<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><select name='inputTypeADList[0].childVal6' class='{\"required\" : true}' onchange='skipTo(this);'>"
    "<option value=''>선택</option><option value='911' data-skipTo='3' >가능</option><option value='912' data-skipTo='' >불가능</option></select></div></div>"
    + q_hidden(1, "902", "연락처", "TEXT")
    + '<div class="form_box" id="2"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">연락처<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><input type=\"text\" name=\"inputTypeADList[1].childVal6\" value=\"\" class=\"{'required' : true}\" /></div></div>"
    + q_hidden(2, "903", "동기 (AI 사용 없이 작성)", "MULTI")
    + '<div class="form_box" id="3"><input type="hidden" name="oriReq" value="Y" /><p class="form_tit"><label for="">동기 (AI 사용 없이 작성)<span class="star">*</span></label></p>'
    "<div class=\"form_ans\"><textarea name=\"inputTypeADList[2].childVal11\" class=\"{'maxByte': 12,'required' : true}\"></textarea></div></div>"
    + q_hidden(3, "904", "알게 된 경로", "CHECK")
    + '<div class="form_box" id="4"><input type="hidden" name="oriReq" value="N" /><p class="form_tit"><label for="">알게 된 경로</label></p>'
    "<div class=\"form_ans\"><ul><li><label class=\"check\"><input type='checkbox' name='inputTypeADList[3].checkVal' value='921' /><span class=\"ico\"></span><span class=\"txt\">메일</span></label></li>"
    "<li><label class=\"check\"><input type='checkbox' name='inputTypeADList[3].checkVal' value='922' /><span class=\"ico\"></span><span class=\"txt\">게시판</span></label></li></ul></div></div>"
    "</div></form>"
    '<div class="terms_wrap"><p class="terms_title">개인정보 수집 및 이용에 대한 동의 (필수)</p><div class="terms_box">가짜 수집 항목 안내</div>'
    '<p><label class="check"><input type="checkbox" id="pinfoChk" name="pinfoUseYn" value="Y"><span class="txt">동의합니다.</span></label></p>\n</div>'
    '<div class="terms_wrap"><p class="terms_title">제3자 제공 동의 (선택)</p><div class="terms_box">가짜 제공 안내</div>'
    '<p><label class="check"><input type="checkbox" id="pinfoChk02" name="pinfoUseYn02" value="Y"><span class="txt">동의합니다.</span></label></p>\n</div>'
    '<script>if ( "Y" == "Y" && "Y" == "Y" ) { var pinfoChk = $( "#pinfoChk" ); }'
    'if ( "Y" == "Y" && "N" == "Y" ) { var pinfoChk = $( "#pinfoChk02" ); }</script>'
)

MY_PROGRAMS_HTML = f"""
<table class="t_list"><thead><tr><th>프로그램명</th><th>분반명</th><th>신청일</th><th>상태</th><th>수강취소</th><th>교육(활동)기간</th><th>수료증</th><th>활동시간</th></tr></thead>
<tbody><tr><td><a href="#" class="detailBtn" data-params='{{"sddpbSeq":"1234567"}}'>가짜 프로그램</a></td><td>1반</td><td>2099.03.02</td><td>신청</td>
<td><a href="#" class="pgmCancelBtn" data-params='{{"sddpbSeq":"1234567","stuid":"{SELF_ID}"}}'>취소</a></td><td>2099.03.10 ~ 2099.03.11</td>
<td><a href="#" class="certBtn">출력</a></td><td>2</td></tr></tbody></table>
"""

COUNSEL_WEEK_HTML = """
<select name='counslFgSh' id='s'><option value='U170400001' selected>가짜상담</option></select>
<p class="warn">※ 당일 상담신청은 불가합니다.</p>
<table class="week_tbl"><thead><tr><th>시간</th><th ><p>3.9</p>(월)</th><th ><p>3.10</p>(화)</th></tr></thead>
<tbody><tr><th><span class="time">10:00</span></th>
<td class=""><ul><li><a href="#;" class="cou_label col01 toDayAl " data-params='{"dataSeq":"900_E1_20990309_2","tagetChkMsg":"학부생만","empid":"E1"}'><span class="cou_icon_w"><strong></strong><em class="cou_icon"></em>10:00<br/>상담사가&nbsp;</span><div class="over_box"></div></a></li></ul></td>
<td class=""><ul><li><a href="#;" class="cou_label col01 nowBtn " data-params='{"dataSeq":"900_E1_20990310_2","tagetChkMsg":"학부생만","empid":"E1"}'><span class="cou_icon_w"><strong></strong><em class="cou_icon"></em>10:00<br/>상담사가&nbsp;</span><div class="over_box"></div></a></li>
<li><a href="#;" class="cou_label col03 " ><span class="cou_icon_w"><em class="cou_icon"></em>10:00<br/>상담사나</span></a></li></ul></td>
</tr></tbody></table>
"""

COUNSEL_DIALOG_HTML = f"""
<form id="clMngtForm" name="clMngtForm"><input type="hidden" name="dataSeq" value=""/><input type="hidden" name="counslOpenSeq" value="900"/>
<input type="hidden" name="counslDt" value="20990310"/><input type="hidden" name="counslTmSeq" value="2"/><input type="hidden" name="counslOrgnPersNo" value="E1"/>
<input type="hidden" name="counslAplyStFg" value="U171100001"/><input type="hidden" name="stuid" value="{SELF_ID}"/><input type="hidden" name="empid" value="E1"/>
<table><tr><th>상담일자</th><td>2099.03.10</td></tr><tr><th>상담 공지사항</th><td>가짜 공지: 노쇼 3회면 제한</td></tr></table>
<textarea name="counslDmndCtnt" title="내용입력" placeholder="상담신청사유 (1,000자 이내)" class="{{'required':true,'maxlength':1000}}"></textarea>
<textarea name="counslAplyResn" title="내용입력" placeholder="지도받고싶은사항" class="{{'required':true,'maxlength':20}}"></textarea>
<label class="check"><input type="checkbox" name="check01" value="Y" class="{{'required':true}}"/><span class="ico"></span><span class="txt">유의사항을 확인하였습니다.</span></label>
</form>
"""

COUNSEL_MINE_HTML = """
<table class="t_list"><thead><tr><th>번호</th><th>예약일시</th><th>상담부서</th><th>상담원</th><th>상태</th><th>취소</th></tr></thead>
<tbody><tr><td>1</td><td>2099.03.10 10:00</td><td>학습상담실</td><td>상담사가</td><td>예약완료</td>
<td><a href="#" onclick="fnCancel('77','0002','55','snu','U170300001'); return false;">취소</a></td></tr></tbody></table>
"""


def apply_routes(detail_btn=APPLY_BTN, save_result="1"):
    return {
        "/ptfol/pgm/view.do": VIEW_HTML,
        ex.DETAIL_PATH: detail_html(detail_btn),
        ex.APPLY_FORM_PATH: FORM_HTML,
        ("POST", ex.APPLY_SAVE_PATH): {"result": save_result},
        ex.MY_PROGRAMS_PATH: MY_PROGRAMS_HTML,
    }


class SearchAndListTests(unittest.TestCase):
    def test_status_all_sends_every_code(self):
        p = ex.build_search_params(status="all", competency="self_management", sort="deadline")
        self.assertEqual(sorted(p["applyChkCdSh"]), ["0001", "0002", "0003", "0004"])
        self.assertEqual(p["coreAblyCdSh"], ["ABLY_MYMG_CD"])
        self.assertEqual(p["sort"], "0002")

    def test_bad_status_rejected(self):
        with self.assertRaises(security.InputValidationError):
            ex.build_search_params(status="nonsense-status")

    def test_parse_program_list(self):
        r = ex.parse_program_list(LIST_HTML)
        self.assertEqual((r["page"], r["last_page"]), (1, 9))
        p = r["programs"][0]
        self.assertEqual(p["id"], "PGM011234567")
        self.assertEqual((p["applied"], p["capacity"], p["waitlist"]), (7, 20, 1))
        self.assertEqual(p["apply_period"]["end"], "2099-03-05 18:00")
        self.assertEqual(p["competencies"], ["문제해결역량"])

    def test_extra_programs_with_fake_client(self):
        c = FakeClient({"/ptfol/pgm/index.do": LIST_HTML})
        r = ex.extra_programs(keyword="코딩", client=c)
        self.assertTrue(r["ok"])
        self.assertEqual(c.gets[0][1]["searchValue"], "코딩")

    def test_netfunnel_wait_then_pass(self):
        answers = iter([
            "NetFunnel.gRtype=5101;NetFunnel.gControl.result='5002:201:key=K1&nwait=4';",
            "NetFunnel.gRtype=5002;NetFunnel.gControl.result='5002:200:key=K2&nwait=0';",
            "NetFunnel.gRtype=5004;NetFunnel.gControl.result='5004:200:';",
        ])
        urls = []

        def fetch(u):
            urls.append(u)
            return next(answers)

        r = ex.netfunnel_pass("programdetail", fetch=fetch, sleep=lambda s: None)
        self.assertEqual(r["max_ahead"], 4)
        self.assertIn("opcode=5004", urls[-1])


class DetailTests(unittest.TestCase):
    def test_detail_and_apply_state(self):
        d = ex.parse_program_detail(detail_html(APPLY_BTN))
        self.assertEqual(d["title"], "가짜 프로그램")
        self.assertEqual((d["applied"], d["capacity"]), (3, 10))
        self.assertEqual(d["apply"]["state"], "can_apply")
        self.assertNotIn("_apply_params", d["apply"])
        self.assertEqual(ex.parse_apply_state(detail_html(CANCELLED_BTN))["state"], "cancelled_no_reapply")


class ApplyTests(unittest.TestCase):
    def test_form_questions_types_skip_and_consents(self):
        f = ex.parse_apply_form(FORM_HTML)
        types = [(q["index"], q["id"], q["type"], q["required"]) for q in f["questions"]]
        self.assertEqual(types, [(0, "901", "CODE", True), (1, "902", "TEXT", True), (2, "903", "MULTI", True), (3, "904", "CHECK", False)])
        self.assertEqual(f["questions"][2]["shown_only_if"], {"question_index": 0, "option_ids": ["911"]})
        self.assertEqual(f["questions"][2]["max_bytes"], 12)
        self.assertEqual([(c["id"], c["required"]) for c in f["consents"]], [("privacy", True), ("third_party", False)])
        self.assertTrue(f["ai_notices"])

    def test_js_byte_count(self):
        self.assertEqual(ex._js_byte_len("가a"), 4)
        self.assertEqual(ex._js_byte_len("😀"), 6)

    def test_skip_logic_drops_hidden_box(self):
        f = ex.parse_apply_form(FORM_HTML)
        mapped, problems = ex.map_answers(f, {"0": "불가능", "1": "010"})
        pairs, missing, inactive = ex.build_apply_body(f, mapped)
        self.assertEqual(missing, [])
        self.assertEqual(inactive, [2])
        names = [k for k, _ in pairs]
        self.assertNotIn("inputTypeADList[2].childVal11", names)
        self.assertIn("inputTypeADList[2].childVal", names)  # hidden fields outside the box still go
        self.assertNotIn("pinfoUseYn", names)  # consents are outside the form

    def test_needs_confirmation_then_preview_redacts_id(self):
        ans = {"901": "가능", "1": "01000000000", "2": "직접 씀", "3": ["게시판"]}
        c = FakeClient(apply_routes())
        r = ex.extra_apply("PGM011234567", answers=ans, client=c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertEqual(r["missing_confirmations"], ["privacy"])
        r = ex.extra_apply("PGM011234567", answers=ans, confirm=["privacy"], client=c)
        self.assertEqual(r["status"], "preview")
        self.assertFalse(r["executed"])
        self.assertEqual(c.posts, [])
        self.assertNotIn(SELF_ID, json.dumps(r, ensure_ascii=False))
        self.assertIn("programaply", c.gates)
        self.assertTrue(any("AI" in n for n in r["ai_notices"]))

    def test_too_long_answer_and_missing_required(self):
        c = FakeClient(apply_routes())
        r = ex.extra_apply("PGM011234567", answers={"0": "가능", "2": "가나다라마"}, confirm=["privacy"], client=c)
        self.assertEqual(r["status"], "not_ready")
        joined = " ".join(r["problems"])
        self.assertIn("12바이트", joined)
        self.assertIn("1번", joined)

    def test_execute_sends_real_values_and_verifies(self):
        c = FakeClient(apply_routes())
        r = ex.extra_apply("PGM011234567", answers={"0": "911", "1": "010", "2": "abc", "3": ["921", "922"]}, confirm="privacy", execute=True, client=c)
        self.assertEqual(r["status"], "applied")
        self.assertTrue(r["verified_in_history"])
        path, body = c.posts[0]
        self.assertEqual(path, ex.APPLY_SAVE_PATH)
        self.assertIn(("inputTypeADList[0].childCd", SELF_ID), body)
        self.assertIn(("inputTypeADList[3].checkVal", "921"), body)
        self.assertIn(("inputTypeADList[3].checkVal", "922"), body)
        self.assertIn("programaplyfix", c.gates)

    def test_full_answer(self):
        c = FakeClient(apply_routes(save_result="-9990"))
        r = ex.extra_apply("PGM011234567", answers={"0": "불가능", "1": "010"}, confirm=["privacy"], execute=True, client=c)
        self.assertEqual(r["status"], "full")

    def test_not_applyable_state(self):
        c = FakeClient(apply_routes(detail_btn=CANCELLED_BTN))
        r = ex.extra_apply("PGM011234567", answers={}, client=c)
        self.assertEqual(r["status"], "not_ready")
        self.assertIn("재신청", r["problems"][0])


class CancelScrapTests(unittest.TestCase):
    def test_cancel_preview_and_execute(self):
        state = {"n": 0}

        def detail(_params):
            state["n"] += 1
            return detail_html(CANCEL_BTN if state["n"] == 1 else CANCELLED_BTN)

        routes = apply_routes()
        routes[ex.DETAIL_PATH] = detail
        c = FakeClient(routes)
        r = ex.extra_cancel("1234567", client=c)
        self.assertEqual(r["status"], "preview")
        self.assertIn("재신청", r["warning"])
        self.assertEqual(c.posts, [])
        state["n"] = 0
        r = ex.extra_cancel("1234567", execute=True, client=c)
        self.assertEqual(r["status"], "cancelled")
        self.assertEqual(c.posts[0][0], ex.APPLY_SAVE_PATH)

    def test_scrap(self):
        btn = '<label class="scrap"><input type="checkbox" data-params=\'{"pgmSeq":"1234567","smsSeq":"","pgmType":"PGM01"}\'/></label>'
        routes = apply_routes()
        routes[ex.DETAIL_PATH] = detail_html(APPLY_BTN) + btn
        routes[("POST", ex.SCRAP_PATH)] = {"result": 1}
        c = FakeClient(routes)
        self.assertEqual(ex.extra_scrap("PGM011234567", on=False, client=c)["status"], "no_change")
        r = ex.extra_scrap("PGM011234567", on=True, client=c)
        self.assertEqual(r["status"], "preview")
        r = ex.extra_scrap("PGM011234567", on=True, execute=True, client=c)
        self.assertEqual(r["status"], "done")
        self.assertEqual(dict(c.posts[0][1])["chkVal"], "Y")


class PersonalReadTests(unittest.TestCase):
    def test_my_programs(self):
        r = ex.extra_my_programs(client=FakeClient({ex.MY_PROGRAMS_PATH: MY_PROGRAMS_HTML}))
        p = r["programs"][0]
        self.assertEqual(p["id"], "PGM011234567")
        self.assertIn("cancel", p["actions"])
        self.assertIn("certificate", p["actions"])
        self.assertNotIn(SELF_ID, json.dumps(r, ensure_ascii=False))

    def test_my_list_kind_checked(self):
        with self.assertRaises(security.InputValidationError):
            ex.extra_my_list("nope", client=FakeClient({}))

    def test_summary(self):
        frag = ('<p class="user_name">본인</p><div class="lica_box"><ul><li><p>비교과</p><span><strong>3</strong>건</span></li>'
                '<li><p>상담</p><span><strong>1</strong>건</span></li></ul></div><div class="my_alarm"><dl><dt>알림</dt><dd>2</dd></dl></div>')
        r = ex.extra_my_summary(client=FakeClient({("POST", "/ptfol/main/htmlAdd/myInfo.do"): frag}))
        self.assertEqual((r["programs"], r["counselling"], r["unread_alerts"]), (3, 1, 2))
        self.assertNotIn("본인", json.dumps(r, ensure_ascii=False))


class CounselTests(unittest.TestCase):
    def routes(self):
        code = ex.COUNSEL_KINDS["learning"][0]
        return {
            f"/ptfol/cusl/cldr/{code}/snu/index.do": COUNSEL_WEEK_HTML,
            ("POST", f"/ptfol/cusl/cldr/{code}/snu/dialog/nowIndex.do"): COUNSEL_DIALOG_HTML,
            ("POST", f"/ptfol/cusl/cldr/{code}/snu/dialog/nowProc.do"): {"result": "1"},
            ex.MY_LISTS["counselling"]["path"]: COUNSEL_MINE_HTML,
            ("POST", f"/ptfol/cusl/cldr/{code}/snu/dialog/nowProc.do#cancel"): {"result": "1"},
        }

    def test_slots(self):
        r = ex.extra_counsel_slots("학습", date="2099-03-09", client=FakeClient(self.routes()))
        self.assertEqual(r["dates"], ["2099-03-09", "2099-03-10"])
        st = [(s["date"], s["status"], s["bookable"], s["counsellor"]) for s in r["slots"]]
        self.assertIn(("2099-03-09", "too_soon", False, "상담사가"), st)
        self.assertIn(("2099-03-10", "available", True, "상담사가"), st)
        self.assertFalse(any("_data_seq" in s for s in r["slots"]))
        self.assertNotIn("E1", json.dumps(r))

    def test_book_flow(self):
        c = FakeClient(self.routes())
        slot = next(s["slot"] for s in ex.extra_counsel_slots("learning", date="2099-03-10", client=c)["slots"] if s["bookable"])
        ans = {"counslDmndCtnt": "공부법", "counslAplyResn": "시간 관리"}
        r = ex.extra_counsel_book("learning", slot, answers=ans, client=c)
        self.assertEqual(r["status"], "needs_confirmation")
        self.assertIn("노쇼", r["notice"])
        r = ex.extra_counsel_book("learning", slot, answers=ans, confirm=["check01"], client=c)
        self.assertEqual(r["status"], "preview")
        self.assertNotIn(SELF_ID, json.dumps(r, ensure_ascii=False))
        r = ex.extra_counsel_book("learning", slot, answers={"counslDmndCtnt": "x", "counslAplyResn": "가" * 21}, confirm=["check01"], client=c)
        self.assertEqual(r["status"], "not_ready")
        r = ex.extra_counsel_book("learning", slot, answers=ans, confirm=["check01"], execute=True, client=c)
        self.assertEqual(r["status"], "booked")
        body = dict(c.posts[-1][1])
        self.assertEqual(body["stuid"], SELF_ID)
        self.assertEqual(body["check01"], "Y")

    def test_cancel_preview(self):
        c = FakeClient(self.routes())
        r = ex.extra_counsel_cancel("77", client=c)
        self.assertEqual(r["status"], "preview")
        form = dict(r["would_send"]["form"])
        self.assertEqual(form["counslAplyStFg"], "U171100003")
        self.assertEqual(form["sclmgSeq"], "55")
        self.assertEqual(c.posts, [])
        self.assertEqual(ex.extra_counsel_cancel("78", client=c)["status"], "not_ready")


class BoardAndCalendarTests(unittest.TestCase):
    def test_board_list(self):
        html = ('<table class="t_list"><tbody><tr><td data-th="제목"><a href="#" onclick="global.write(\'555\', \'./view.do\');">공지 제목&nbsp;[3]</a>'
                '<span class="ic_file"></span></td><td data-th="작성자">가짜부서</td><td data-th="작성일">2099.03.02</td><td data-th="조회수">10</td></tr></tbody></table>')
        r = ex.parse_board_list(html)
        self.assertEqual(r["posts"][0]["id"], "555")
        self.assertEqual(r["posts"][0]["comments"], 3)
        self.assertTrue(r["posts"][0]["has_attachment"])

    def test_calendar_week(self):
        html = ('<li class="swiper-slide"><span class="day">2099.03.02.&nbsp;<em>월</em></span><span class="dday">D-1</span>'
                '<a href="#" onclick="global.write(\'PGM011234567\');"><dl class="end"><dt>마감</dt><dd>가짜 프로그램</dd></dl></a></li><!-- //일정 한개 -->')
        days = ex.parse_calendar_week(html)
        self.assertEqual(days[0]["date"], "2099-03-02")
        self.assertEqual(days[0]["events"][0], {"id": "PGM011234567", "kind": "마감", "title": "가짜 프로그램"})


if __name__ == "__main__":
    unittest.main()
