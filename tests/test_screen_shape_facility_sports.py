"""Requests pinned to the school screens' own scripts: 예약하샤 booking/cancel, 시설고장신고 submit/cancel and the
스포츠진흥원 booking form (offline, made-up values).

Each expected shape below was read from the site's page/JS, not from our code:
- 예약하샤 resv.do: the 예약신청하기 handler (every id'd field of #bodyContentArea-RESV in page order, then the
  derived dates/times, CRUD_GBN, fn_getUserParam, the RSA writer number, Dtlmap keys, the user list, Basimap
  states and fn_ajax's INPT_PGM_ID/MOD_PGM_ID), the row 인증 button (isExistPers), dropzone uploadFileList;
  mypage.html's 취소 button (insertAccp).
- 시설고장신고 voc_write.js: photoUpload (FormData(#form_photo): subdir, fileid, files) then
  $("#form_voc").serialize(); voc_mylist.js delUserVoc.
- athletics zenda-site.js / zenda-functions.js / zenda-formutil.js: ajaxform → formcheck → precheck → submitAjax
  with $(form).serialize(), ajax=y only for method "GET".
"""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_facility as tf  # noqa: E402
import test_sports as ts  # noqa: E402
from snu_core import facility as fc, security, sports  # noqa: E402

# resv.do #bodyContentArea-RESV: every input/select/textarea with an id, in page order
PAGE_FORM_FIELDS = [
    "ACCP_RECA_RESN", "DRWUPR_PERS_NO", "APLYT_STTS_FG", "POSI_BREU_CD", "POSI_DEPT_CD", "RESER_INST_CLSF_CD",
    "SPACE_CD", "APLY_GRP_NO", "APLYT_NM", "POSI_NMS", "APLYT_CNTINFO", "APLYT_EMAIL", "ROOM_NM",
    "RESER_APLY_TYPE_CD", "SPACE_RESER_GRP_NM", "SPACE_RESER_USE_DT", "SPACE_RESER_FR_T", "SPACE_RESER_FR_M",
    "SPACE_RESER_TO_T", "SPACE_RESER_TO_M", "SPACE_RESER_TTL", "SPACE_RESER_CTNT", "SPACE_FILE_GRP_NO",
    "SPACE_FILE_FG", "USE_OUTSID_RCNT", "PERS_INFO_UTILIZ_CONSNT_YN", "ATTNT_CTNT_CONSNT_YN", "INUS_CONSNT_YN",
    "AMT_AGREE_YN",
]
INSERT_KEYS = PAGE_FORM_FIELDS + [
    "SPACE_RESER_USE_FR_DT", "SPACE_RESER_USE_TO_DT", "SPACE_RESER_FR_TM", "SPACE_RESER_TO_TM", "CRUD_GBN",
    "S_PERS_NO", "STORG_PERS_GRP_GBN", "STORG_BIZTP_FG", "STORG_PERS_NO", "STORG_POSI_BREU", "STORG_POSI_DEPT",
    "STORG_GRP_NO", "STORG_GRP_NM", "spaceBiztpFg", "posiBreuCd",
    "SPACE_RESER_NO", "RESER_BASI_CD", "BUSS_BASI_SEQ", "RM_BREU_CD", "SUBST_DRWUP_YN", "USE_INSD_RCNT",
    "USER_GRID", "USERKEY_LIST", "FEE_GRID", "ACCP_ST_FG", "RESER_EXPS_OCCR_YN", "STTL_AMT", "GV_ST_FG",
    "RESER_ACCP_ND_YN", "STTL_MOMENT_FG", "CallToInstBtn", "INPT_PGM_ID", "MOD_PGM_ID",
]
ROOM_FULL_NAME = "관악 99동[가상관] B101 음악연습실"
CONFIRMS = ["privacy", "usage_guide", "rules_pledge"]


class ShapeSsims(tf.FakeSsims):
    """The fake site, with getRmDtl answering like the real one (full room name, the 참여자 수 options)."""

    def json(self, path, data=None):
        if path == "/resvuser/detail/getRmDtl.do":
            self.calls.append((path, dict(data or {})))
            return {"dtlMap": dict(tf.ROOM, SPACE_KOR_NMS=ROOM_FULL_NAME, UR_SPACE_FILE_GRP_NO=""),
                    "rComboStr": "<option value=''>선택</option>" + "".join(f"<option value='{i}'>{i}</option>" for i in (1, 2, 3))}
        return super().json(path, data)


def _sent(fake, path):
    return [d for p, d in fake.calls if p == path]


@mock.patch.object(fc, "_now", return_value=tf.NOW)
class SsimsBookShape(unittest.TestCase):
    def _book(self, fake=None, **kw):
        fake = fake or ShapeSsims()
        args = tf.book_args(**{k: v for k, v in kw.items() if k not in ("confirmations",)})
        out = fc.facility_book(client=fc.Ssims(fake), execute=True, confirmations=kw.get("confirmations", CONFIRMS), **args)
        return fake, out

    def test_insert_body_is_the_page_handlers_keys_in_order(self, _now):
        fake, out = self._book()
        self.assertEqual(out["status"], "done", out)
        self.assertFalse(out["verified"])
        sent = _sent(fake, "/resvuser/resv/insert.do")[0]
        self.assertEqual(list(sent), INSERT_KEYS)
        for never in ("reserUseDt", "campFg", "campFgNm", "ORG_EV_FLAG", "LMT_PSN_NO"):
            self.assertNotIn(never, sent)
        self.assertEqual((sent["INPT_PGM_ID"], sent["MOD_PGM_ID"], sent["CRUD_GBN"], sent["CallToInstBtn"]), ("adm", "adm", "INSERT", "true"))
        self.assertEqual(tf.strip_ts(tf.rsa_decrypt(sent["DRWUPR_PERS_NO"])), tf.PERSNO)
        self.assertEqual(sent["ROOM_NM"], ROOM_FULL_NAME)
        self.assertEqual((sent["APLY_GRP_NO"], sent["SPACE_RESER_GRP_NM"], sent["STORG_PERS_GRP_GBN"]), ("", "", "P"))
        self.assertEqual(sent["USE_OUTSID_RCNT"], "")  # 0 outsiders: the select stays on its '' placeholder
        self.assertEqual((sent["SPACE_RESER_USE_DT"], sent["SPACE_RESER_FR_T"], sent["SPACE_RESER_FR_M"]), ("20990303", "19", "00"))
        self.assertEqual((sent["SPACE_FILE_FG"], sent["SPACE_RESER_NO"], sent["FEE_GRID"], sent["STTL_AMT"]), ("CM06000003", "", "[]", "0"))
        self.assertEqual(sent["RESER_INST_CLSF_CD"], "RC04000005")  # Basimap's, written over the form's field
        self.assertEqual(sent["USER_GRID"], json.dumps([{"CHK_NEW": "Y", "PERS_NM": tf.SELF_NAME, "PERS_NO": tf.PERSNO}],
                                                       ensure_ascii=False, separators=(",", ":")))
        self.assertEqual(sent["APLYT_CNTINFO"], tf.SELF_PHONE)  # the page's prefilled value as it is

    def test_given_phone_goes_dashed_like_the_form(self, _now):
        fake, out = self._book(phone="010 0000 1234")
        self.assertEqual(_sent(fake, "/resvuser/resv/insert.do")[0]["APLYT_CNTINFO"], "010-0000-1234")

    def test_outsiders_use_the_rooms_own_choices(self, _now):
        fake, out = self._book(outside_people=2)
        self.assertEqual(_sent(fake, "/resvuser/resv/insert.do")[0]["USE_OUTSID_RCNT"], "2")
        fake = ShapeSsims()
        out = fc.facility_book(client=fc.Ssims(fake), **tf.book_args(outside_people=5))
        self.assertEqual(out["status"], "blocked")
        self.assertTrue(any("1~3" in b for b in out["blockers"]))

    def test_hidden_consent_box_stays_N(self, _now):
        fake = ShapeSsims(basi_map=tf.basi(ATTNT_CTNT_CONSNT_NECE_YN="N"))
        fake, out = self._book(fake)
        sent = _sent(fake, "/resvuser/resv/insert.do")[0]
        self.assertEqual((sent["PERS_INFO_UTILIZ_CONSNT_YN"], sent["ATTNT_CTNT_CONSNT_YN"], sent["INUS_CONSNT_YN"]), ("Y", "N", "Y"))

    def test_member_check_is_the_row_buttons_request(self, _now):
        fake, out = self._book(companions=[{"name": "동료테스트", "student_no": "2099-00002"}])
        checks = _sent(fake, "/resvuser/resv/isExistPers.do")
        self.assertEqual(len(checks), 2)
        for c in checks:
            self.assertEqual(list(c), ["CHK_NEW", "PERS_NM", "A_PERS_NM", "PERS_NO", "A_PERS_NO", "INPT_PGM_ID", "MOD_PGM_ID"])
        self.assertEqual(tf.strip_ts(tf.rsa_decrypt(checks[0]["CHK_NEW"])), "Y")  # the applicant's row, filled by the page
        self.assertEqual(tf.strip_ts(tf.rsa_decrypt(checks[1]["CHK_NEW"])), "")  # an added row before its 인증
        sent = _sent(fake, "/resvuser/resv/insert.do")[0]
        self.assertEqual((sent["USE_INSD_RCNT"], sent["SUBST_DRWUP_YN"]), ("2", "N"))

    def test_attachments_go_after_booking_like_dropzone(self, _now):
        pdf = {"name": "plan.pdf", "content_base64": base64.b64encode(b"%PDF-1").decode()}
        fake, out = self._book(attachments=[pdf, dict(pdf, name="plan2.pdf")])
        path, fields, files, tail = fake.uploads[0]
        self.assertEqual((path, fields), ("/attachFile/fileUpload.do", {"targetElementId": "gyro_dropzone"}))
        self.assertEqual([f[0] for f in files], ["uploadFile_0", "uploadFile_1"])
        self.assertEqual(tail, {"space_file_grp_no": "R0000000001", "space_file_fg": "CM06000003"})
        body, _ct = fc._multipart(fields, files, tail)
        order = [body.index(f'name="{n}"'.encode()) for n in ("targetElementId", "uploadFile_0", "uploadFile_1", "space_file_grp_no", "space_file_fg")]
        self.assertEqual(order, sorted(order))
        self.assertNotIn(b'name="removedArray"', body)

    def test_group_booking_sends_the_panels_group(self, _now):
        fake, out = self._book(group_name="가상동아리")
        self.assertEqual(out["status"], "done", out)
        sent = _sent(fake, "/resvuser/resv/insert.do")[0]
        self.assertEqual(list(sent), INSERT_KEYS)
        self.assertEqual((sent["STORG_PERS_GRP_GBN"], sent["STORG_GRP_NO"], sent["STORG_GRP_NM"], sent["STORG_BIZTP_FG"]),
                         ("G", "G001", "가상동아리", ""))
        self.assertEqual((sent["APLY_GRP_NO"], sent["SPACE_RESER_GRP_NM"], sent["APLYT_STTS_FG"]), ("G001", "가상동아리", ""))
        with self.assertRaises(security.InputValidationError):
            fc.facility_book(client=fc.Ssims(ShapeSsims()), **tf.book_args(group_name="아무 이름"))

    def test_no_users_is_missing_like_the_page(self, _now):
        out = fc.facility_book(client=fc.Ssims(ShapeSsims()), include_self=False, **tf.book_args())
        self.assertEqual(out["status"], "needs_input")
        self.assertTrue(any("사용자 정보 목록" in m for m in out["missing"]))

    def test_self_number_comes_from_the_pages_first_row(self, _now):
        page = """
        $(tr).find('input[name="PERS_NO"]').val( '*******' ); // 이미 저장된 데이터는 개인번호 숨김
        $(tr).find('input[name="CHK_NEW"]').val( 'Y' );
        $(tr).find('input[name="PERS_NM"]').val( LANGUAGE_EN_FLAG? 'EN': '본인테스트' );
        $(tr).find('input[name="PERS_NO"]').val( '2099-12345' );
        """
        self.assertEqual(fc._page_private(page)["self_no"], "2099-12345")
        self.assertEqual(fc._page_private("$(tr).find('input[name=\"PERS_NO\"]').val( '*******' );")["self_no"], "")


@mock.patch.object(fc, "_now", return_value=tf.NOW)
class SsimsCancelShape(unittest.TestCase):
    def test_cancel_is_the_mypage_buttons_request(self, _now):
        rows = [{"SPACE_RESER_NO": "R0001", "SPACE_CD": tf.SPACE, "ACCP_ST_FG": "RV16000001", "GV_ST_FG": "RV15000004", "POSB_CNCL_YN": "Y"}]
        fake = tf.FakeSsims(my_rows=rows)
        out = fc.facility_cancel(client=fc.Ssims(fake), reservation_no="R0001", execute=True)
        self.assertEqual(out["status"], "done")
        self.assertFalse(out["verified"])
        sent = _sent(fake, "/resvuser/resv/insertAccp.do")[0]
        self.assertEqual(list(sent.items()), [
            ("SPACE_RESER_NO", "R0001"), ("ACCP_ST_FG", "RV16000005"), ("STORG_GRP_NO", ""), ("GV_ST_FG", "RV15000004"),
            ("REQ", "마이페이지 나의 예약현황 취소버튼"), ("ACTIVENO", "1"), ("VIEWNO", "10"),
            ("INPT_PGM_ID", "adm"), ("MOD_PGM_ID", "adm"),
        ])


VOC_FORM_ORDER = ["COMP_CD", "TRUST_PORTAL_ID", "DONG_CD", "FLR_CD", "ROOM_CD", "FLD_CD", "RESER_DT", "RESER_TM",
                  "RECV_FG_CD", "IO_AGREE_YN", "PI_AGREE_YN", "FILE_ID_USER", "TRUST_PSN_NM", "tel_no1", "tel_no2",
                  "TRUST_PSN_EMAIL", "CAMP_CD", "TRUST_CTNT"]


@mock.patch.object(fc, "_now", return_value=tf.NOW)
class SfimsShape(unittest.TestCase):
    ARGS = dict(campus="11", building="99", floor="FL01", room="101", category="01", content="세면대 물이 안 나옴",
                visit_date="2099-03-03", visit_time="10:00")

    def test_photo_upload_then_serialized_form(self, _now):
        fake = tf.FakeSfims()
        photo = {"name": "leak.png", "content_base64": base64.b64encode(b"\x89PNG....").decode()}
        out = fc.facility_repair_submit(client=fc.Sfims(fake), execute=True, confirmations=["privacy", "absent_entry"], photos=[photo, dict(photo, name="b.png")], **self.ARGS)
        self.assertEqual(out["status"], "done")
        self.assertFalse(out["verified"])
        up = [c for c in fake.calls if c[0] == "/file/upload2.do"][0]
        self.assertEqual((up[1], up[2], up[3]), ({"subdir": "DS", "fileid": ""}, ["leak.png", "b.png"], None))
        body, _ct = fc._multipart(up[1], [("file", n, b"x", "image/png") for n in up[2]], up[3])
        self.assertEqual(body.count(b'name="fileid"'), 1)  # the form's second fileid sits inside an HTML comment
        sent = [c[1] for c in fake.calls if c[0] == "/voc/voc_input.jsp"][0]
        self.assertEqual(list(sent), VOC_FORM_ORDER)
        self.assertEqual((sent["RECV_FG_CD"], sent["IO_AGREE_YN"], sent["PI_AGREE_YN"], sent["FILE_ID_USER"]), ("05", "Y", "Y", "FILE123"))

    def test_phone_must_use_the_pickers_area_codes(self, _now):
        fake = tf.FakeSfims()
        fc.facility_repair_submit(client=fc.Sfims(fake), execute=True, confirmations=["privacy"], phone="031-123-4567", **self.ARGS)
        sent = [c[1] for c in fake.calls if c[0] == "/voc/voc_input.jsp"][0]
        self.assertEqual((sent["tel_no1"], sent["tel_no2"]), ("031", "1234567"))
        out = fc.facility_repair_submit(client=fc.Sfims(tf.FakeSfims()), phone="016-123-4567", **self.ARGS)
        self.assertEqual(out["status"], "needs_input")
        self.assertTrue(any("010·011·02·031" in m for m in out["missing"]))

    def test_content_over_500_bytes_is_asked_to_shorten(self, _now):
        out = fc.facility_repair_submit(client=fc.Sfims(tf.FakeSfims()), **dict(self.ARGS, content="가" * 251))
        self.assertEqual(out["status"], "needs_input")
        self.assertTrue(any("500바이트" in m for m in out["missing"]))
        self.assertEqual(fc._ms949_len("가a"), 3)

    def test_cancel_is_delUserVoc(self, _now):
        fake = tf.FakeSfims()
        out = fc.facility_repair_cancel(client=fc.Sfims(fake), report_id="77", execute=True)
        self.assertEqual(out["status"], "done")
        self.assertFalse(out["verified"])
        sent = [c[1] for c in fake.calls if c[0] == fc.VOC_AJAX][-1]
        self.assertEqual(list(sent.items()), [("job_div", "delUserVoc"), ("recv_seq", "77"), ("user_id", "fakeuser")])


# -- 스포츠진흥원 -----------------------------------------------------------------

def _form(method='method="post"', extra="", precheck=""):
    return f"""<script>var isLogin = true;</script>{precheck}
<form name="ajaxform" action="/facility/reservation" {method}{' data-precheck="checkForm"' if precheck else ''} data-callback="afterSave">
  <input type="hidden" name="mode" value="save">
  <input type="hidden" name="facility_idx" value="901">
  <input type="hidden" name="date" value="2099-03-04">
  <input type="checkbox" name="time_value[]" value="11,12"> 18:00
  <input type="checkbox" name="time_value[]" value="13,14"> 19:00
  <!-- <input type="hidden" name="old_field" value="x"> -->
  <input type="hidden" name="locked" value="1" disabled>
  <select name="purpose"><option value="">선택</option><option value="p1" selected>운동</option></select>
  <select name="side"><option value="a">A</option><option value="b">B</option></select>
  <textarea name="memo">첫 줄
둘째 줄</textarea>
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  <input type="text" name="member_name[]" value=""><input type="text" name="member_hakbun[]" value="">
  {extra}
  <input type="checkbox" name="agree" id="agree" value="y" required><label for="agree">서약서에 동의합니다</label>
  <input type="file" name="attach">
  <button type="submit" name="go" value="1">예약</button>
</form>"""


class ShapeAthletics(ts.FakeAthletics):
    def get_json(self, path, params=None):
        if isinstance(params, list):
            self.calls.append(("get_json", path, params))
            return self.post_result
        return super().get_json(path, params)


MEMBERS = [{"name": f"가짜{i}", "student_id": f"2099-0000{i}"} for i in range(3)]
OK_CONFIRM = ["members", "pledge", "box:agree"]


class SportsFormShape(ts._DataDir):
    def _book(self, html, confirm=OK_CONFIRM, execute=True):
        fake = ShapeAthletics(logged_in=True, form_html=html)
        out = sports.sports_book(901, date="2099-03-04", start="18:00", hours=2, members=MEMBERS, confirm=confirm, execute=execute, client=fake)
        return fake, out

    def test_parse_forms_reads_fields_as_the_page_holds_them(self):
        f = sports.parse_forms(_form())[0]
        by = {x["name"]: x for x in f["fields"]}
        self.assertNotIn("old_field", by)
        self.assertTrue(by["locked"]["disabled"])
        self.assertEqual((by["purpose"]["value"], by["side"]["value"]), ("p1", "a"))
        self.assertEqual(by["memo"]["value"], "첫 줄\n둘째 줄")
        self.assertEqual((f["method_attr"], f["callback"]), ("post", "afterSave"))

    def test_post_is_jquery_serialize_without_ajax_flag(self):
        fake, out = self._book(_form())
        self.assertEqual(out["status"], "sent", out)
        post = [c for c in fake.calls if c[0] == "post"][-1]
        self.assertEqual(post[2], [
            ("mode", "save"), ("facility_idx", "901"), ("date", "2099-03-04"),
            ("time_value[]", "11,12"), ("time_value[]", "13,14"),
            ("purpose", "p1"), ("side", "a"), ("memo", "첫 줄\r\n둘째 줄"),
            ("member_name[]", "가짜0"), ("member_hakbun[]", "2099-00000"),
            ("member_name[]", "가짜1"), ("member_hakbun[]", "2099-00001"),
            ("member_name[]", "가짜2"), ("member_hakbun[]", "2099-00002"),
            ("agree", "y"),
        ])
        self.assertEqual(out["request"]["method"], "POST")

    def test_get_form_adds_ajax_only_for_exact_GET(self):
        fake, out = self._book(_form('method="GET"'))
        get = [c for c in fake.calls if c[0] == "get_json" and isinstance(c[2], list)][-1]
        self.assertEqual(get[2][-1], ("ajax", "y"))
        self.assertFalse([c for c in fake.calls if c[0] == "post"])
        fake, out = self._book(_form('method="get"'))
        get = [c for c in fake.calls if c[0] == "get_json" and isinstance(c[2], list)][-1]
        self.assertNotIn(("ajax", "y"), get[2])

    def test_required_field_left_empty_is_stopped_like_formcheck(self):
        fake, out = self._book(_form(extra='<input type="text" name="team" title="팀 이름" required>'))
        self.assertEqual(out["status"], "form_check_failed")
        self.assertIn("팀 이름", out["message"])
        self.assertFalse([c for c in fake.calls if c[0] == "post"])
        fake, out = self._book(_form(extra='<input type="text" name="mail" value="nobody" email>'))
        self.assertEqual(out["status"], "form_check_failed")

    def test_precheck_that_changes_fields_is_not_guessed(self):
        script = "<script>function checkForm(){ $('input[name=mode]').val('save2'); return true; }</script>"
        fake, out = self._book(_form(precheck=script))
        self.assertEqual(out["status"], "precheck_unknown")
        self.assertFalse([c for c in fake.calls if c[0] == "post"])
        script = "<script>function checkForm(){ if(!$('#agree').is(':checked')){ alert('서약에 동의해 주세요.'); return false; } return true; }</script>"
        fake, out = self._book(_form(precheck=script))
        self.assertEqual(out["status"], "sent", out)
        self.assertIn("checkForm", out["precheck_note"])

    def test_preview_shows_the_request_and_sends_nothing(self):
        fake, out = self._book(_form(), execute=False)
        self.assertEqual(out["status"], "preview")
        self.assertFalse(out["verified"])
        self.assertIn("note", out)
        self.assertEqual(out["request"]["path"], "/facility/reservation")
        self.assertNotIn("attach", out["request"]["fields"])
        self.assertNotIn("go", out["request"]["fields"])
        self.assertFalse([c for c in fake.calls if c[0] == "post"])

    def test_encode_keeps_pair_order(self):
        self.assertEqual(sports._encode([("b", "1"), ("a", "가 나"), ("b", "2")]), "b=1&a=%EA%B0%80+%EB%82%98&b=2")


if __name__ == "__main__":
    unittest.main()
