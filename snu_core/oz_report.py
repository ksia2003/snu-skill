"""
mySNU OZ Report documents as PDF (`snu_core.oz_report`).

SHINE prints documents such as the tuition bill through the OZ Report HTML5 viewer: the page posts
the report name and parameters to `/com/ozReportViewer.action`, the viewer renders the report, and
its "save" button first records the student's save reason (`saveOzCaryot.action`, required by the
school) and then posts the rendered document to the school's report server, which answers with the
PDF. This module drives that viewer in the login browser exactly that way, takes the export request
the viewer builds instead of letting it open a download frame, and sends it itself.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

from . import auth, mysnu, paths, security, sso

VIEWER_PATH = "/com/ozReportViewer.action"
EXPORT_URL = "https://report.snu.ac.kr/ozReport/server?requestServerExport"
_EXPORT_HOST = "report.snu.ac.kr"
MAX_PDF_BYTES = 30 * 1024 * 1024
DEFAULT_REASON = "본인 보관용"

# The viewer's own export posts a form into a hidden frame; keep its fields instead.
_HOOK_JS = r"""(function(){
  window.__snuOzForm = null;
  window.__snuAlerts = [];
  window.alert = function(m){ window.__snuAlerts.push(String(m)); };
  var orig = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function(){
    if (String(this.action).indexOf('requestServerExport') >= 0) {
      var o = {action: String(this.action), fields: {}};
      new FormData(this).forEach(function(v, k){ o.fields[k] = String(v); });
      window.__snuOzForm = o;
      return;
    }
    return orig.apply(this, arguments);
  };
  return (typeof OZViewer === 'object' && typeof execute === 'function') ? 'ready' : 'no-viewer';
})()"""

_PAGES_JS = "(function(){try{return Number(OZViewer.GetInformation('TOTAL_PAGE'))||0}catch(e){return 0}})()"

# The viewer asks "Save as type: PDF" before exporting; confirm it as a student would.
_POLL_JS = r"""(function(){
  if (window.__snuOzForm) return 'form';
  if ((window.__snuAlerts || []).length) return 'alert';
  if (window.__snuOkClicked) return 'wait';
  // only the viewer's "Save as type: PDF" dialog, and only once
  var ok = Array.prototype.filter.call(document.querySelectorAll('button'), function(b){
    if ((b.innerText || '').trim() !== 'OK' || !b.offsetParent) return false;
    for (var n = b.parentElement, i = 0; n && i < 8; n = n.parentElement, i++) {
      var t = n.innerText || '';
      if (t.indexOf('Save as type') >= 0 && t.indexOf('PDF') >= 0) return true;
    }
    return false;
  });
  if (ok.length === 1) { window.__snuOkClicked = true; ok[0].click(); return 'confirmed'; }
  return 'wait';
})()"""


def _post_form_js(fields: dict[str, str], user_placeholder: str) -> str:
    """Post the viewer form from the SHINE page, filling the student number from the page itself."""
    return (
        "(function(d, ph){"
        "var W=[window].concat(Array.prototype.map.call(document.querySelectorAll('iframe'),function(f){return f.contentWindow;}))"
        ".filter(function(w){try{return w.SnuUserController&&w.SnuUserController.snuUserInfo&&w.SnuUserController.snuUserInfo.userNo}catch(e){return false}})[0];"
        "if(!W) return 'no-user';"
        "var u=W.SnuUserController.snuUserInfo.userNo;"
        "var f=document.createElement('form');f.method='post';f.action=%s;"
        "Object.keys(d).forEach(function(k){var i=document.createElement('input');i.type='hidden';i.name=k;"
        "i.value=String(d[k]).split(ph).join(u);f.appendChild(i);});"
        "document.body.appendChild(f);f.submit();return 'posted';"
        "})(%s, %s)"
    ) % (json.dumps(VIEWER_PATH), json.dumps(fields), json.dumps(user_placeholder))


def _send_export(form: dict[str, Any], *, opener: Any = None) -> bytes:
    if not isinstance(form, dict) or form.get("action") != EXPORT_URL or not isinstance(form.get("fields"), dict):
        raise RuntimeError("OZ 뷰어가 예상과 다른 곳으로 내보내려 해서 멈췄어.")
    body = urllib.parse.urlencode({str(k): str(v) for k, v in form["fields"].items()}).encode("utf-8")
    op = opener or security.build_safe_opener(require_https=True, allowed_hosts=frozenset({_EXPORT_HOST}))
    req = urllib.request.Request(
        EXPORT_URL, data=body, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": mysnu.SHINE_ORIGIN + "/",
                 "User-Agent": "Mozilla/5.0 (snu-skill)"},
    )
    with op.open(req, timeout=90) as resp:
        raw = resp.read(MAX_PDF_BYTES + 1)
    if len(raw) > MAX_PDF_BYTES:
        raise RuntimeError("학교 보고서 서버의 PDF가 너무 커서 받지 않았어.")
    if not raw.startswith(b"%PDF"):
        raise RuntimeError("학교 보고서 서버가 PDF 대신 다른 응답을 줬어.")
    if b"%%EOF" not in raw[-2048:]:
        raise RuntimeError("학교 보고서 서버의 PDF가 중간에 끊겼어. 다시 해 줘.")
    return raw


def export_pdf(
    report_file: str,
    odi_name: str,
    params: dict[str, str],
    *,
    reason: str = DEFAULT_REASON,
    user_placeholder: str = "__SNU_USER_NO__",
    browser_factory: Callable[[], Any] | None = None,
    opener: Any = None,
    wait_sec: float = 45.0,
) -> tuple[bytes, int]:
    """Render one SHINE OZ report and return (PDF bytes, page count).

    `params` are the report's arguments; any value containing `user_placeholder` gets the signed-in
    student's number from the SHINE page, so it never passes through this process. `reason` is the
    save reason the school records before the save, as its viewer requires.
    """
    from .adapters.browser import get_browser_adapter

    reason = " ".join(str(reason or "").split())[:100] or DEFAULT_REASON
    # The SHINE session comes from the SSO module (no browser login); the browser only shows the
    # school's report viewer with it.
    shine = mysnu.ShineClient()._shine_cookies()
    fields = {
        "strReportFile": report_file, "strReportTitle": "reportPop", "odiName": odi_name, "strApplyFormat": "pdf",
        "strReportParamList": ";".join(f"{k}:{v}" for k, v in params.items()), "options": "{}",
    }
    with paths.browser_operation_lock():
        browser = (browser_factory or (lambda: get_browser_adapter(headless=True, keep_alive=False, tab_role="ephemeral")))()
        try:
            with paths.private_temp_json({"cookies": shine, "origins": []}) as state_fp:
                if not browser.load_state(state_fp):
                    raise auth.BrowserUnavailableError("마이스누 세션을 브라우저에 넣지 못했어. 잠시 뒤 다시 해 줘.")
            wait = getattr(browser, "wait", time.sleep)
            browser.open_url(mysnu.SHINE_ENTRY_URL, wait_sec=4.0)
            if (urllib.parse.urlsplit(browser.get_url() or "").hostname or "").lower() != "shine.snu.ac.kr":
                sso.lost(sso.SHINE.name, "고지서 화면이 학사정보로 열리지 않았어")
            if browser.eval_js(_post_form_js(fields, user_placeholder), mutating=True) != "posted":
                raise RuntimeError("마이스누 화면에서 학생 정보를 찾지 못해 고지서를 열지 못했어.")
            deadline = time.monotonic() + wait_sec
            pages = 0
            while time.monotonic() < deadline:
                wait(1.5)
                pages = int(browser.eval_js(_PAGES_JS) or 0)
                if pages > 0:
                    break
            if pages <= 0:
                raise RuntimeError("OZ 뷰어가 문서를 그리지 못했어 (빈 문서이거나 학교 서버가 느려).")
            if browser.eval_js(_HOOK_JS, mutating=True) != "ready":
                raise RuntimeError("OZ 뷰어의 저장 기능을 찾지 못했어. 학교 화면이 바뀌었을 수 있어.")
            # the page's own save: records the reason with the school, then exports
            browser.eval_js("execute('save', %s)" % json.dumps(reason), mutating=True)
            form = None
            deadline = time.monotonic() + wait_sec
            while time.monotonic() < deadline:
                wait(1.0)
                state = browser.eval_js(_POLL_JS, mutating=True)
                if state == "form":
                    form = json.loads(browser.eval_js("JSON.stringify(window.__snuOzForm)") or "null")
                    break
                if state == "alert":
                    # the viewer's message can name the student, so it is not passed on
                    raise RuntimeError("학교 뷰어가 경고를 띄우고 저장을 막았어. 마이스누 화면에서 확인해 줘.")
            if form is None:
                raise RuntimeError("OZ 뷰어가 PDF 내보내기를 시작하지 않았어. 잠시 뒤에 다시 해 줘.")
        finally:
            browser.close()
    return _send_export(form, opener=opener), pages
