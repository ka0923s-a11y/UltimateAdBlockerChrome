#!/usr/bin/env python3
"""End-to-end Chrome validation on a local Ubuntu machine.

This intentionally uses a headful temporary Chrome profile: Chrome's headless
mode does not reliably load unpacked MV3 extensions. No GitHub Actions are used.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from functools import partial
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import websocket
except ImportError:  # pragma: no cover - environment guidance
    print("python3-websocket (websocket-client) is required", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[1]
CHROME_CANDIDATES = [
    os.environ.get("CHROME_BIN", ""),
    "/opt/.devin/chrome/chrome/linux-156.0.8078.47/chrome-linux64/chrome",
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
    shutil.which("chromium-browser") or "",
]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Recorder(SimpleHTTPRequestHandler):
    requests: list[str] = []
    details: list[dict] = []

    def send_response(self, code, message=None):
        path = (getattr(self, "path", "") or "").split("?", 1)[0]
        if path == "/redirect-source":
            code = 302
        super().send_response(code, message)

    def version_string(self):
        # The real upstream rule blocks first-party delivery scripts whose
        # Server header matches openresty/*. Emit that fingerprint only for
        # the block probe; the control probes keep the default Python banner.
        if "nonce=101" in (getattr(self, "path", "") or ""):
            return "openresty/1.21.0"
        return super().version_string()

    def guess_type(self, path):
        if re.search(r"/(hblock|hallow|hwrong)/\d+$", str(path)):
            return "text/javascript"
        return super().guess_type(path)

    def end_headers(self):
        path = (getattr(self, "path", "") or "").split("?", 1)[0]
        if path in {"/cookie-set", "/cookie-probe"}:
            self.send_header("set-cookie", "uabc_cookie_header=1; path=/")
            self.send_header("attribution-reporting-register-source", "{}")
            self.send_header("observe-browsing-topics", "?1")
        if path == "/redirect-source":
            self.send_header("location", "/landed")
        headers = getattr(self, "headers", None)
        Recorder.details.append({
            "path": path,
            "cookie": headers.get("Cookie") if headers else None,
            "userAgent": headers.get("User-Agent") if headers else None,
            "referer": headers.get("Referer") if headers else None,
        })
        super().end_headers()

    def log_message(self, fmt, *args):
        line = fmt % args
        if line.startswith("GET "):
            Recorder.requests.append(line.split(" ", 2)[1])
        else:
            Recorder.requests.append(line)


def write_test_pages(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "cosmetic.html").write_text("""<!doctype html><meta charset=utf-8><title>cosmetic</title>
<div class=adv-text id=adv>ad</div><div id=onetrust-consent-sdk>consent</div><script>const overlay=document.createElement('div');overlay.id='fixed-overlay-test';overlay.setAttribute('style','position: fixed; inset: 0px; z-index: 2147483647; pointer-events: auto;');document.documentElement.appendChild(overlay)</script>
<script>window.resourceResults=[];function probe(t,s){const e=document.createElement(t);e.src=s;e.onload=()=>resourceResults.push([s,'load']);e.onerror=()=>resourceResults.push([s,'error']);document.body.appendChild(e)}probe('script','http://doubleclick.net:'+location.port+'/test.js');probe('img','https://medialhot.shop/test.gif');probe('script','/_static/delivery.js?nonce=101');probe('script','/_static/delivery.js?nonce=102');probe('script','/_static/delivery.js?nonce=103')</script>
""")
    (directory / "surrogate.html").write_text("""<!doctype html><meta charset=utf-8><title>surrogate</title>
<script src="https://www.googlesyndication.com/pagead/js/adsbygoogle.js"></script>
<script src="https://imasdk.googleapis.com/js/sdkloader/ima3.js"></script>
<script src="https://www.google-analytics.com/analytics.js"></script>
""")
    (directory / "allowprobe.html").write_text("""<!doctype html><meta charset=utf-8><title>allowprobe</title>
<script>window.resourceResults=[];const e=document.createElement('script');e.src='http://doubleclick.net:'+location.port+'/test.js';e.onload=()=>resourceResults.push([e.src,'load']);e.onerror=()=>resourceResults.push([e.src,'error']);document.documentElement.appendChild(e)</script>
""")
    (directory / "test.js").write_text("window.allowProbeServed=true;\n")
    (directory / "_static").mkdir(exist_ok=True)
    (directory / "_static" / "delivery.js").write_text("window.deliveryLoaded=true;\n")
    (directory / "csp.html").write_text("""<!doctype html><meta charset=utf-8><title>csp</title><script>window.cspResults=[];const e=document.createElement('script');e.src='http://localtest.me:'+location.port+'/test.js';e.onload=()=>cspResults.push('load');e.onerror=()=>cspResults.push('error');document.documentElement.appendChild(e)</script>""")
    (directory / "cookieprobe.html").write_text("""<!doctype html><meta charset=utf-8><title>cookieprobe</title><script>window.cookieProbeDone=false;const first=document.createElement('img');first.src='/cookie-set';first.onload=first.onerror=()=>setTimeout(()=>{const second=document.createElement('img');second.src='/cookie-probe';second.onload=second.onerror=()=>window.cookieProbeDone=true;document.documentElement.appendChild(second)},120);document.documentElement.appendChild(first)</script>""")
    (directory / "redirect-source").write_text("redirect")
    (directory / "landed").write_text("landed")
    (directory / "strip.html").write_text("<!doctype html><title>strip</title>ok")
    (directory / "video.html").write_text("""<!doctype html><meta charset=utf-8><title>video</title>
<video id=v controls muted src="/noop.mp4"></video><script>
function openAdThenPlay(){const w=window.open('https://doubleclick.net/pop','_blank');window.popupResult={null:w===null,href:w&&String(w.location&&w.location.href)};document.getElementById('v').play().then(()=>window.playState='playing',e=>window.playState=String(e))}
</script>
""")
    shutil.copy2(ROOT / "resources" / "noop-1s.mp4", directory / "noop.mp4")


class Cdp:
    def __init__(self, url: str):
        self.ws = websocket.create_connection(url, suppress_origin=True, timeout=20)
        self.next_id = 0
        self.events: list[dict] = []

    def cmd(self, method: str, params: dict | None = None):
        self.next_id += 1
        ident = self.next_id
        self.ws.send(json.dumps({"id": ident, "method": method, "params": params or {}}))
        while True:
            reply = json.loads(self.ws.recv())
            if reply.get("id") == ident:
                return reply
            if reply.get("method"):
                self.events.append(reply)

    def eval(self, expression: str):
        reply = self.cmd("Runtime.evaluate", {"expression": expression, "awaitPromise": True, "returnByValue": True})
        result = reply.get("result", {})
        if result.get("exceptionDetails"):
            return {"__error__": result["exceptionDetails"]}
        return result.get("result", {}).get("value")

    def close(self):
        self.ws.close()


def wait_targets(port: int, timeout=20) -> list[dict]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            return json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=1))
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("Chrome DevTools endpoint did not start")


def main() -> int:
    chrome = next((path for path in CHROME_CANDIDATES if path and Path(path).exists()), None)
    if not chrome:
        print("Chrome binary not found", file=sys.stderr)
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="uabc-browser-validate-"))
    profile = tmp / "profile"
    pages = tmp / "pages"
    write_test_pages(pages)
    Recorder.requests = []
    Recorder.details = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), partial(Recorder, directory=str(pages)))
    server_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    debug_port = free_port()
    env = os.environ.copy()
    env.setdefault("DISPLAY", ":0")
    started = time.time()
    process = subprocess.Popen([
        chrome,
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={debug_port}",
        "--no-first-run",
        "--host-resolver-rules=MAP doubleclick.net 127.0.0.1,MAP medialhot.shop 127.0.0.1,MAP abcdefghijk.com 127.0.0.1,MAP adblockbench.com 127.0.0.1,MAP uid.mavencoalition.io 127.0.0.1,MAP gestyy.com 127.0.0.1,MAP socialxup.com 127.0.0.1",
        f"--load-extension={ROOT}",
        "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
    results: dict[str, object] = {}
    failures: list[str] = []
    try:
        targets = wait_targets(debug_port)
        results["startupSeconds"] = round(time.time() - started, 2)
        service_worker = None
        worker = None
        deadline = time.time() + 8
        while time.time() < deadline and worker is None:
            candidates = [
                t for t in wait_targets(debug_port, 1)
                if t.get("type") == "service_worker" and t.get("url", "").startswith("chrome-extension://")
            ]
            for candidate in candidates:
                probe = Cdp(candidate["webSocketDebuggerUrl"])
                name = probe.eval("chrome.runtime.getManifest().name")
                if name == "UltimateBlocker Chrome":
                    service_worker = candidate
                    worker = probe
                    break
                probe.close()
            if worker is None:
                time.sleep(0.2)
        if not service_worker or worker is None:
            failures.append("extension service worker did not start")
        else:
            time.sleep(1)
            results["enabledRulesets"] = worker.eval("chrome.declarativeNetRequest.getEnabledRulesets().then(x=>x.length)")
            results["availableStaticRuleCount"] = worker.eval("chrome.declarativeNetRequest.getAvailableStaticRuleCount()")
            # Registration is asynchronous service-worker startup work; poll so a
            # slow worker does not masquerade as a missing-registration failure.
            for _ in range(20):
                registered = worker.eval("chrome.scripting.getRegisteredContentScripts().then(x=>x.map(y=>y.id))")
                if isinstance(registered, list) and len(registered) >= 4:
                    break
                time.sleep(0.5)
            results["registeredContentScripts"] = registered
            results["registrationError"] = worker.eval("globalThis.videoShieldRegistrationError || (typeof videoShieldRegistrationError !== 'undefined' ? videoShieldRegistrationError : '')")
            worker.eval("loadAdvancedData().then(()=>true).catch(()=>false)")
            cookie_rule_count = 0
            for _ in range(24):
                value = worker.eval("cookieBlockRules.entries.length")
                if isinstance(value, int):
                    cookie_rule_count = value
                    if value:
                        break
                time.sleep(0.5)
            results["cookieRuleCount"] = cookie_rule_count
            cookie_url = f"http://localtest.me:{server_port}/"
            results["cookieJarCleanup"] = worker.eval("chrome.cookies.set({url:" + json.dumps(cookie_url) + ",name:'__obref',value:'x',path:'/'}).then(()=>new Promise(r=>setTimeout(r,700))).then(()=>chrome.cookies.get({url:" + json.dumps(cookie_url) + ",name:'__obref'})).then(c=>c===null).catch(e=>String(e))")
            results["allowlistWrite"] = worker.eval("chromeSetSite('localtest.me',true).then(r=>r.off===true).catch(e=>String(e))")
            results["allowlistSessionRules"] = worker.eval("chrome.declarativeNetRequest.getSessionRules().then(x=>x.length)")
        manifest_rulesets = len(json.loads((ROOT / "manifest.json").read_text())["declarative_net_request"]["rule_resources"])
        if results.get("enabledRulesets") != manifest_rulesets:
            failures.append("not all manifest static rulesets are enabled")
        if not isinstance(results.get("availableStaticRuleCount"), int):
            failures.append("static DNR quota unavailable")
        if len(results.get("registeredContentScripts") or []) < 4:
            failures.append("early MAIN/procedural content scripts missing")
        if not results.get("cookieRuleCount"):
            failures.append("cookie rules missing")
        if results.get("cookieJarCleanup") is not True:
            failures.append("cookie jar cleanup failed")

        page_target = next(t for t in wait_targets(debug_port, 2) if t.get("type") == "page")
        page = Cdp(page_target["webSocketDebuggerUrl"])
        base = f"http://localtest.me:{server_port}"

        page.cmd("Page.enable")
        page.cmd("Network.enable")
        if worker is not None:
            time.sleep(1)
            page.cmd("Page.navigate", {"url": f"{base}/allowprobe.html"})
            time.sleep(4)
            results["allowlistProbe"] = page.eval("window.resourceResults")
            results["allowlistShieldActive"] = page.eval("window.ultimateBlockerVideoShield===true")
            worker.eval("chromeSetSite('localtest.me',false).catch(()=>false)")
            worker.close()
            worker = None
            probe_results = results["allowlistProbe"] if isinstance(results.get("allowlistProbe"), list) else []
            if not any(item and len(item) > 1 and item[1] == "load" for item in probe_results):
                failures.append("allowlisted site did not bypass network blocking")
            if results.get("allowlistShieldActive") is not False:
                failures.append("allowlisted site still ran early defenses")
            time.sleep(1)
        page.cmd("Page.navigate", {"url": f"{base}/strip.html?fbclid=abc&utm_source=x&utm_medium=y&keep=1"})
        time.sleep(2)
        strip_hits = [url for url in Recorder.requests if "/strip.html" in url]
        results["stripRequest"] = strip_hits[-1] if strip_hits else None
        if not strip_hits or "fbclid" in strip_hits[-1] or "utm_source" in strip_hits[-1] or "utm_medium" in strip_hits[-1] or "keep=1" not in strip_hits[-1]:
            failures.append("removeparam top-level stripping failed")

        page.cmd("Page.navigate", {"url": f"{base}/cosmetic.html"})
        time.sleep(5)
        results["cosmetic"] = page.eval("({shield:window.ultimateBlockerVideoShield===true,adv:getComputedStyle(document.querySelector('#adv')).display,consent:getComputedStyle(document.querySelector('#onetrust-consent-sdk')).display,overlayGone:!document.querySelector('#fixed-overlay-test'),popMarker:sessionStorage.getItem('_x_popped'),openNative:String(window.open).includes('[native code]'),cookie:(()=>{document.cookie='__obref=1;path=/';document.cookie='uabc_keep=1;path=/';const getter=document.__lookupGetter__('cookie');return {blocked:!document.cookie.includes('__obref=1'),control:document.cookie.includes('uabc_keep=1'),native:String(getter).includes('[native code]')}})(),resources:window.resourceResults})")
        cosmetic = results["cosmetic"] if isinstance(results.get("cosmetic"), dict) else {}
        if cosmetic.get("shield") is not True:
            failures.append("video shield missing")
        if cosmetic.get("adv") != "none" or cosmetic.get("consent") != "none":
            failures.append("cosmetic hiding failed")
        if cosmetic.get("overlayGone") is not True:
            failures.append("early procedural removal failed")
        if cosmetic.get("popMarker") != "{}":
            failures.append("early scriptlet storage rule failed")
        if cosmetic.get("openNative") is not True:
            failures.append("native hook disguise missing")
        cookie = cosmetic.get("cookie") if isinstance(cosmetic.get("cookie"), dict) else {}
        if cookie.get("blocked") is not True or cookie.get("control") is not True:
            failures.append("document cookie blocking failed")
        if cookie.get("native") is not True:
            failures.append("cookie hook disguise missing")
        resource_entries = cosmetic.get("resources") if isinstance(cosmetic.get("resources"), list) else []
        def resource_status(fragment):
            for item in resource_entries:
                if isinstance(item, list) and len(item) > 1 and fragment in str(item[0]):
                    return item[1]
            return None
        results["responseHeaderProbes"] = {
            "block": resource_status("nonce=101"),
            "allow": resource_status("nonce=102"),
            "wrongValue": resource_status("nonce=103"),
        }
        if results["responseHeaderProbes"]["block"] != "error":
            failures.append("response-header dependent blocking failed")
        if results["responseHeaderProbes"]["allow"] != "load" or results["responseHeaderProbes"]["wrongValue"] != "load":
            failures.append("response-header rule overblocked missing/wrong values")

        def document_response_headers(fragment):
            page.eval("1")
            for event in reversed(page.events):
                if event.get("method") != "Network.responseReceived":
                    continue
                response = event.get("params", {}).get("response", {})
                if fragment in response.get("url", ""):
                    return {str(key).lower(): value for key, value in response.get("headers", {}).items()}
            return {}

        strip_headers = document_response_headers("/strip.html")
        results["permissionsPolicyHeader"] = strip_headers.get("permissions-policy", "")
        for directive in ["browsing-topics=()", "join-ad-interest-group=()", "attribution-reporting=()"]:
            if directive not in results["permissionsPolicyHeader"]:
                failures.append("network-level Permissions-Policy injection missing")
                break

        page.cmd("Page.navigate", {"url": f"http://adblockbench.com:{server_port}/csp.html"})
        time.sleep(3)
        results["cspProbe"] = page.eval("window.cspResults")
        csp_headers = document_response_headers("/csp.html")
        results["cspHeader"] = csp_headers.get("content-security-policy", "")
        if "script-src 'self'" not in results["cspHeader"]:
            failures.append("network-level CSP injection missing")
        if not (isinstance(results.get("cspProbe"), list) and "error" in results["cspProbe"]):
            failures.append("injected CSP did not block cross-origin script")

        page.cmd("Page.navigate", {"url": f"http://uid.mavencoalition.io:{server_port}/cookieprobe.html"})
        time.sleep(3)
        results["cookieHeaderProbeDone"] = page.eval("window.cookieProbeDone")
        cookie_headers = document_response_headers("/cookie-set")
        results["cookieSetHeaderRemoved"] = "set-cookie" not in cookie_headers
        results["privacyHeadersRemoved"] = "attribution-reporting-register-source" not in cookie_headers and "observe-browsing-topics" not in cookie_headers
        cookie_details = [item for item in Recorder.details if item.get("path") == "/cookie-probe"]
        results["cookieHeaderProbe"] = cookie_details[-1] if cookie_details else None
        if results["cookieSetHeaderRemoved"] is not True:
            failures.append("network-level Set-Cookie removal failed")
        if results["privacyHeadersRemoved"] is not True:
            failures.append("network-level privacy header removal failed")
        if not cookie_details or cookie_details[-1].get("cookie"):
            failures.append("network-level Cookie request removal failed")

        page.cmd("Page.navigate", {"url": f"http://gestyy.com:{server_port}/uatest"})
        time.sleep(2)
        ua_details = [item for item in Recorder.details if item.get("path") == "/uatest"]
        results["userAgentRemoval"] = ua_details[-1] if ua_details else None
        if not ua_details or ua_details[-1].get("userAgent"):
            failures.append("network-level User-Agent removal failed")

        page.cmd("Page.navigate", {"url": f"http://socialxup.com:{server_port}/redirect-source"})
        time.sleep(2)
        redirect_headers = document_response_headers("/redirect-source")
        results["locationHeaderRemoved"] = "location" not in redirect_headers
        results["redirectFollowed"] = any(item.get("path") == "/landed" for item in Recorder.details)
        if results["locationHeaderRemoved"] is not True or results["redirectFollowed"] is True:
            failures.append("network-level Location removal failed")

        page.cmd("Page.navigate", {"url": f"{base}/surrogate.html"})
        time.sleep(5)
        results["surrogates"] = page.eval("({ima:!!(window.google&&window.google.ima),adsbygoogle:typeof window.adsbygoogle,ga:typeof window.ga||typeof window.gtag})")
        surrogates = results["surrogates"] if isinstance(results.get("surrogates"), dict) else {}
        if surrogates.get("ima") is not True:
            failures.append("IMA surrogate missing")
        if surrogates.get("adsbygoogle") in (None, "undefined"):
            failures.append("AdSense surrogate missing")

        page.cmd("Page.navigate", {"url": f"{base}/video.html"})
        time.sleep(2)
        page.eval("openAdThenPlay()")
        time.sleep(3)
        results["videoPopup"] = page.eval("({popup:window.popupResult,playState:window.playState,paused:document.getElementById('v').paused,time:document.getElementById('v').currentTime})")
        video = results["videoPopup"] if isinstance(results.get("videoPopup"), dict) else {}
        popup = video.get("popup") or {}
        if popup.get("null") is not False:
            failures.append("popup decoy missing")
        if video.get("paused") is not False and not (video.get("time") or 0) > 0:
            failures.append("video did not play after blocked popup")
        page.close()
    finally:
        try:
            os.killpg(process.pid, 15)
        except Exception:
            pass
        time.sleep(0.5)
        try:
            os.killpg(process.pid, 9)
        except Exception:
            pass
        httpd.shutdown()
    results["ok"] = not failures
    results["failures"] = failures
    print(json.dumps(results, indent=2, sort_keys=True))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
