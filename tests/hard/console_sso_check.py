#!/usr/bin/env python3
"""Single sign-on in the real console page, with a real Dex and real Chrome.

Usage: console_sso_check.py CONTROLLER_URL [SCREENSHOT_DIR]
Start Dex with dev/dex/config.yaml and `pacp serve -oidc-issuer ...` first (see scripts/live-oidc.sh).
"""
import re
import sys

from playwright.sync_api import sync_playwright

url = sys.argv[1]
passed = failed = 0


def check(what, ok, got=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print(("PASS  " if ok else "FAIL  ") + what + ("" if ok else f"  (got {got!r})"))


with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    errors = []

    def sign_in(email):
        p = b.new_context(ignore_https_errors=True).new_page()
        p.set_default_timeout(10000)
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.goto(url)
        p.click("#sso")
        p.fill("input[name=login]", email)
        p.fill("input[name=password]", "password")
        p.click("button[type=submit]")
        p.wait_for_url(re.compile(re.escape(url)))
        return p

    a = sign_in("dana.admin@example.com")
    a.wait_for_selector("#tiles .tile")
    check("admin is signed in through SSO", "Dana Okafor" in a.inner_text("body"))
    check("the session cookie is hidden from page scripts", a.evaluate("document.cookie") == "", a.evaluate("document.cookie"))
    check("no token is kept in the browser", a.evaluate("localStorage.getItem('pacp.tok')") is None)
    a.click(".node[data-device=sam-phone]")
    a.check("#dlg input[value=scada-hmi]", force=True)
    a.fill("#dlg input[name=reason]", "SSO check")
    a.click("#dlgOK")
    a.wait_for_selector("#dlg", state="hidden")
    row = a.locator("#list .row", has_text="sam-phone").first  # a second run finds the first run's row too
    row.wait_for()
    check("admin gives access with the session (CSRF value accepted)", "scada-hmi" in row.inner_text(), row.inner_text())
    a.click("[data-act=signout]")
    a.wait_for_selector("#sso")
    a.reload()
    a.wait_for_selector("#sso")
    check("after sign-out a reload stays signed out", not a.is_visible("#tiles"))

    e = sign_in("sam.engineer@example.com")
    e.wait_for_selector("#tiles .tile")
    check("engineer gets the engineer view", "Ask for access" in e.inner_text("#newAccess"), e.inner_text("#newAccess"))
    check("engineer has no Activity page or Revoke button", e.locator("#nav a[href='#/activity']:visible, [data-act=revoke]").count() == 0)

    c = sign_in("contractor@example.com")
    c.wait_for_timeout(500)
    check("a person in no group is refused", not c.is_visible("#tiles"), c.inner_text("body")[:200])
    check("the refusal is a readable page with the reason", "in no group allowed to sign in" in c.inner_text(".alert") and c.locator("a[href='/']").count() == 1, c.inner_text("body")[:300])
    if len(sys.argv) > 2:
        c.screenshot(path=sys.argv[2] + "/refused.png")
    check("no script errors", not errors, errors)
    b.close()
print(f"\nConsole SSO checks: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
