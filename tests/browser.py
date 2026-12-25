"""Uses the portal like a person would, in a real browser at phone size."""
import base64, hashlib, hmac, struct, sys, time, uuid
from playwright.sync_api import sync_playwright
U, out = "http://localhost:8099", sys.argv[1]; e = uuid.uuid4().hex[:6] + "@ex.com"
with sync_playwright() as p:
    b = p.chromium.launch(); c = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2); g = c.new_page(); errs = []
    g.on("console", lambda m: errs.append(m.text) if m.type == "error" else None); g.on("dialog", lambda d: (errs.append("SCRIPT RAN"), d.dismiss()))
    g.goto(U); assert g.url.endswith("/login"); g.screenshot(path=out + "/1.png")
    g.click("text=Make an account"); g.fill("[name=email]", e); g.fill("[name=password]", "correct horse 42"); g.fill("[name=name]", "Asha"); g.click("text=Sign up")
    assert g.url.endswith("/login"), g.url
    g.fill("[name=email]", e); g.fill("[name=password]", "correct horse 42"); g.click("button:has-text('Log in')"); assert g.url == U + "/", g.url
    g.click("text=Teams"); g.fill("[name=name]", "Asha Studio"); g.click("text=Create team"); assert "Asha Studio" in g.inner_text("main")
    g.click("nav >> text=Invoices")
    for t, q, a in (("Website design", "2", "12500.50"), ("<script>alert(1)</script>", "1", "900")):
        g.fill("[name=title]", t); g.fill("[name=quantity]", q); g.fill("[name=price]", a); g.click("text=Create invoice")
    assert "25,001.00" in g.inner_text("main"), g.inner_text("main"); g.screenshot(path=out + "/2.png", full_page=True)
    g.click("text=Website design"); g.select_option("[name=status]", "sent"); g.fill("[name=title]", "Website redesign"); g.click("text=Save changes")
    assert "Website redesign" in g.inner_text("h1") and "Status: Sent" in g.inner_text("main"); g.screenshot(path=out + "/3.png", full_page=True)
    g.goto(U); g.click("text=alert(1)"); g.click("text=Delete invoice"); assert "alert(1)" not in g.inner_text("main") and g.url == U + "/"
    g.fill("[name=title]", "Keep me"); g.evaluate("document.querySelector('form[action*=\"_form\"] [name=quantity]').removeAttribute('max')"); g.fill("[name=quantity]", "5000"); g.fill("[name=price]", "9.99"); g.click("text=Create invoice")
    assert "must be between" in g.inner_text(".note") and g.input_value("[name=title]") == "Keep me"; g.screenshot(path=out + "/4.png")
    g.reload(); assert g.locator(".note").count() == 0
    g.click("text=Account"); g.click("text=Set up"); sec = g.inner_text("main").split("Type this in the app: ")[1].split()[0]; assert g.locator("svg.qr").is_visible(); g.screenshot(path=out + "/5.png", full_page=True)
    def code():
        k = base64.b32decode(sec); h = hmac.new(k, struct.pack(">q", int(time.time()) // 30), hashlib.sha1).digest(); o = h[19] & 15; return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10**6)
    g.fill("[name=code]", code()); g.click("button:has-text('Turn on')"); rec = g.locator(".card p").all_inner_texts(); assert len(rec) == 8; g.click("text=Done"); assert "On." in g.inner_text("main")
    g.goto(U); g.click("text=Log out"); assert g.url.endswith("/login"); g.fill("[name=email]", e); g.fill("[name=password]", "correct horse 42"); g.click("button:has-text('Log in')"); assert "authenticator" in g.inner_text(".note") and g.input_value("[name=email]") == e
    g.fill("[name=password]", "correct horse 42"); g.fill("[name=code]", rec[0]); g.click("button:has-text('Log in')"); assert g.url == U + "/", g.url
    g.click("text=Log out"); assert g.url.endswith("/login"); g.goto(U); assert g.url.endswith("/login")
    assert g.evaluate("document.documentElement.scrollWidth") <= 390
    assert not errs, errs; print("a person can sign up, make, edit and delete invoices, fix a refused form, use two-step login, and log out"); b.close()
