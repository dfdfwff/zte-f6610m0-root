import hashlib, random, string, sys, urllib.request, urllib.parse, http.cookiejar

BASE = "http://" + (sys.argv[4] if len(sys.argv) > 4 else "192.168.1.1")

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.addheaders = [("User-Agent", "Mozilla/5.0")]

# 1. GET login page, extract checktoken
page = op.open(BASE + "/", timeout=10).read().decode("gb2312", "replace")
import re
m = re.search(r'getObj\("Frm_Loginchecktoken"\)\.value\s*=\s*"([^"]+)"', page)
if not m:
    m = re.search(r'name="Frm_Loginchecktoken"[^>]*value="([^"]*)"', page)
token = m.group(1) if m else ""
m2 = re.search(r'getObj\("Frm_Logintoken"\)\.value\s*=\s*"([^"]+)"', page)
logintoken = m2.group(1) if m2 else "1"
print("checktoken:", token, "logintoken:", logintoken)

def try_login(user, pwd):
    rnd = "".join(random.choices(string.digits, k=8))
    hpwd = hashlib.sha256((pwd + rnd).encode()).hexdigest()
    body = urllib.parse.urlencode({
        "Frm_Logintoken": logintoken,
        "Frm_Loginchecktoken": token,
        "Right": "",
        "Username": user,
        "UserRandomNum": rnd,
        "Password": hpwd,
        "action": "login",
    }).encode("gb2312")
    req = urllib.request.Request(BASE + "/", data=body)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")
    req.add_header("Origin", "http://" + BASE.split("//")[1])
    req.add_header("Referer", BASE + "/")
    req.add_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    r = op.open(req, timeout=10)
    html = r.read().decode("gb2312", "replace")
    low = html.lower()
    ok = ("loginerror" not in low) and ("error" not in low.split("action")[0][:2000] or "succ" in low)
    print(f"--- {user} / {pwd} -> HTTP {r.status}, len {len(html)}")
    for kw in ["loginerror", "login_error", "wrong", "fail", "success", "welcome", "top.htm", "dashboard", "status"]:
        if kw in low:
            print("  hit:", kw)
    # save snippet
    frag = re.sub(r"\s+", " ", html)
    print("  snippet:", frag[:300])
    return html

user = sys.argv[1] if len(sys.argv) > 1 else "factorymode"
pwd = sys.argv[2] if len(sys.argv) > 2 else "nE%jA@5b"
html = try_login(user, pwd)
open(sys.argv[3] if len(sys.argv) > 3 else "work/login_out.html", "w", encoding="utf-8").write(html)
