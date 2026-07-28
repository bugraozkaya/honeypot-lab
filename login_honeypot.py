#!/usr/bin/env python3
import json, urllib.request, datetime, html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

ES = "http://localhost:64298"

def index_event(doc):
    idx = "logstash-" + datetime.datetime.utcnow().strftime("%Y.%m.%d")
    req = urllib.request.Request(ES + "/" + idx + "/_doc?refresh=true",
        data=json.dumps(doc).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:
        print("ES index error:", e)

PAGE = """<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Yönetim Paneli Girişi</title>
<style>
 body{background:#0f172a;color:#e2e8f0;font-family:Segoe UI,Roboto,sans-serif;display:flex;height:100vh;align-items:center;justify-content:center;margin:0}
 .box{background:#1e293b;padding:36px;border-radius:12px;width:340px;box-shadow:0 10px 40px rgba(0,0,0,.5)}
 h2{margin:0 0 6px;text-align:center} .sub{color:#94a3b8;text-align:center;font-size:13px;margin-bottom:22px}
 input{width:100%;padding:11px;margin:7px 0;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#e2e8f0;box-sizing:border-box}
 button{width:100%;padding:11px;margin-top:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
 .err{color:#f87171;text-align:center;font-size:13px;margin-top:12px;min-height:16px}
 .foot{color:#475569;text-align:center;font-size:11px;margin-top:18px}
</style></head>
<body><div class="box"><h2>&#128274; Yönetim Paneli</h2><div class="sub">Devam etmek için giriş yapın</div>
<form method="post" action="/login">
<input name="username" placeholder="Kullanıcı adı" autofocus>
<input name="password" type="password" placeholder="Parola">
<button type="submit">Giriş Yap</button>
<div class="err">%ERR%</div></form>
<div class="foot">&copy; 2026 Internal Admin Console v2.4</div></div></body></html>"""

class H(BaseHTTPRequestHandler):
    def _page(self, err=""):
        body = PAGE.replace("%ERR%", html.escape(err)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "nginx")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        self._page()
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = parse_qs(self.rfile.read(n).decode("utf-8", "ignore"))
        u = (data.get("username", [""])[0])[:128]
        p = (data.get("password", [""])[0])[:128]
        ip = self.client_address[0]
        index_event({
            "@timestamp": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "type": "FakeLogin", "src_ip": ip, "dest_port": 8081,
            "username": u, "password": p, "path": "/login", "proto": "http",
            "message": "Sahte panel giris denemesi: %s / %s (%s)" % (u, p, ip),
        })
        print("[LOGIN] %s  ->  %s / %s" % (ip, u, p))
        self._page("Geçersiz kullanıcı adı veya parola.")
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    print("Sahte login honeypot: http://0.0.0.0:8081")
    ThreadingHTTPServer(("0.0.0.0", 8081), H).serve_forever()
