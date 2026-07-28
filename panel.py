#!/usr/bin/env python3
import json, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ES = "http://localhost:64298"
INDEX = "logstash-*"

def es_search(body):
    req = urllib.request.Request(ES + "/" + INDEX + "/_search",
        data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)

def q_for(hp):
    return {"term": {"type.keyword": hp}} if hp else {"match_all": {}}

def get_stats(hp):
    aggs = {
        "by_type":    {"terms": {"field": "type.keyword", "size": 40}},
        "by_src":     {"terms": {"field": "src_ip.keyword", "size": 10}},
        "by_port":    {"terms": {"field": "dest_port", "size": 10}},
        "by_country": {"terms": {"field": "geoip_ext.country_name.keyword", "size": 10}},
    }
    return es_search({"size": 0, "query": q_for(hp), "aggs": aggs})

def detail(s):
    parts = []
    if s.get("method"):
        d = ("%s %s" % (s.get("method", ""), s.get("path", ""))).strip()
        det = (((s.get("response_msg") or {}).get("response") or {}).get("message") or {}).get("detection") or {}
        if det.get("name"):
            d += "  [%s]" % det.get("name")
        parts.append(d)
    if s.get("username") is not None or s.get("password") is not None:
        parts.append("user=%s pass=%s" % (s.get("username") or "", s.get("password") or ""))
    if s.get("input"):
        parts.append("cmd: %s" % s.get("input"))
    if s.get("emails"):
        try: parts.append("mail: %s" % ", ".join(s.get("emails")))
        except Exception: pass
    ua = (s.get("headers") or {}).get("user-agent")
    if ua:
        parts.append("UA: %s" % ua)
    if not parts and s.get("eventid"):
        parts.append(s.get("eventid"))
    if not parts and s.get("message"):
        parts.append(s.get("message"))
    return (" · ".join(str(p) for p in parts))[:240]

REC_SRC = ["@timestamp","type","src_ip","src_port","dest_port","geoip_ext.country_name","proto",
           "method","path","headers","eventid","message","username","password","input","emails",
           "protocol","response_msg","duration"]

HTML = r"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Honeypot Paneli</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
  :root{--bg:#0d1117;--card:#161b22;--bd:#30363d;--tx:#e6edf3;--mut:#8b949e;--ac:#ec4899;--ac2:#38bdf8;}
  *{box-sizing:border-box;} body{margin:0;background:var(--bg);color:var(--tx);font-family:Segoe UI,Roboto,sans-serif;}
  header{display:flex;align-items:center;justify-content:space-between;padding:14px 22px;border-bottom:1px solid var(--bd);flex-wrap:wrap;gap:10px;}
  header h1{margin:0;font-size:20px;} header h1 span{color:var(--ac);}
  .mut{color:var(--mut);font-size:13px;}
  a.cc{color:var(--ac2);text-decoration:none;border:1px solid var(--bd);padding:6px 12px;border-radius:8px;font-size:13px;}
  .wrap{padding:18px;max-width:1320px;margin:0 auto;}
  .chips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px;}
  .chip{background:var(--card);border:1px solid var(--bd);color:var(--tx);padding:7px 12px;border-radius:20px;cursor:pointer;font-size:13px;}
  .chip b{color:var(--ac2);margin-left:4px;} .chip:hover{border-color:var(--ac2);}
  .chip.act{background:var(--ac);border-color:var(--ac);color:#fff;} .chip.act b{color:#fff;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:18px;}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:16px;}
  .card .n{font-size:30px;font-weight:700;} .card .l{color:var(--mut);font-size:13px;margin-top:4px;}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:18px;}
  @media(max-width:800px){.grid{grid-template-columns:1fr;}}
  .box{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:16px;}
  .box h3{margin:0 0 12px;font-size:15px;color:var(--ac2);}
  table{width:100%;border-collapse:collapse;font-size:13px;}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--bd);vertical-align:top;}
  th{color:var(--mut);font-weight:600;white-space:nowrap;} tr:hover td{background:#1c2230;}
  .tag{background:#222b3a;color:var(--ac2);padding:2px 8px;border-radius:6px;font-size:12px;white-space:nowrap;}
  .ip{color:var(--ac);font-family:monospace;white-space:nowrap;}
  .det{font-family:monospace;color:#c9d1d9;max-width:640px;word-break:break-all;}
  .nw{white-space:nowrap;}
  .tbl-wrap{max-height:460px;overflow:auto;}
</style></head><body>
<header>
  <h1>🍯 <span>Honeypot</span> Paneli</h1>
  <div style="display:flex;gap:14px;align-items:center;">
    <a class="cc" id="cc" href="#" target="_blank">🔧 CyberChef</a>
    <div class="mut"><span id="sel">Tümü</span> · <span id="upd">yükleniyor…</span></div>
  </div>
</header>
<div class="wrap">
  <div class="chips" id="chips"></div>
  <div class="cards">
    <div class="card"><div class="n" id="c_total">–</div><div class="l">Olay (seçili)</div></div>
    <div class="card"><div class="n" id="c_src">–</div><div class="l">Saldırgan IP sayısı</div></div>
    <div class="card"><div class="n" id="c_port">–</div><div class="l">En çok vurulan port</div></div>
    <div class="card"><div class="n" id="c_top">–</div><div class="l">En aktif kaynak IP</div></div>
  </div>
  <div class="grid">
    <div class="box"><h3>Honeypot türüne göre olaylar</h3><canvas id="chType" height="150"></canvas></div>
    <div class="box"><h3>En çok saldıran IP'ler</h3><canvas id="chSrc" height="150"></canvas></div>
    <div class="box"><h3>Hedef portlar</h3><canvas id="chPort" height="150"></canvas></div>
    <div class="box"><h3>Ülkeye göre</h3><canvas id="chCty" height="150"></canvas></div>
  </div>
  <div class="box"><h3>Son olaylar (detaylı)</h3><div class="tbl-wrap">
    <table><thead><tr><th>Zaman</th><th>Honeypot</th><th>Kaynak IP</th><th>Ülke</th><th>Port</th><th>Detay</th></tr></thead>
    <tbody id="rows"></tbody></table></div></div>
</div>
<script>
const AC="#ec4899", AC2="#38bdf8";
let charts={}, sel=null;
const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
function bar(id,labels,data,color){
  const ctx=document.getElementById(id);
  if(charts[id]) charts[id].destroy();
  charts[id]=new Chart(ctx,{type:'bar',data:{labels,datasets:[{data,backgroundColor:color}]},
    options:{indexAxis:'y',plugins:{legend:{display:false}},
      scales:{x:{ticks:{color:'#8b949e'},grid:{color:'#21262d'}},y:{ticks:{color:'#e6edf3'},grid:{display:false}}}}});
}
const fmt=t=>t?String(t).replace('T',' ').slice(0,19):'-';
const qs=()=> sel?('?type='+encodeURIComponent(sel)):'';
async function loadChips(){
  const t=await (await fetch('/api/types')).json();
  let h=`<button class="chip ${sel===null?'act':''}" data-t="">Tümü</button>`;
  h+=(t.types||[]).map(x=>`<button class="chip ${sel===x.k?'act':''}" data-t="${esc(x.k)}">${esc(x.k)}<b>${x.c}</b></button>`).join('');
  const c=document.getElementById('chips'); c.innerHTML=h;
  c.querySelectorAll('.chip').forEach(b=>b.onclick=()=>{sel=b.dataset.t||null;document.getElementById('sel').textContent=sel||'Tümü';loadChips();load();});
}
async function load(){
  try{
    const s=await (await fetch('/api/stats'+qs())).json();
    document.getElementById('c_total').textContent=s.total ?? '0';
    document.getElementById('c_src').textContent=(s.by_src||[]).length;
    document.getElementById('c_port').textContent=(s.by_port&&s.by_port[0])?s.by_port[0].k:'-';
    document.getElementById('c_top').textContent=(s.by_src&&s.by_src[0])?s.by_src[0].k:'-';
    const T=s.by_type||[],S=s.by_src||[],P=s.by_port||[],C=s.by_country||[];
    bar('chType',T.map(x=>x.k),T.map(x=>x.c),AC2);
    bar('chSrc',S.map(x=>x.k),S.map(x=>x.c),AC);
    bar('chPort',P.map(x=>String(x.k)),P.map(x=>x.c),'#a78bfa');
    bar('chCty',C.map(x=>x.k),C.map(x=>x.c),'#34d399');
    const r=await (await fetch('/api/recent'+qs()+(sel?'&':'?')+'limit=100')).json();
    document.getElementById('rows').innerHTML=(r.events||[]).map(e=>
      `<tr><td class="nw">${fmt(e.time)}</td><td><span class="tag">${esc(e.type)||'-'}</span></td>`
      +`<td class="ip">${esc(e.src_ip)||'-'}</td><td class="nw">${esc(e.country)||'-'}</td>`
      +`<td>${e.dest_port??'-'}</td><td class="det">${esc(e.detail)||'-'}</td></tr>`).join('');
    document.getElementById('upd').textContent='güncellendi '+new Date().toLocaleTimeString('tr-TR');
  }catch(err){ document.getElementById('upd').textContent='HATA: '+err; }
}
document.getElementById('cc').href='http://'+location.hostname+':8000';
loadChips(); load(); setInterval(()=>{loadChips();load();},4000);
</script>
</body></html>"""

class H(BaseHTTPRequestHandler):
    def _send(self, code, ctype, body):
        self.send_response(code); self.send_header("Content-Type", ctype); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        p = urlparse(self.path); qp = parse_qs(p.query); hp = qp.get("type", [None])[0]
        try:
            if p.path == "/":
                self._send(200, "text/html; charset=utf-8", HTML.encode())
            elif p.path == "/api/types":
                res = es_search({"size": 0, "query": {"match_all": {}}, "aggs": {"t": {"terms": {"field": "type.keyword", "size": 40}}}})
                types = [{"k": b["key"], "c": b["doc_count"]} for b in res["aggregations"]["t"]["buckets"]]
                self._send(200, "application/json", json.dumps({"types": types}).encode())
            elif p.path == "/api/recent":
                limit = min(int(qp.get("limit", ["60"])[0]), 500)
                res = es_search({"size": limit, "sort": [{"@timestamp": {"order": "desc"}}], "_source": REC_SRC, "query": q_for(hp)})
                out = []
                for h in res["hits"]["hits"]:
                    s = h["_source"]; ge = s.get("geoip_ext") or {}
                    out.append({"time": s.get("@timestamp"), "type": s.get("type"), "src_ip": s.get("src_ip"),
                                "dest_port": s.get("dest_port"), "country": ge.get("country_name"), "detail": detail(s)})
                self._send(200, "application/json", json.dumps({"events": out}).encode())
            elif p.path == "/api/stats":
                res = get_stats(hp); total = res["hits"]["total"]["value"]; aggs = res.get("aggregations", {})
                def bk(a): return [{"k": b["key"], "c": b["doc_count"]} for b in aggs.get(a, {}).get("buckets", [])]
                self._send(200, "application/json", json.dumps({"total": total, "by_type": bk("by_type"),
                    "by_src": bk("by_src"), "by_port": bk("by_port"), "by_country": bk("by_country")}).encode())
            else:
                self._send(404, "text/plain", b"not found")
        except Exception as e:
            self._send(500, "application/json", json.dumps({"error": str(e)}).encode())
    def log_message(self, *a): pass

if __name__ == "__main__":
    print("Panel v3: http://0.0.0.0:8888")
    ThreadingHTTPServer(("0.0.0.0", 8888), H).serve_forever()
