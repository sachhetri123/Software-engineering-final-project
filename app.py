#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from pathlib import Path
import csv, io, json, sqlite3
from datetime import datetime, timezone
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score, confusion_matrix

ROOT=Path(__file__).resolve().parent
DB=ROOT/"triage.db"
HOST,PORT="127.0.0.1",8765
FEATURES=["duration","src_bytes","dst_bytes","count","same_srv_rate","serror_rate"]
VERDICTS={"Confirmed","Unconfirmed","Needs review"}
MODEL=None
NORMAL_REF=None

def synthetic(n,seed,labels=True):
    rng=np.random.default_rng(seed); out=[]
    for _ in range(n):
        attack=int(rng.random()<0.28)
        if attack:
            v=[rng.integers(0,20),rng.integers(0,1800),rng.integers(20,500),
               rng.integers(140,260),rng.uniform(0,.45),rng.uniform(.55,1)]
        else:
            v=[rng.integers(1,90),rng.integers(100,2600),rng.integers(500,2200),
               rng.integers(1,100),rng.uniform(.55,1),rng.uniform(0,.35)]
        out.append([float(x) for x in v]+([attack] if labels else []))
    return out

def train():
    global MODEL,NORMAL_REF
    rows=synthetic(2200,19,True); X=np.array([r[:6] for r in rows]); y=np.array([r[6] for r in rows])
    MODEL=RandomForestClassifier(n_estimators=80,max_depth=9,min_samples_leaf=5,random_state=19,n_jobs=-1)
    MODEL.fit(X,y); NORMAL_REF=np.median(X[y==0],axis=0)

def score(v):
    p=float(MODEL.predict_proba(np.array(v,dtype=float).reshape(1,-1))[0][1])
    n=round(p*100); level="Critical" if n>=80 else "High" if n>=60 else "Medium" if n>=35 else "Low"
    return n,level

def db_init():
    with sqlite3.connect(DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS batches(id INTEGER PRIMARY KEY,origin TEXT,accepted INTEGER,rejected INTEGER,created_at TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,batch_id INTEGER,features TEXT,risk INTEGER,priority TEXT,rule_flag INTEGER,status TEXT DEFAULT 'Unreviewed')")
        c.execute("CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY,alert_id TEXT,verdict TEXT,recorded_at TEXT)")

def demo_rows():
    rng=np.random.default_rng(255)
    rows=[[28.,626.,68.,241.,.6319871804478175,.9383962216886216]]
    for i in range(999):
        if i<138:
            v=[rng.integers(0,30),rng.integers(100,1500),rng.integers(10,450),rng.integers(140,260),rng.uniform(0,.45),rng.uniform(.56,1)]
        else:
            v=[rng.integers(1,100),rng.integers(100,2600),rng.integers(500,2400),rng.integers(1,130),rng.uniform(.5,1),rng.uniform(0,.5)]
        rows.append([float(x) for x in v])
    return rows

def save_batch(rows,origin,rejected=0):
    with sqlite3.connect(DB) as c:
        cur=c.execute("INSERT INTO batches(origin,accepted,rejected,created_at) VALUES(?,?,?,?)",
                      (origin,len(rows),rejected,datetime.now(timezone.utc).isoformat()))
        bid=cur.lastrowid
        for i,v in enumerate(rows):
            risk,level=score(v); rule=int(v[3]>=140 and v[5]>=.55)
            aid="ALT-34076" if origin=="Built-in demo" and i==0 else f"ALT-{34076+bid*1000+i:05d}"
            c.execute("INSERT OR REPLACE INTO alerts(id,batch_id,features,risk,priority,rule_flag,status) VALUES(?,?,?,?,?,?,'Unreviewed')",
                      (aid,bid,json.dumps(v),risk,level,rule))
    return bid

def evaluation():
    rows=synthetic(600,255,True); X=np.array([r[:6] for r in rows]); y=np.array([r[6] for r in rows])
    pred=MODEL.predict(X); tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
    rules=((X[:,3]>=140)&(X[:,5]>=.55)).astype(int)
    rt=int(((rules==1)&(y==1)).sum()); rfp=int(((rules==1)&(y==0)).sum())
    attacks=int(y.sum()); benign=len(y)-attacks
    return {"records":600,"attacks":attacks,"benign":benign,"rf_recall":round(recall_score(y,pred)*100,1),
            "rf_tp":int(tp),"rf_false_alarms":int(fp),"rules_recall":round(rt/attacks*100,1),
            "rules_tp":rt,"rules_false_alarms":rfp,
            "note":"Fresh deterministic synthetic evaluation from this recreated prototype."}

HTML = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI-Assisted Security Alert Triage</title><style>
:root{font-family:Segoe UI,Arial;color:#18332e;background:#f3f7f6}*{box-sizing:border-box}body{margin:0}.wrap{max-width:1200px;margin:auto;padding:26px}
header,.head{display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}h1{margin:0 0 5px;font-size:28px}.sub,.muted{color:#71817c}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}.stat,.panel{background:white;border:1px solid #dce7e3;border-radius:12px;padding:16px}.stat strong{display:block;font-size:27px}.stat span{font-size:13px;color:#71817c}
button,select,input{font:inherit;border:1px solid #cbd8d4;border-radius:8px;padding:10px;background:white;color:#18332e}button{cursor:pointer;background:#087568;color:white;border:0;font-weight:600}.secondary{background:white;color:#087568;border:1px solid #9dbbb3}.controls{display:flex;gap:9px;flex-wrap:wrap;margin:14px 0}.controls input{min-width:180px;flex:1}.scroll{overflow:auto;border:1px solid #dce7e3;border-radius:12px}table{width:100%;border-collapse:collapse;background:white}th,td{text-align:left;padding:12px;border-bottom:1px solid #edf1ef;font-size:14px}th{background:#edf4f1;color:#536a63;font-size:12px;text-transform:uppercase}.pill{border-radius:30px;padding:4px 9px;font-size:12px}.Critical{background:#fbe4e2;color:#a12c24}.High{background:#fff0d9;color:#87520b}.Medium{background:#fff8d8;color:#78620b}.Low{background:#e4f3e9;color:#286443}#detail{display:none;margin-top:18px}.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}footer{font-size:12px;color:#74837e;margin:24px 0}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}.grid{grid-template-columns:1fr}.wrap{padding:14px}}
</style></head><body><main class="wrap">
<header><div><h1>Alert review queue</h1><p class="sub">Prioritize network records, inspect score evidence, and save an analyst verdict.</p></div>
<div><button id="demo">Load 1,000 demo alerts</button> <label class="secondary" style="display:inline-block;padding:9px;border-radius:8px;cursor:pointer">Upload CSV <input id="file" type="file" accept=".csv" hidden></label></div></header>
<div id="message" class="muted">Ready. Load the synthetic demo batch to begin.</div>
<section class="stats"><div class="stat"><strong id="total">0</strong><span>Scored alerts</span></div><div class="stat"><strong id="critical">0</strong><span>Critical priority</span></div><div class="stat"><strong id="unreviewed">0</strong><span>Unreviewed</span></div><div class="stat"><strong id="rejected">0</strong><span>Rejected rows</span></div></section>
<div class="controls"><input id="search" placeholder="Search alert ID"><select id="priority"><option>All priorities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><select id="status"><option>All statuses</option><option>Unreviewed</option><option>Confirmed</option><option>Unconfirmed</option><option>Needs review</option></select><label class="muted"><input type="checkbox" id="dupes"> Group identical rows</label><button class="secondary" id="results">Model results</button></div>
<div class="scroll"><table><thead><tr><th>Alert</th><th>Risk / 100</th><th>Priority</th><th>Fixed rules</th><th>Review status</th><th></th></tr></thead><tbody id="rows"><tr><td colspan="6">No alerts loaded.</td></tr></tbody></table></div>
<section id="detail" class="panel"><div class="head"><div><h2 id="alertid"></h2><div id="summary" class="muted"></div></div><button class="secondary" id="close">Close</button></div><h3>Score evidence</h3><p class="muted">Each row shows how the score changes when that feature is replaced with its benign reference value.</p><div class="scroll"><table><thead><tr><th>Feature</th><th>Observed</th><th>Reference</th><th>Difference</th></tr></thead><tbody id="evidence"></tbody></table></div><p>Fixed-rule baseline: <b id="rule"></b></p><p>Save a review decision:</p><div class="controls"><button data-verdict="Confirmed">Confirmed</button><button class="secondary" data-verdict="Unconfirmed">Unconfirmed</button><button class="secondary" data-verdict="Needs review">Needs review</button></div><div id="saved" class="muted"></div></section>
<section id="model" class="panel" style="display:none;margin-top:18px"><div class="head"><h2>Model evaluation</h2><button class="secondary" id="closeResults">Close</button></div><div id="metrics"></div></section>
<footer>Course prototype · Synthetic network records only · Local browser app · SQLite feedback storage</footer></main><script>
let alerts=[],current=null;const $=id=>document.getElementById(id);
async function api(url,opts){let r=await fetch(url,opts),j=await r.json();if(!r.ok)throw Error(j.error||"Request failed");return j}
async function refresh(){let d=await api("/api/alerts");alerts=d.alerts;$("total").textContent=d.total;$("critical").textContent=d.critical;$("unreviewed").textContent=d.unreviewed;$("rejected").textContent=d.rejected;render()}
function render(){let q=$("search").value.toLowerCase(),p=$("priority").value,s=$("status").value,a=alerts.filter(x=>(!q||x.id.toLowerCase().includes(q))&&(p==="All priorities"||x.priority===p)&&(s==="All statuses"||x.status===s));if($("dupes").checked){let seen=new Set();a=a.filter(x=>{let k=x.features.join("|");if(seen.has(k))return false;seen.add(k);return true})}
$("rows").innerHTML=a.map(x=>`<tr><td><b>${x.id}</b></td><td>${x.risk}</td><td><span class="pill ${x.priority}">${x.priority}</span></td><td>${x.rule_flag?"Flagged":"Clear"}</td><td>${x.status}</td><td><button class="secondary" data-open="${x.id}">Inspect</button></td></tr>`).join("")||'<tr><td colspan="6">No matching alerts.</td></tr>'}
$("rows").addEventListener("click",e=>{if(e.target.dataset.open)openAlert(e.target.dataset.open)});
async function openAlert(id){let d=await api("/api/alert?id="+encodeURIComponent(id));current=id;$("detail").style.display="block";$("alertid").textContent=d.id+" · "+d.risk+" / 100";$("summary").textContent=d.priority+" priority · "+(d.rule_flag?"Rules flagged":"Rules clear")+" · "+d.status;$("rule").textContent=d.rule_flag?"Flagged":"Clear";$("evidence").innerHTML=d.evidence.map(x=>`<tr><td>${x.feature}</td><td>${x.observed}</td><td>${x.reference}</td><td>${x.difference>0?"+":""}${x.difference} pts</td></tr>`).join("");$("saved").textContent=""}
$("detail").addEventListener("click",async e=>{let v=e.target.dataset.verdict;if(!v||!current)return;try{await api("/api/verdict",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({id:current,verdict:v})});$("saved").textContent="Saved: "+v;await refresh();await openAlert(current)}catch(err){$("saved").textContent=err.message}});
$("demo").onclick=async()=>{try{let d=await api("/api/demo",{method:"POST"});$("message").textContent=d.accepted+" alerts scored · "+d.rejected+" rejected";await refresh()}catch(e){$("message").textContent=e.message}};
$("file").onchange=async e=>{let f=e.target.files[0];if(!f)return;let fd=new FormData();fd.append("file",f);try{let d=await api("/api/upload",{method:"POST",body:fd});$("message").textContent=d.accepted+" accepted · "+d.rejected+" rejected";await refresh()}catch(err){$("message").textContent=err.message}e.target.value=""};
["search","priority","status","dupes"].forEach(id=>$(id).addEventListener("input",render));$("close").onclick=()=>$("detail").style.display="none";
$("results").onclick=async()=>{let d=await api("/api/results");$("model").style.display="block";$("metrics").innerHTML=`<p>${d.note}</p><div class="grid"><div><h3>Random Forest</h3><p>Attack recall: <b>${d.rf_recall}%</b> (${d.rf_tp}/${d.attacks})</p><p>False alarms: <b>${d.rf_false_alarms}</b> of ${d.benign}</p></div><div><h3>Fixed rules</h3><p>Attack recall: <b>${d.rules_recall}%</b> (${d.rules_tp}/${d.attacks})</p><p>False alarms: <b>${d.rules_false_alarms}</b> of ${d.benign}</p></div></div>`};
$("closeResults").onclick=()=>$("model").style.display="none";refresh().catch(()=>{});
</script></body></html>'''

class Handler(BaseHTTPRequestHandler):
    def reply(self,obj,status=200):
        b=json.dumps(obj).encode();self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        u=urlparse(self.path)
        if u.path=="/":
            b=HTML.encode();self.send_response(200);self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b);return
        if u.path=="/api/alerts":
            with sqlite3.connect(DB) as c:
                c.row_factory=sqlite3.Row;rs=c.execute("SELECT * FROM alerts ORDER BY risk DESC,id LIMIT 10000").fetchall()
                rejected=c.execute("SELECT COALESCE(SUM(rejected),0) FROM batches").fetchone()[0]
            a=[{"id":r["id"],"risk":r["risk"],"priority":r["priority"],"rule_flag":bool(r["rule_flag"]),"status":r["status"],"features":json.loads(r["features"])} for r in rs]
            self.reply({"alerts":a,"total":len(a),"critical":sum(x["priority"]=="Critical" for x in a),"unreviewed":sum(x["status"]=="Unreviewed" for x in a),"rejected":rejected});return
        if u.path=="/api/alert":
            aid=parse_qs(u.query).get("id",[""])[0]
            with sqlite3.connect(DB) as c:
                c.row_factory=sqlite3.Row;r=c.execute("SELECT * FROM alerts WHERE id=?",(aid,)).fetchone()
            if not r:self.reply({"error":"Alert not found"},404);return
            vals=json.loads(r["features"]);ev=[]
            for i,name in enumerate(FEATURES):
                changed=vals.copy();changed[i]=float(NORMAL_REF[i]);newrisk,_=score(changed)
                ev.append({"feature":name,"observed":round(vals[i],4),"reference":round(float(NORMAL_REF[i]),4),"difference":round(r["risk"]-newrisk,1)})
            self.reply({"id":aid,"risk":r["risk"],"priority":r["priority"],"rule_flag":bool(r["rule_flag"]),"status":r["status"],"evidence":ev});return
        if u.path=="/api/results":self.reply(evaluation());return
        self.reply({"error":"Not found"},404)
    def do_POST(self):
        u=urlparse(self.path)
        if u.path=="/api/demo":
            rows=demo_rows();save_batch(rows,"Built-in demo");self.reply({"accepted":len(rows),"rejected":0});return
        if u.path=="/api/verdict":
            n=int(self.headers.get("Content-Length","0"));d=json.loads(self.rfile.read(n) or b"{}")
            if d.get("verdict") not in VERDICTS:self.reply({"error":"Unsupported verdict"},400);return
            with sqlite3.connect(DB) as c:
                cur=c.execute("UPDATE alerts SET status=? WHERE id=?",(d["verdict"],d.get("id")))
                if not cur.rowcount:self.reply({"error":"Alert not found"},404);return
                c.execute("INSERT INTO feedback(alert_id,verdict,recorded_at) VALUES(?,?,?)",(d["id"],d["verdict"],datetime.now(timezone.utc).isoformat()))
            self.reply({"saved":True});return
        if u.path=="/api/upload":
            n=int(self.headers.get("Content-Length","0"))
            if n>4*1024*1024:self.reply({"error":"Upload exceeds 4 MB limit"},413);return
            body=self.rfile.read(n)
            try:
                payload=body.split(b"\r\n\r\n",1)[1].rsplit(b"\r\n--",1)[0].decode("utf-8-sig")
                reader=csv.DictReader(io.StringIO(payload))
                if not reader.fieldnames or any(f not in reader.fieldnames for f in FEATURES):raise ValueError("CSV must include: "+", ".join(FEATURES))
                rows=[];bad=0
                for row in reader:
                    try:
                        v=[float(row[f]) for f in FEATURES]
                        if not np.isfinite(v).all():raise ValueError()
                        rows.append(v)
                    except Exception:bad+=1
                    if len(rows)+bad>10000:raise ValueError("Maximum 10,000 data rows")
                if not rows:raise ValueError("No valid rows found")
                save_batch(rows,"CSV upload",bad);self.reply({"accepted":len(rows),"rejected":bad})
            except Exception as e:self.reply({"error":str(e)},400)
            return
        self.reply({"error":"Not found"},404)
    def log_message(self,fmt,*args):print("%s - %s"%(self.address_string(),fmt%args))

if __name__=="__main__":
    train();db_init()
    print(f"AI-Assisted Security Alert Triage running at http://{HOST}:{PORT}")
    print("Keep this terminal open. Press Ctrl+C to stop.")
    HTTPServer((HOST,PORT),Handler).serve_forever()
