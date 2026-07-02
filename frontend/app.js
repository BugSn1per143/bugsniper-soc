/* ===================================================================
   BugSniper SOC — frontend logic
   Real-time monitoring + active response (block IP / port / process),
   live attack map, email/dashboard notifications.
   =================================================================== */
"use strict";

const POLL_MS = 3000;
const MAX_POINTS = 40;

const SEV_COLORS = { critical:"#ff4d6d", high:"#ff8a3d", medium:"#ffd23f", low:"#38d6ff", info:"#7d93a6" };
const LEVEL_COLORS = { SECURE:"#2ee6a8", GUARDED:"#38d6ff", ELEVATED:"#ffd23f", HIGH:"#ff8a3d", CRITICAL:"#ff4d6d" };

const $ = (id) => document.getElementById(id);
let IS_ADMIN = false;
let lastNotifTs = Date.now() / 1000;
let notifPrefs = { browser: true, sound: true };

/* ----------------------- Charts ----------------------- */
let perfChart, netChart, map, mapLayer;
const mapMarkers = {};

function initCharts() {
  const grid = "#16222f";
  const baseLine = () => ({
    type: "line",
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      interaction: { intersect: false, mode: "index" },
      plugins: { legend: { display: false }, tooltip: {
        backgroundColor: "#0b121c", borderColor: "#1c2c3d", borderWidth: 1,
        titleColor: "#8aa0b3", bodyColor: "#d7e4ee", padding: 8 } },
      scales: {
        x: { display: false, grid: { display: false } },
        y: { beginAtZero: true, grid: { color: grid }, border: { display: false },
             ticks: { color: "#5a7185", font: { size: 9 }, maxTicksLimit: 4 } } },
      elements: { point: { radius: 0 } },
    },
  });

  const perfCfg = baseLine();
  perfCfg.data = { labels: [], datasets: [
    { data: [], borderColor: "#1fe5d0", backgroundColor: "rgba(31,229,208,.12)", borderWidth: 2, fill: true, tension: .35 },
    { data: [], borderColor: "#b06bff", backgroundColor: "rgba(176,107,255,.08)", borderWidth: 2, fill: true, tension: .35 } ]};
  perfCfg.options.scales.y.max = 100;
  perfChart = new Chart($("perfChart"), perfCfg);

  const netCfg = baseLine();
  netCfg.data = { labels: [], datasets: [
    { data: [], borderColor: "#1fe5d0", backgroundColor: "rgba(31,229,208,.12)", borderWidth: 2, fill: true, tension: .35 },
    { data: [], borderColor: "#ff8a3d", backgroundColor: "rgba(255,138,61,.08)", borderWidth: 2, fill: true, tension: .35 } ]};
  netChart = new Chart($("netChart"), netCfg);
}

function initMap() {
  map = L.map("attack-map", { zoomControl: true, attributionControl: true, worldCopyJump: true })
        .setView([20, 10], 2);
  mapLayer = L.tileLayer(
    "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png",
    { maxZoom: 19, attribution: "© OpenStreetMap, © CARTO" }).addTo(map);
}

/* ----------------------- Helpers ----------------------- */
const fmtUptime = (s) => { const d=~~(s/86400),h=~~(s%86400/3600),m=~~(s%3600/60);
  return d?`${d}d ${h}h`:h?`${h}h ${m}m`:`${m}m`; };
function fmtTime(iso){ if(!iso)return "—"; const d=new Date(iso); return isNaN(d)?"—":
  d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"}); }
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const flagEmoji = (cc) => { if(!cc||cc.length!==2)return "🏴";
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c=>0x1F1E6+c.charCodeAt(0)-65)); };

async function api(path, body){
  const opt = body ? { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body) } : {};
  const r = await fetch(path, opt); return r.json();
}

/* ----------------------- Renderers ----------------------- */
function renderHost(h){
  $("h-host").textContent=h.hostname; $("h-user").textContent=h.user;
  $("h-os").textContent=h.os; $("h-ip").textContent=h.ip_addresses[0]?.ip||"—";
  $("h-uptime").textContent=fmtUptime(h.uptime_seconds);
}
function renderAdmin(isAdmin){
  IS_ADMIN = isAdmin;
  const b=$("admin-badge");
  b.textContent = isAdmin ? "● ADMIN" : "● LIMITED";
  b.className = "admin-badge " + (isAdmin ? "yes" : "no");
  b.title = isAdmin ? "Running elevated — full active-response & Security-log access"
                    : "Not elevated — right-click run.bat → Run as administrator for blocking & logon events";
}
function renderThreat(t){
  const c = LEVEL_COLORS[t.level] || "#2ee6a8";
  $("threat-score").textContent=t.score; $("threat-score").style.color=c;
  $("threat-level").textContent=t.level; $("threat-level").style.color=c;
  const radar=$("radar"); if(radar){ radar.style.setProperty("--radar",c); radar.classList.toggle("hot",t.score>=28); }
  const sf=$("side-foot"); if(sf){ sf.textContent=t.level; sf.style.color=c; }
  const order=["critical","high","medium","low","info"];
  $("sev-legend").innerHTML=order.map(s=>`<span class="sl"><span class="sw" style="background:${SEV_COLORS[s]}"></span>
    ${s[0].toUpperCase()+s.slice(1)} <b>${t.counts[s]||0}</b></span>`).join("");
}
/* Radar blips + status — the live monitoring visual on the dashboard. */
function renderRadar(list){
  const blips=$("radar-blips"), status=$("radar-status"); if(!blips) return;
  const items=(list||[]).slice(0,14);
  blips.innerHTML=items.map(a=>{
    let h=0; for(const ch of String(a.ip)) h=(h*31+ch.charCodeAt(0))>>>0;
    const ang=(h%360)*Math.PI/180;
    const r={critical:.30,high:.44,medium:.60,low:.76,info:.86}[a.severity]||.7;
    const x=50+Math.cos(ang)*r*47, y=50+Math.sin(ang)*r*47;
    const col=SEV_COLORS[a.severity]||"#ff8a3d";
    return `<span class="blip" title="${esc(a.ip)} · ${esc(a.severity)}" style="left:${x}%;top:${y}%;background:${col};box-shadow:0 0 9px ${col}"></span>`;
  }).join("");
  if(status){
    if(items.length){ status.className="radar-status alert";
      status.textContent=`● ${items.length} active threat source${items.length>1?"s":""} detected`; }
    else { status.className="radar-status ok"; status.textContent="● Monitoring — no active threats"; }
  }
}
function vital(label,pct,valText,sub){
  let cls=""; if(pct>=90)cls="crit"; else if(pct>=75)cls="warn";
  return `<div class="vital"><div class="vital-top"><span class="vl">${label}</span>
    <span><span class="vv">${valText}</span>${sub?`<span class="vsub">${sub}</span>`:""}</span></div>
    <div class="bar ${cls}"><i style="width:${Math.min(100,pct)}%"></i></div></div>`;
}
function renderVitals(m){
  const p=[vital("CPU",m.cpu_percent,m.cpu_percent.toFixed(0)+"%",`${m.cpu_per_core.length} cores`),
    vital("Memory",m.memory.percent,m.memory.percent.toFixed(0)+"%",`${m.memory.used_gb}/${m.memory.total_gb} GB`)];
  for(const d of m.disks) p.push(vital(`Disk ${d.device}`,d.percent,d.percent.toFixed(0)+"%",`${d.used_gb}/${d.total_gb} GB`));
  $("vitals").innerHTML=p.join("");
}
function pushChart(chart,points,keys){
  chart.data.labels=points.map((_,i)=>i);
  keys.forEach((k,i)=>chart.data.datasets[i].data=points.map(p=>p[k]));
  chart.update("none");
}
const VERDICT_META={
  true_positive:{label:"TRUE POS",cls:"tp"},
  false_positive:{label:"FALSE POS",cls:"fp"},
  benign:{label:"BENIGN",cls:"bn"},
  needs_review:{label:"REVIEW",cls:"rv"},
};
const STATUS_META={
  open:{label:"OPEN",cls:"st-open"},
  investigating:{label:"INVESTIGATING",cls:"st-inv"},
  closed:{label:"CLOSED",cls:"st-closed"},
};
let QUEUE_FILTER="active";
let ALERT_CACHE=[];
let openRows=new Set();   // alert ids whose investigation drawer is expanded

function renderTriageBar(t){
  const bar=$("triage-bar"); if(!bar) return;
  if(!t){ bar.innerHTML=""; return; }
  const prec = t.precision==null ? "—" : t.precision+"%";
  bar.innerHTML=[
    ["op","Open",t.open],
    ["iv","Investigating",t.investigating],
    ["cl","Closed",t.closed],
    ["tp","True Positive",t.true_positive],
    ["fp","False Positive",t.false_positive],
    ["bn","Benign",t.benign],
  ].map(([c,k,v])=>`<span class="tchip ${c}"><b>${v||0}</b>${k}</span>`).join("")
   +`<span class="tchip prec" title="Confirmed true positives / closed-as-decided alerts"><b>${prec}</b>Precision</span>`;
}
function docHtml(d){
  if(!d) return "";
  const list=(arr)=>(arr||[]).map(x=>`<li>${esc(x)}</li>`).join("");
  return `<div class="doc-mitre">🎯 ${esc(d.mitre||"—")}</div>
    <div class="doc-sum">${esc(d.summary||"")}</div>
    ${d.why?`<div class="doc-why"><b>Why it fired:</b> ${esc(d.why)}</div>`:""}
    <div class="doc-cols">
      <div class="doc-block"><h5>🔍 Investigate</h5><ul>${list(d.investigate)}</ul></div>
      <div class="doc-block"><h5>🛡 Respond</h5><ul>${list(d.respond)}</ul></div>
      <div class="doc-block"><h5>⚠ Common false positives</h5><ul>${list(d.false_positives)}</ul></div>
    </div>`;
}
function queueMatches(a){
  if(QUEUE_FILTER==="all") return true;
  if(QUEUE_FILTER==="active") return a.active!==false && a.status!=="closed";
  if(QUEUE_FILTER==="open") return (a.status||"open")==="open";
  return (a.status||"open")===QUEUE_FILTER;
}
function renderQueue(history){
  ALERT_CACHE=history||[];
  const tb=$("queue-table").querySelector("tbody");
  const rank={critical:0,high:1,medium:2,low:3,info:4};
  const stOrder={open:0,investigating:1,closed:2};
  let rows=ALERT_CACHE.filter(queueMatches);
  rows.sort((a,b)=>(a.active===b.active?0:a.active?-1:1)
    ||(stOrder[a.status||"open"]-stOrder[b.status||"open"])
    ||rank[a.severity]-rank[b.severity]||b.last_seen-a.last_seen);
  if(!rows.length){
    tb.innerHTML=`<tr><td colspan="8"><div class="empty">✓ No alerts in this view — system nominal</div></td></tr>`;
    return;
  }
  tb.innerHTML=rows.map(a=>{
    const v=VERDICT_META[a.verdict]||VERDICT_META.needs_review;
    const st=STATUS_META[a.status||"open"]||STATUS_META.open;
    const decided=a.status==="closed"&&a.disposition;
    const id=esc(a.id), title=esc(a.title);
    const mitre=(a.doc&&a.doc.mitre)?esc((a.doc.mitre.split("—")[0]||"").trim()):"—";
    const vBadge=`<span class="verdict ${v.cls}" title="${decided?"Resolved by analyst":"Auto-triaged · "+(a.confidence||0)+"% confidence"}">${decided?"✓ ":""}${v.label}${decided?"":` ${a.confidence||0}%`}</span>`;
    const expanded=openRows.has(a.id);
    const mainRow=`<tr class="q-row ${a.severity} ${a.active?"":"q-stale"} ${expanded?"q-open":""}" data-qrow="${id}">
      <td><span class="qstatus ${st.cls}">${st.label}</span></td>
      <td class="q-time">${fmtTime(new Date(a.last_seen*1000).toISOString())}</td>
      <td><span class="threat-pill ${a.severity}">${a.severity}</span></td>
      <td>${vBadge}</td>
      <td class="q-cat">${esc(a.category)}${a.count>1?` ·×${a.count}`:""}</td>
      <td class="q-alert"><b>${title}</b><span class="q-detail">${esc(a.detail)}</span></td>
      <td><span class="tid-pill">${mitre}</span></td>
      <td><button class="btn-sm invest" data-qrow="${id}">${expanded?"▾ Close":"🔎 Investigate"}</button></td></tr>`;
    if(!expanded) return mainRow;
    const note=a.disposition_note?`<div class="a-reason note-line">📝 ${esc(a.disposition_note)}${a.disposition_time?` · ${esc(a.disposition_time)}`:""}</div>`:"";
    const tbtn=(verd,lbl)=>`<button class="tri-btn ${VERDICT_META[verd].cls} ${a.disposition===verd?"on":""}" data-triage="${id}" data-verdict="${verd}" data-title="${title}">${lbl}</button>`;
    const invBtn=a.status==="investigating"
      ? `<button class="tri-btn inv on" data-triage="${id}" data-verdict="investigating" data-title="${title}">Investigating…</button>`
      : `<button class="tri-btn inv" data-triage="${id}" data-verdict="investigating" data-title="${title}">▶ Start investigation</button>`;
    const reopen=a.status==="closed"?`<button class="tri-btn clear" data-triage="${id}" data-verdict="reopen" data-title="${title}">↺ Reopen</button>`:"";
    const drawer=`<tr class="q-drawer-row"><td colspan="8"><div class="q-drawer">
      <div class="a-reason"><span class="r-tag">TRIAGE</span>${esc(a.triage_reason||"")}</div>
      ${note}
      <div class="a-doc">${docHtml(a.doc)}</div>
      <div class="drawer-actions">
        <span class="da-label">Disposition:</span>
        ${invBtn}${tbtn("true_positive","✔ True Positive")}${tbtn("false_positive","✖ False Positive")}${tbtn("benign","● Benign")}${reopen}
      </div></div></td></tr>`;
    return mainRow+drawer;
  }).join("");
}

/* --------- Attackers + map --------- */
function renderAttackers(list){
  $("attacker-count").textContent=list.length;
  $("map-count").textContent=list.length;
  const tb=$("attacker-table").querySelector("tbody");
  if(!list.length){ tb.innerHTML=`<tr><td colspan="7"><div class="note">No attacks detected. Watching inbound connections & logon attempts…</div></td></tr>`; }
  else tb.innerHTML=list.map(a=>{
    const loc = a.geo_status==="resolving" ? "resolving…" : (a.location||"—");
    const action = a.blocked
      ? `<button class="btn-sm done" disabled>BLOCKED</button>`
      : `<button class="btn-sm block" data-block-ip="${esc(a.ip)}">BLOCK IP</button>`;
    return `<tr>
      <td><span class="flag-emoji">${flagEmoji(a.country_code)}</span>${esc(a.ip)}</td>
      <td>${esc(loc)}</td>
      <td>${esc(a.isp||a.org||"—")}</td>
      <td>${esc(a.os_guess||"—")}</td>
      <td><span class="threat-pill ${a.severity}">${a.severity}</span></td>
      <td><div class="reasons">${esc(a.reasons.join(" · "))}</div></td>
      <td>${action}</td></tr>`;
  }).join("");

  // Map markers
  const seen=new Set();
  for(const a of list){
    if(a.lat==null||a.lon==null) continue;
    seen.add(a.ip);
    const col=SEV_COLORS[a.severity]||"#ff8a3d";
    const html=`<div class="attack-dot" style="width:13px;height:13px;background:${col};color:${col}"></div>`;
    const popup=`<b>${esc(a.ip)}</b> ${flagEmoji(a.country_code)}<br>
      ${esc(a.location||"")}<br>${esc(a.isp||a.org||"")}<br>
      OS: ${esc(a.os_guess||"?")}<br><b style="color:${col}">${a.severity.toUpperCase()}</b> — ${esc(a.reasons[0]||"")}`;
    if(mapMarkers[a.ip]){
      mapMarkers[a.ip].setLatLng([a.lat,a.lon]).setPopupContent(popup);
    } else {
      const icon=L.divIcon({className:"",html,iconSize:[13,13]});
      mapMarkers[a.ip]=L.marker([a.lat,a.lon],{icon}).addTo(map).bindPopup(popup);
    }
  }
  for(const ip of Object.keys(mapMarkers)) if(!seen.has(ip)){ map.removeLayer(mapMarkers[ip]); delete mapMarkers[ip]; }
}

function renderConnections(c){
  $("conn-stats").innerHTML=`<span>Total <b>${c.total||0}</b></span><span>Established <b>${c.established}</b></span>
    <span>External <b>${c.external}</b></span><span>Listening <b>${c.listening}</b></span>`;
  const tb=$("conn-table").querySelector("tbody");
  if(c.error){ tb.innerHTML=`<tr><td colspan="6"><div class="note">${esc(c.error)}</div></td></tr>`; return; }
  if(!c.connections.length){ tb.innerHTML=`<tr><td colspan="6"><div class="note">No active connections</div></td></tr>`; return; }
  tb.innerHTML=c.connections.map(x=>{
    let st="other"; if(x.status==="ESTABLISHED")st="est"; else if(x.status==="LISTEN")st="listen";
    return `<tr class="${x.external?"flag":""}"><td>${x.proto}</td><td>${esc(x.local)}</td>
      <td>${esc(x.remote||"—")} ${x.external?'<span class="tag ext">EXT</span>':""}</td>
      <td><span class="tag ${st}">${esc(x.status||"—")}</span></td>
      <td>${esc(x.process||"—")}</td><td>${x.pid??"—"}</td></tr>`;
  }).join("");
}
function renderProcesses(procs){
  const tb=$("proc-table").querySelector("tbody");
  tb.innerHTML=procs.map(p=>`<tr><td>${esc(p.name)}</td><td>${p.pid}</td>
    <td><div class="bar-cell"><span>${p.cpu.toFixed(1)}</span><span class="mini"><i style="width:${Math.min(100,p.cpu)}%"></i></span></div></td>
    <td><div class="bar-cell"><span>${p.mem.toFixed(1)}</span><span class="mini"><i style="width:${Math.min(100,p.mem*3)}%"></i></span></div></td>
    <td><button class="btn-sm kill" data-kill="${p.pid}" data-name="${esc(p.name)}">KILL</button></td></tr>`).join("");
}
function renderAuth(sec){
  $("auth-fail").textContent=`${sec.failed_logins||0} fail`;
  const box=$("auth-box");
  if(!sec.available){ box.innerHTML=`<div class="note">🔒 ${esc(sec.note||"Security log unavailable")}</div>`; return; }
  if(!sec.events.length){ box.innerHTML=`<div class="note">No recent authentication events</div>`; return; }
  box.innerHTML=`<table class="data-table"><thead><tr><th>Time</th><th>Event</th><th>User</th><th>Source</th></tr></thead><tbody>
    ${sec.events.map(e=>`<tr><td>${fmtTime(e.time)}</td><td><span class="tag ${e.kind}">${esc(e.label)}</span></td>
      <td>${esc(e.user||"—")}</td><td>${esc(e.ip||"local")}</td></tr>`).join("")}</tbody></table>`;
}
function renderPorts(ports){
  $("port-count").textContent=ports.length;
  const tb=$("port-table").querySelector("tbody");
  if(!ports.length){ tb.innerHTML=`<tr><td colspan="5"><div class="note">No listening ports visible (try Administrator)</div></td></tr>`; return; }
  tb.innerHTML=ports.map(p=>`<tr><td>${p.port}</td><td>${p.proto}</td><td>${esc(p.address)}</td>
    <td>${esc(p.process||"—")}</td>
    <td><button class="btn-sm block" data-block-port="${p.port}" data-proto="${p.proto}">CLOSE</button></td></tr>`).join("");
}
function renderFirewall(rules){
  $("fw-count").textContent=rules.length;
  const tb=$("fw-table").querySelector("tbody");
  if(!rules.length){ tb.innerHTML=`<tr><td colspan="4"><div class="note">No blocks active</div></td></tr>`; return; }
  tb.innerHTML=rules.map(r=>`<tr><td><span class="tag ${r.type==="ip"?"fail":"listen"}">${r.type.toUpperCase()}</span></td>
    <td>${esc(r.value)}${r.proto?" / "+esc(r.proto):""}</td><td>${esc(r.note||"—")}</td>
    <td><button class="btn-sm unblock" data-unblock="${esc(r.name)}">UNBLOCK</button></td></tr>`).join("");
}

/* --------- Live traffic / flow monitor --------- */
function renderFlow(f){
  if(!f){ return; }
  $("flow-stats").innerHTML=`
    <div class="flow-card in"><span class="fc-label">PACKETS IN</span><span class="fc-val">${(f.pps_in||0).toLocaleString()}<small>/s</small></span></div>
    <div class="flow-card out"><span class="fc-label">PACKETS OUT</span><span class="fc-val">${(f.pps_out||0).toLocaleString()}<small>/s</small></span></div>
    <div class="flow-card"><span class="fc-label">INBOUND FLOWS</span><span class="fc-val">${f.inbound||0}</span></div>
    <div class="flow-card"><span class="fc-label">OUTBOUND FLOWS</span><span class="fc-val">${f.outbound||0}</span></div>
    <div class="flow-card"><span class="fc-label">EXTERNAL PEERS</span><span class="fc-val">${(f.top_talkers||[]).length}</span></div>`;
  const tb=$("talkers-table").querySelector("tbody");
  const t=f.top_talkers||[];
  if(!t.length){ tb.innerHTML=`<tr><td colspan="5"><div class="note">No external traffic right now</div></td></tr>`; return; }
  tb.innerHTML=t.map(x=>`<tr class="${x.in>0?"flag":""}"><td>${esc(x.ip)}</td><td>${esc(x.process||"—")}</td>
    <td>${x.in||0}${x.in>0?' <span class="tag ext">IN</span>':""}</td><td>${x.out||0}</td><td>${x.total||0}</td></tr>`).join("");
}

/* --------- System health / stability --------- */
function renderHealth(h){
  const box=$("health-box");
  $("health-count").textContent=(h&&h.crashes)||0;
  if(!h||!h.available){ box.innerHTML=`<div class="note">${esc((h&&h.note)||"Reading event logs…")}</div>`; return; }
  if(!h.events.length){ box.innerHTML=`<div class="note">✓ No crashes or stability faults recently</div>`; return; }
  box.innerHTML=`<table class="data-table"><thead><tr><th>Time</th><th>Event</th><th>Source</th></tr></thead><tbody>
    ${h.events.map(e=>`<tr><td>${fmtTime(e.time)}</td><td><span class="tag fail">#${e.id}</span> ${esc(e.message||"")}</td>
      <td>${esc(e.source||"—")}</td></tr>`).join("")}</tbody></table>`;
}

/* --------- Security posture / hardening --------- */
function renderPosture(p){
  if(!p) return;
  const g=p.grade||"—";
  const gb=$("posture-grade"); gb.textContent=g; gb.className="grade-badge g"+g;
  $("posture-pct").textContent=p.score;
  $("posture-list").innerHTML=(p.checks||[]).map(c=>`
    <div class="pcheck ${c.status}"><span class="pdot"></span>
      <span class="pname">${esc(c.name)}</span>
      <span class="pdetail">${esc(c.detail)}</span></div>`).join("");
}

/* --------- Endpoint protection (Windows Defender / AV) --------- */
function renderEPP(d){
  const grid=$("epp-grid"), badge=$("epp-badge"); if(!grid) return;
  if(!d||!d.available){
    badge.textContent="N/A"; badge.className="badge";
    grid.innerHTML=`<div class="note">${esc((d&&d.note)||"Endpoint protection status unavailable")}</div>`;
    return;
  }
  const on=(v)=>v?"on":"off", yn=(v)=>v?"ON":"OFF";
  const healthy=d.realtime&&d.antivirus&&d.service;
  badge.textContent=healthy?"● PROTECTED":"● ATTENTION";
  badge.className="badge "+(healthy?"epp-ok":"epp-warn");
  const age=(v,unit)=>v==null?"—":`${v} ${unit}${v===1?"":"s"}`;
  const items=[
    ["Real-time protection",on(d.realtime),yn(d.realtime)],
    ["Antivirus engine",on(d.antivirus),yn(d.antivirus)],
    ["Antispyware",on(d.antispyware),yn(d.antispyware)],
    ["Service running",on(d.service),yn(d.service)],
    ["Network inspection",on(d.nis),yn(d.nis)],
    ["Tamper protection",on(d.tamper),yn(d.tamper)],
  ];
  grid.innerHTML=items.map(([k,cls,v])=>`<div class="epp-item ${cls}">
    <span class="epp-dot"></span><span class="epp-k">${k}</span><span class="epp-v">${v}</span></div>`).join("")
    +`<div class="epp-ages">
        <span>Signatures: <b>${age(d.sig_age_days,"day")} old</b></span>
        <span>Quick scan: <b>${age(d.quick_scan_age_days,"day")} ago</b></span>
        <span>Full scan: <b>${age(d.full_scan_age_days,"day")} ago</b></span>
      </div>`;
}

/* --------- Threat intelligence / MITRE ATT&CK --------- */
function renderIntel(i){
  if(!i) return;
  $("intel-24h").textContent=`${i.last_24h||0} / 24h`;
  $("intel-kpis").innerHTML=[
    ["INCIDENTS", i.total_incidents||0],["ATTACKS/SCANS", i.attacks||0],
    ["AUTO-BLOCKED", i.blocked||0],["UNIQUE IPS", i.unique_ips||0],
    ["COUNTRIES", i.unique_countries||0],
  ].map(([k,v])=>`<div class="kpi"><span class="kpi-v">${v}</span><span class="kpi-k">${k}</span></div>`).join("");
  const cs=i.top_countries||[];
  $("intel-countries").innerHTML=cs.length?cs.map(c=>`
    <div class="crow"><span class="flag-emoji">${flagEmoji(c.code)}</span>
      <span class="cname">${esc(c.country)}</span><span class="ccount">${c.count}</span></div>`).join("")
    :`<div class="note">No attack origins yet</div>`;
  const ts=i.techniques||[];
  $("intel-attack").innerHTML=ts.length?ts.map(t=>`
    <div class="trow"><span class="tid">${esc(t.id)}</span>
      <span class="tname">${esc(t.name)}</span><span class="ccount">${t.count}</span></div>`).join("")
    :`<div class="note">No techniques observed yet</div>`;
}

/* --------- RansomwareGuard --------- */
function renderRansomware(rw){
  if(!rw) return;
  const box=$("rw-state-box"), st=$("rw-state"), sub=$("rw-sub"), live=$("rw-live");
  let cls="ok", label=rw.state||"PROTECTED", subtxt="No encryption behaviour detected";
  if(rw.enabled===false){ cls="off"; label="OFF"; subtxt="RansomwareGuard is disabled in Settings"; live.textContent="● OFF"; }
  else {
    live.textContent="● ARMED";
    if(rw.state==="NEUTRALIZED"){ cls="crit"; label="NEUTRALISED"; subtxt="Ransomware behaviour stopped — culprit process killed"; }
    else if(rw.state==="SUSPICIOUS"){ cls="warn"; label="SUSPICIOUS"; subtxt="Unusual encryption-like activity — investigating"; }
    else { cls="ok"; label="PROTECTED"; subtxt=`${rw.canary_count||0} decoy tripwires armed · auto-kill ${rw.auto_kill?"ON":"OFF"}`; }
  }
  box.className="rw-state-box "+cls; st.textContent=label; sub.textContent=subtxt;
  $("rw-tiles").innerHTML=[
    ["DECOY TRIPWIRES", rw.canary_count||0],
    ["AUTO-KILL", rw.auto_kill?"ON":"OFF"],
    ["WATCHED FOLDERS", (rw.folders||[]).length],
    ["INCIDENTS", (rw.incidents||[]).length],
  ].map(([k,v])=>`<div class="rw-tile"><span class="rt-v">${v}</span><span class="rt-k">${k}</span></div>`).join("");
  const sus=rw.suspects||[];
  $("rw-suspects").innerHTML = sus.length
    ? `<span class="rw-sus-title">Watching high disk-write processes:</span>`+sus.map(s=>`<span class="rw-sus">${esc(s.name)} <b>${s.mbps} MB/s</b></span>`).join("")
    : "";
  const tb=$("rw-table").querySelector("tbody"), inc=rw.incidents||[];
  if(!inc.length){ tb.innerHTML=`<tr><td colspan="4"><div class="note">No ransomware incidents — the guard is watching your files 24/7.</div></td></tr>`; }
  else tb.innerHTML=inc.map(i=>`<tr class="flag"><td>${esc(i.time_str||"")}</td>
    <td><div class="reasons">${esc((i.reasons||[]).join(" · "))}</div></td>
    <td>${esc(i.culprit||"—")}</td>
    <td><span class="threat-pill ${(i.killed&&i.killed.length)?"critical":"low"}">${esc(i.action||"—")}</span></td></tr>`).join("");
}

/* --------- Behaviour EDR (hidden / fileless threats) --------- */
function renderBehavior(b){
  if(!b) return;
  $("edr-count").textContent=b.count||0;
  const tb=$("edr-table").querySelector("tbody"), f=b.findings||[];
  if(!f.length){ tb.innerHTML=`<tr><td colspan="6"><div class="note">${b.enabled===false?"Behaviour EDR is disabled in Settings.":"✓ No hidden / fileless threats — watching process behaviour live."}</div></td></tr>`; return; }
  tb.innerHTML=f.map(x=>`<tr class="${x.severity==="critical"?"flag":""}">
    <td><span class="threat-pill ${x.severity}">${x.severity}</span></td>
    <td>${esc(x.name)}</td><td>${x.pid}</td>
    <td><span class="tid-pill">${esc(x.technique||"—")}</span></td>
    <td><div class="reasons">${esc(x.detail)}</div></td>
    <td>${x.action?`<span class="threat-pill ${String(x.action).includes("kill")?"critical":"low"}">${esc(x.action)}</span>`:`<button class="btn-sm kill" data-kill="${x.pid}" data-name="${esc(x.name)}">KILL</button>`}</td></tr>`).join("");
}

/* --------- System Diagnostics (silent killers, ranked) --------- */
function renderDiagnostics(d){
  if(!d) return;
  $("diag-count").textContent=d.count||0;
  const box=$("diag-list"), f=d.findings||[];
  if(!f.length){ box.innerHTML=`<div class="note">✓ No silent performance or stability issues — your system is healthy.</div>`; return; }
  box.innerHTML=f.map((x,i)=>`<div class="diag-item ${x.severity}">
    <div class="diag-rank">${i+1}</div>
    <div class="diag-body">
      <div class="diag-top"><span class="diag-title">${esc(x.title)}</span><span class="diag-impact">${esc(x.impact||"")}</span></div>
      <div class="diag-symptom">${esc(x.symptom||"")}</div>
      <div class="diag-detail">${esc(x.detail||"")}</div>
      <div class="diag-fix">🔧 ${esc(x.fix||"")}</div>
    </div></div>`).join("");
}

/* --------- Firewall profile enforcement --------- */
function renderFwProfiles(s){
  const box=$("fw-profiles"); if(!box) return;
  if(!s||!s.available){ box.innerHTML=""; return; }
  const chips=(s.profiles||[]).map(p=>`<span class="fw-chip ${p.enabled?"on":"off"}">${esc(p.name)} · ${p.enabled?"ON":"OFF"}</span>`).join("");
  const warn=s.all_on?"":`<button class="btn-sm block" data-fw-enable="1">ENABLE FIREWALL</button>`;
  const w=s.watchdog||{};
  const wd = w.tamper
    ? `<span class="fw-chip off">⚠ TAMPER — firewall disabled</span>`
    : `<span class="fw-chip on">● 24/7 WATCHDOG ACTIVE</span>`;
  const heals = w.heals ? `<span class="fw-wd-note">self-healed ${w.heals} rule(s)${w.last_heal?" · "+esc(w.last_heal):""}</span>` : "";
  box.innerHTML=`<div class="fw-prof-row">${chips}${warn}</div>
    <div class="fw-prof-row">${wd}${heals}</div>`;
}

/* --------- Unified Event Explorer (all logs / events) --------- */
const KIND_TAG={attack:"fail",recon:"other",block:"success",auth:"fail",system:"listen"};
let EV_FILTER="", EV_QUERY="";
const SEV_TAG={critical:"fail",high:"ext",medium:"other",low:"listen",info:"info"};
async function renderLog(){
  try{
    const qs=new URLSearchParams({limit:"250"});
    if(EV_FILTER) qs.set("kind",EV_FILTER);
    if(EV_QUERY) qs.set("q",EV_QUERY);
    const d=await api("/api/events?"+qs.toString());
    const ev=d.events||[];
    $("log-count").textContent=d.total||ev.length;
    const tb=$("log-table").querySelector("tbody");
    if(!ev.length){ tb.innerHTML=`<tr><td colspan="7"><div class="note">No events match this view — attacks, scans, blocks, logons and system faults all land here.</div></td></tr>`; return; }
    tb.innerHTML=ev.map(e=>{
      const act=e.action||"—";
      const actCls=String(act).includes("block")?"critical":"low";
      return `<tr><td>${esc(e.time_str||"")}</td>
        <td><span class="tag ${KIND_TAG[e.kind]||"other"}">${esc((e.kind||"").toUpperCase())}</span></td>
        <td><span class="tag ${SEV_TAG[e.severity]||"other"}">${esc(e.severity||"info")}</span></td>
        <td>${esc(e.source||"—")}</td>
        <td>${esc(e.location||"—")}</td>
        <td><div class="reasons">${esc(e.message||"—")}</div></td>
        <td>${act&&act!=="—"?`<span class="threat-pill ${actCls}">${esc(act)}</span>`:"—"}</td></tr>`;
    }).join("");
  }catch(_){}
}

/* ----------------------- Actions ----------------------- */
function flash(msg, ok=true){
  // lightweight inline toast for action results
  pushToast({ severity: ok?"high":"critical", title: ok?"✓ "+msg:"✗ "+msg, detail:"" }, false);
}
async function doBlockIP(ip){
  if(!confirm(`Block all traffic to/from ${ip} via Windows Firewall?`)) return;
  const r=await api("/api/firewall/block-ip",{ip,note:"blocked from dashboard"});
  flash(r.ok?r.message:r.error, r.ok); tick();
}
async function doBlockPort(port,proto){
  if(!confirm(`Block inbound ${proto} port ${port} (firewall)? This closes it to the network.`)) return;
  const r=await api("/api/firewall/block-port",{port,proto,note:"closed from dashboard"});
  flash(r.ok?r.message:r.error, r.ok); tick();
}
async function doKill(pid,name){
  if(!confirm(`Terminate process ${name} (PID ${pid})?`)) return;
  const r=await api("/api/process/kill",{pid:Number(pid)});
  flash(r.ok?r.message:r.error, r.ok); tick();
}
async function doUnblock(name){
  const r=await api("/api/firewall/remove",{name});
  flash(r.ok?r.message:r.error, r.ok); tick();
}
async function doEnableFw(){
  if(!confirm("Enable Windows Firewall on all profiles?")) return;
  const r=await api("/api/firewall/enable",{});
  flash(r.ok?r.message:r.error, r.ok); tick();
}
async function doTriage(id,verdict,title){
  let note="";
  if(verdict==="false_positive" || verdict==="benign")
    note=prompt("Resolution note (optional — why is this not a real threat?)")||"";
  openRows.add(id);   // keep the investigation drawer open after acting
  const r=await api("/api/triage",{id,verdict,title,note});
  if(r.ok){
    const msg=verdict==="reopen"?"Alert reopened"
      :verdict==="investigating"?"Investigation started"
      :"Alert closed · "+verdict.replace("_"," ");
    flash(msg,true);
  } else flash(r.error||"triage failed",false);
  tick();
}
function toggleInvestigate(id){
  if(openRows.has(id)) openRows.delete(id); else openRows.add(id);
  renderQueue(ALERT_CACHE);   // re-render from cache instantly (no fetch wait)
}
function setQueueFilter(f){
  QUEUE_FILTER=f;
  document.querySelectorAll(".qf").forEach(b=>b.classList.toggle("on",b.dataset.qfilter===f));
  renderQueue(ALERT_CACHE);
}
function setEventFilter(f){
  EV_FILTER=f;
  document.querySelectorAll(".ef").forEach(b=>b.classList.toggle("on",b.dataset.efilter===f));
  renderLog();
}
document.addEventListener("click",(e)=>{
  const t=e.target.closest("button"); if(!t) return;
  if(t.dataset.blockIp!==undefined) doBlockIP(t.dataset.blockIp);
  else if(t.dataset.blockPort!==undefined) doBlockPort(t.dataset.blockPort,t.dataset.proto);
  else if(t.dataset.kill!==undefined) doKill(t.dataset.kill,t.dataset.name);
  else if(t.dataset.unblock!==undefined) doUnblock(t.dataset.unblock);
  else if(t.dataset.fwEnable!==undefined) doEnableFw();
  else if(t.dataset.triage!==undefined) doTriage(t.dataset.triage,t.dataset.verdict,t.dataset.title);
  else if(t.dataset.qrow!==undefined) toggleInvestigate(t.dataset.qrow);
  else if(t.dataset.qfilter!==undefined) setQueueFilter(t.dataset.qfilter);
  else if(t.dataset.efilter!==undefined) setEventFilter(t.dataset.efilter);
});

/* ----------------------- Toasts / notifications ----------------------- */
let audioCtx;
function beep(){
  if(!notifPrefs.sound) return;
  try{
    audioCtx = audioCtx || new (window.AudioContext||window.webkitAudioContext)();
    const o=audioCtx.createOscillator(), g=audioCtx.createGain();
    o.connect(g); g.connect(audioCtx.destination);
    o.type="sine"; o.frequency.value=880; g.gain.value=0.05;
    o.start(); o.frequency.exponentialRampToValueAtTime(440, audioCtx.currentTime+0.18);
    g.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime+0.25);
    o.stop(audioCtx.currentTime+0.26);
  }catch(_){}
}
function pushToast(n, alert=true){
  const wrap=$("toast-wrap");
  const el=document.createElement("div");
  el.className="toast "+(n.severity==="critical"?"critical":"high");
  el.innerHTML=`<div class="t-title"><span class="t-sev">${n.severity.toUpperCase()}</span>${esc(n.title)}</div>
    ${n.detail?`<div class="t-detail">${esc(n.detail)}</div>`:""}`;
  el.onclick=()=>el.remove();
  wrap.appendChild(el);
  setTimeout(()=>el.remove(), 7000);
  if(alert){ beep(); browserNotify(n); }
}
function browserNotify(n){
  if(!notifPrefs.browser) return;
  if(!("Notification" in window)) return;
  if(Notification.permission==="granted") new Notification("BugSniper SOC — "+n.title, { body:n.detail||"" });
}
async function pollNotifications(){
  try{
    const d=await api(`/api/notifications?after=${lastNotifTs}`);
    for(const n of d.items){ lastNotifTs=Math.max(lastNotifTs,n.ts); pushToast(n,true); }
  }catch(_){}
}

/* ----------------------- Settings ----------------------- */
async function loadSettings(){
  const s=await api("/api/settings");
  $("email-enabled").checked=s.email.enabled;
  $("smtp-host").value=s.email.smtp_host||""; $("smtp-port").value=s.email.smtp_port||"";
  $("smtp-user").value=s.email.username||""; $("smtp-pass").value=s.email.password||"";
  $("from-addr").value=s.email.from_addr||""; $("to-addr").value=s.email.to_addr||"";
  $("min-sev").value=s.email.min_severity||"high";
  const det=s.detection||{};
  $("auto-block").checked=!!det.auto_block;
  $("auto-sev").value=det.auto_block_severity||"high";
  $("auto-mins").value=det.auto_block_minutes??60;
  $("d-recon").value=det.recon_ports??2; $("d-portscan").value=det.portscan_ports??6;
  $("d-bruteforce").value=det.bruteforce_failed??4; $("d-flood").value=det.flood_conns??25;
  const rw=s.ransomware||{};
  $("rw-enabled").checked=rw.enabled!==false; $("rw-autokill").checked=rw.auto_kill!==false;
  $("rw-desktop").checked=rw.canary_desktop!==false;
  const bh=s.behavior||{};
  $("beh-enabled").checked=bh.enabled!==false; $("beh-autokill").checked=bh.auto_kill_critical!==false;
}
function buildSettingsPatch(){
  return {
    email:{ enabled:$("email-enabled").checked, smtp_host:$("smtp-host").value.trim(),
      smtp_port:Number($("smtp-port").value)||587, username:$("smtp-user").value.trim(),
      password:$("smtp-pass").value, from_addr:$("from-addr").value.trim(),
      to_addr:$("to-addr").value.trim(), min_severity:$("min-sev").value },
    detection:{ auto_block:$("auto-block").checked, auto_block_severity:$("auto-sev").value,
      auto_block_minutes:Math.max(0,Number($("auto-mins").value)||0),
      recon_ports:Number($("d-recon").value)||2, portscan_ports:Number($("d-portscan").value)||6,
      bruteforce_failed:Number($("d-bruteforce").value)||4, flood_conns:Number($("d-flood").value)||25 },
    ransomware:{ enabled:$("rw-enabled").checked, auto_kill:$("rw-autokill").checked,
      canary_desktop:$("rw-desktop").checked },
    behavior:{ enabled:$("beh-enabled").checked, auto_kill_critical:$("beh-autokill").checked },
  };
}
async function saveSettings(){
  const m=$("settings-msg"); m.className="settings-msg"; m.textContent="Saving…";
  try{
    const r=await api("/api/settings", buildSettingsPatch());
    if(r && r.ok){
      m.className="settings-msg ok"; m.textContent="✓ Settings saved and applied.";
      flash("Settings saved", true);
      setTimeout(()=>{ m.textContent=""; closeSettings(); }, 900);
    } else {
      m.className="settings-msg err"; m.textContent="✗ Save failed — please try again.";
    }
  }catch(_){ m.className="settings-msg err"; m.textContent="✗ Could not reach the server."; }
}
async function testEmail(){
  const m=$("settings-msg"); m.className="settings-msg"; m.textContent="Saving + sending test email…";
  try{
    await api("/api/settings", buildSettingsPatch());
    const r=await api("/api/email/test");
    m.className="settings-msg "+(r.ok?"ok":"err");
    m.textContent=r.ok?"✓ Test email sent — check your inbox.":"✗ "+(r.message||"failed");
  }catch(_){ m.className="settings-msg err"; m.textContent="✗ Could not reach the server."; }
}
function openSettings(){ $("settings-modal").hidden=false; loadSettings(); }
function closeSettings(){ $("settings-modal").hidden=true; }

/* ----------------------- Poll loop ----------------------- */
function setConn(online){
  const el=$("conn-state"); el.classList.toggle("online",online); el.classList.toggle("offline",!online);
  $("conn-label").textContent=online?"LIVE":"OFFLINE";
}
async function tick(){
  try{
    const r=await fetch("/api/snapshot",{cache:"no-store"});
    if(!r.ok) throw new Error(r.status);
    const d=await r.json();
    setConn(true);
    renderHost(d.host); renderAdmin(d.is_admin); renderThreat(d.threat); renderVitals(d.metrics);
    pushChart(perfChart,d.history.slice(-MAX_POINTS),["cpu","mem"]);
    pushChart(netChart,d.history.slice(-MAX_POINTS),["down","up"]);
    renderTriageBar(d.triage); renderQueue(d.alert_history);
    const openN=(d.triage&&d.triage.open!=null)?d.triage.open:d.alerts.length;
    $("alert-count").textContent=`${openN} open`;
    const nb=$("side-alert-badge"); if(nb){ nb.textContent=openN; nb.classList.toggle("zero",!openN); }
    renderAttackers(d.attackers||[]); renderRadar(d.attackers||[]);
    renderConnections(d.connections); renderProcesses(d.processes);
    renderAuth(d.security); renderPorts(d.listening);
    renderFlow(d.flow); renderHealth(d.health);
    renderPosture(d.posture); renderEPP(d.defender); renderIntel(d.intel); renderFwProfiles(d.firewall_status);
    renderRansomware(d.ransomware); renderBehavior(d.behavior); renderDiagnostics(d.diagnostics);
    const fw=await api("/api/firewall/rules"); renderFirewall(fw.rules||[]);
    renderLog();
    $("sb-right").textContent="last sync "+new Date().toLocaleTimeString();
    $("sb-left").textContent=`BugSniper SOC · ${d.host.hostname} · ${d.connections.total} conns · ${(d.attackers||[]).length} attackers · ${d.is_admin?"ADMIN":"LIMITED"}`;
  }catch(e){ setConn(false); }
}
function startClock(){ const u=()=>$("clock").textContent=new Date().toLocaleTimeString([],{hour12:false}); u(); setInterval(u,1000); }

/* ----------------------- Views (sidebar = separate pages) ------------- */
const VIEWS=["dashboard","alerts","map","ransomware","edr","diagnostics","traffic",
  "network","processes","auth","health","posture","intel","events","firewall"];
let CURRENT_VIEW="dashboard";
function switchView(name){
  if(!VIEWS.includes(name)) name="dashboard";
  CURRENT_VIEW=name;
  VIEWS.forEach(v=>{ const el=$("view-"+v); if(el) el.hidden=(v!==name); });
  document.querySelectorAll(".side-item").forEach(b=>b.classList.toggle("on",b.dataset.view===name));
  if(name==="map" && map) setTimeout(()=>map.invalidateSize(),60);
  if(name==="dashboard") setTimeout(()=>{ perfChart&&perfChart.resize(); netChart&&netChart.resize(); },60);
  if(name==="alerts") renderQueue(ALERT_CACHE);
}

window.addEventListener("DOMContentLoaded",()=>{
  initCharts(); initMap(); startClock();
  $("open-settings").onclick=openSettings;
  $("close-settings").onclick=closeSettings;
  $("settings-modal").onclick=(e)=>{ if(e.target.id==="settings-modal") closeSettings(); };
  $("save-settings").onclick=saveSettings;
  $("test-email").onclick=testEmail;
  document.querySelectorAll(".side-item").forEach(b=>b.onclick=()=>switchView(b.dataset.view));
  let evTimer;
  const evSearch=$("ev-search");
  if(evSearch) evSearch.addEventListener("input",()=>{
    clearTimeout(evTimer);
    evTimer=setTimeout(()=>{ EV_QUERY=evSearch.value.trim(); renderLog(); },300);
  });
  loadSettings();
  tick(); setInterval(tick,POLL_MS);
  // NOTE: automatic alert pop-up notifications are intentionally disabled — all
  // alerts live in the Alert Queue page. Toasts are used only to confirm
  // analyst actions (block / kill / triage).
});
