/* The page around the map. With an API next to it, shows your data; without one (or with ?demo), shows sample data. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const MINUTES = { "15m": 15, "1h": 60, "24h": 1440 };
  const state = { source: "all", range: "15m", privacy: false, enforced: false, demo: new URLSearchParams(location.search).has("demo"), turn: 0 };
  const names = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(["en"], { type: "region" }) : null;
  const countryName = (cc) => { try { return (names && names.of(cc)) || cc; } catch { return cc || "Unknown"; } };
  const mask = (ip) => (state.privacy ? String(ip).replace(/\.\d+$/, ".x") : ip);

  // ---- sample data: invented events from documentation-only address ranges (RFC 5737) ----
  const sample = (() => {
    const lands = ["US", "CN", "NL", "RU", "DE", "BR", "IN", "SG", "VN", "FR", "KR", "ID"], ports = [22, 22, 23, 445, 3389, 80, 443, 8080, 5900, 6379, 3306, 1433];
    const nets = ["192.0.2.", "198.51.100.", "203.0.113."], pick = (a) => a[Math.floor(Math.random() * a.length)];
    const hosts = Array.from({ length: 70 }, (_, i) => ({ src_ip: nets[i % 3] + (1 + Math.floor(Math.random() * 253)), country: pick(lands), favorite: pick(ports) }));
    const make = (ts) => {
      const h = hosts[Math.floor(Math.random() ** 2 * hosts.length)], source = Math.random() < 0.55 ? "house" : "vps", r = Math.random();
      const kind = r < 0.86 ? "block" : r < 0.94 ? (source === "vps" ? "ssh" : "snort") : source === "vps" ? "f2b" : "block";
      return { ts, source, kind, src_ip: h.src_ip, country: h.country, lat: null, lon: null, dst_port: kind === "ssh" || kind === "f2b" ? 22 : Math.random() < 0.7 ? h.favorite : pick(ports), proto: "tcp",
        level: kind === "f2b" ? "HIGH" : kind !== "block" ? "MEDIUM" : Math.random() < 0.1 ? "MEDIUM" : "LOW" };
    };
    let all = null;
    return () => {
      const now = Date.now() / 1000;
      if (!all) all = Array.from({ length: 2600 }, () => make(now - 86400 * Math.random() ** 2.2));
      for (let i = 0; i < 3; i++) all.push(make(now - Math.random() * 5));
      all = all.filter((e) => e.ts > now - 86400).sort((a, b) => a.ts - b.ts);
      return all;
    };
  })();
  function tally(events, by) {
    const counts = new Map();
    for (const e of events) { const k = by === "ip" ? e.src_ip : by === "port" ? e.dst_port : e.country; if (k != null && k !== "") counts.set(k, (counts.get(k) || 0) + 1); }
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([key, count]) => ({ key, count }));
  }

  async function get(path) {
    const r = await fetch(path, { cache: "no-store" });
    if (!r.ok || !(r.headers.get("content-type") || "").includes("json")) throw Object.assign(new Error(`HTTP ${r.status}`), { missing: r.status === 404 || r.ok });
    return r.json();
  }

  const engine = new window.ThreatVectorEngine({
    mapCanvas: $("map"), mapWrap: $("mapwrap"), timelineCanvas: $("tl"), timelineWrap: $("tlwrap"), flowCanvas: $("flow"), tickerEl: $("ticker"), hudFlightEl: $("cFlight"), hudQueueEl: $("cQueue"),
    hudQueueBoxEl: $("cQueueBox"), hudBlockedEl: $("cBlocked"), modeChipEl: $("modeChip"), modeTxtEl: $("modeTxt"), clockEl: $("clock"), playBtnEl: $("play"), playPathEl: $("playPath"), timelineLeftLblEl: $("tlL"),
    flowSubEl: $("flowNote"), onSelectIp: openIp,
  });

  function table(id, head, rows) {
    const t = $(id), line = (tag, cells) => { const tr = document.createElement("tr"); for (const c of cells) { const td = document.createElement(tag); td.append(c instanceof Node ? c : String(c)); tr.append(td); } return tr; };
    t.replaceChildren(line("th", [head, "Blocked"]), ...(rows.length ? rows : [["Nothing in this window", ""]]).map((r) => line("td", r)));
  }
  function tables(ip, country, port) {
    table("ip", "Address", ip.map((x) => { const b = document.createElement("button"); b.textContent = mask(x.key); b.onclick = () => openIp(x.key); return [b, x.count.toLocaleString()]; }));
    table("country", "Country", country.map((x) => [countryName(x.key), x.count.toLocaleString()]));
    table("port", "Port", port.map((x) => [x.key, x.count.toLocaleString()]));
  }

  async function openIp(ip) {
    const d = $("detail");
    let facts;
    try {
      if (state.demo) { const mine = sample().filter((e) => e.src_ip === ip || mask(e.src_ip) === ip); facts = { Address: mask(ip), Country: countryName(mine[0]?.country), "Blocked in 24 hours": mine.length, Ports: [...new Set(mine.map((e) => e.dst_port))].join(", ") }; }
      else { const x = await get(`api/ip/${encodeURIComponent(ip)}?privacy=${state.privacy}`); facts = Object.fromEntries(Object.entries(x).filter(([k, v]) => v != null && typeof v !== "object" && !k.startsWith("privacy")).map(([k, v]) => [k.replaceAll("_", " "), v])); }
    } catch (e) { facts = { Error: e.message }; }
    const h = document.createElement("h2"), dl = document.createElement("dl"), close = document.createElement("button");
    h.textContent = "Source"; close.textContent = "Close"; close.onclick = () => d.close();
    for (const [k, v] of Object.entries(facts)) { const dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = k; dd.textContent = v; dl.append(dt, dd); }
    d.replaceChildren(h, dl, close); if (!d.open) d.showModal();
  }

  async function refresh() {
    const turn = ++state.turn, minutes = MINUTES[state.range];
    try {
      if (!state.demo) {
        const q = `source=${state.source}&privacy=${state.privacy}`, win = state.range === "24h" ? "24h" : "1h";
        const [live, ...top] = await Promise.all([get(`api/live?minutes=${minutes}&limit=2000&${q}`), ...["ip", "country", "port"].map((by) => get(`api/top?window=${win}&by=${by}&limit=8&${q}`))]);
        if (turn !== state.turn) return;
        if (live.privacy_enforced && !state.enforced) { state.enforced = state.privacy = true; $("privacy").setAttribute("aria-pressed", "true"); $("privacy").disabled = true; engine.setPrivacy(true); }
        engine.setEvents(live.events, { total: live.total, truncated: live.truncated });
        tables(...top.map((t) => t.items.map((x) => ({ key: x.key ?? x.ip ?? x.country ?? x.dst_port ?? x.port, count: x.count ?? x.hits ?? 0 }))));
        $("status").textContent = `${live.total.toLocaleString()} blocked in this window`;
      }
    } catch (e) {
      if (turn !== state.turn) return;
      if (e.missing) state.demo = true; // no API here: a static host, so show the sample
      else { engine.setLiveError(true); tables([], [], []); $("status").textContent = "The API did not answer. Nothing shown is current."; }
    }
    if (state.demo) {
      const events = sample().filter((e) => e.ts > Date.now() / 1000 - minutes * 60 && (state.source === "all" || e.source === state.source));
      engine.setEvents(events, { total: events.length });
      tables(tally(events, "ip"), tally(events, "country"), tally(events, "port"));
      $("status").textContent = `${events.length.toLocaleString()} sample events in this window`; $("banner").hidden = false;
    }
  }

  $("source").onchange = (e) => { state.source = e.target.value; engine.setSource(state.source); refresh(); };
  $("range").onchange = (e) => { state.range = e.target.value; engine.setRange(state.range); refresh(); };
  $("privacy").onclick = () => { state.privacy = !state.privacy; $("privacy").setAttribute("aria-pressed", String(state.privacy)); engine.setPrivacy(state.privacy); refresh(); };
  (async () => {
    engine.setRange(state.range);
    if (!state.demo) try { engine.setTargets((await get("api/config")).targets); } catch { /* refresh() reports it */ }
    await refresh();
    setInterval(() => { if (!document.hidden) refresh(); }, 10000);
  })();
})();
