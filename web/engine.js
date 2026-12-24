/* Threat Vector Canvas 2D holographic map, shield-dome deflection, timeline scrubber, and particle flow engine. */
(function (global) {
  "use strict";

  const SEV = [
    { n: "Low", rgb: [16, 194, 253] },
    { n: "Medium", rgb: [255, 181, 71] },
    { n: "High", rgb: [255, 77, 122] },
  ];

  const SENSITIVE_PORTS = new Set([22, 23, 445, 3389, 5900, 8291, 2375, 6379, 1433, 3306]);
  const RANGES = {
    "15m": { ms: 15 * 60000, dur: 7000, buckets: 30, lbl: "-15m" },
    "1h": { ms: 60 * 60000, dur: 9000, buckets: 60, lbl: "-1h" },
    "24h": { ms: 86400000, dur: 16000, buckets: 96, lbl: "-24h" },
  };

  // Fallback centroids when an API event has country code without lat/lon.
  const COUNTRY_CENTROIDS = {
    US: [39.5, -98], CN: [33.5, 111], NL: [52.3, 5.3], RU: [56, 40], DE: [51, 10],
    GB: [53, -1.5], SG: [1.35, 103.8], IN: [21, 78], BR: [-12, -50], KR: [36.5, 127.8],
    VN: [16, 107], FR: [46.5, 2.5], HK: [22.3, 114.2], BG: [42.7, 25.3], IR: [32.5, 54],
    UA: [49, 32], TW: [23.7, 121], JP: [36.5, 138.5], ID: [-2, 113], TR: [39, 35],
    AU: [-25, 134], CA: [53, -100], PL: [52, 19.5], RO: [46, 25], IT: [42.5, 12.5],
    ES: [40, -4], MX: [23, -102], AR: [-34, -64], ZA: [-29, 24], EG: [26.5, 30],
    NG: [9.5, 8], CO: [4.5, -73.5], SE: [62, 16], PK: [30, 70],
  };

  const LAT0 = 12;
  const LAT_N = 80;
  const LAT_S = -58;
  const LON0 = -22;
  const TILT = 0.78;
  const R_SH = 0.048;
  const CAP = 48;
  const DOT_BUCKETS = 8;
  const MASK_W = 720;
  const MASK_H = 288;

  const PLAY_PATH = "M4 2.5v11l9-5.5z";
  const PAUSE_PATH = "M4 2.5h3v11H4zM9 2.5h3v11H9z";

  const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
  const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  const isBlockedKind = (kind) => kind === "block" || kind === "f2b";

  function mulberry32(seed) {
    let a = seed;
    return function () {
      a |= 0;
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function wrapLon(lon) {
    let l = lon - LON0;
    if (l > 180) l -= 360;
    if (l < -180) l += 360;
    return l;
  }

  function toPlane(lat, lon) {
    return [wrapLon(lon) / 180, -(lat - LAT0) / 180];
  }

  function roundRectPath(g, x, y, w, h, r) {
    if (typeof g.roundRect === "function") {
      g.beginPath();
      g.roundRect(x, y, w, h, r);
    } else {
      g.beginPath();
      g.rect(x, y, w, h);
    }
  }

  function decodeLandMask(b64) {
    if (!b64 || typeof atob !== "function") return null;
    try {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    } catch (_) {
      return null;
    }
  }

  function makeSprite(rgb, core) {
    const c = document.createElement("canvas");
    c.width = 64;
    c.height = 64;
    const g = c.getContext ? c.getContext("2d") : null;
    if (!g) return c;
    const r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    if (core) {
      r.addColorStop(0, "rgba(255,255,255,1)");
      r.addColorStop(0.12, rgba(rgb, 0.95));
      r.addColorStop(0.35, rgba(rgb, 0.32));
    } else {
      r.addColorStop(0, rgba(rgb, 0.7));
      r.addColorStop(0.35, rgba(rgb, 0.22));
    }
    r.addColorStop(1, rgba(rgb, 0));
    g.fillStyle = r;
    g.fillRect(0, 0, 64, 64);
    return c;
  }

  function bez(k, u) {
    const cx = (k.x0 + k.x1) / 2;
    const mu = 1 - u;
    const x = mu * mu * mu * k.x0 + 3 * mu * mu * u * cx + 3 * mu * u * u * cx + u * u * u * k.x1;
    const y = mu * mu * mu * k.y0 + 3 * mu * mu * u * k.y0 + 3 * mu * u * u * k.y1 + u * u * u * k.y1;
    return [x, y];
  }

  function hhmmss(t) {
    if (!t) return "--:--:--";
    const d = new Date(t);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toLocaleTimeString("en-US", { hour12: false });
  }

  function maskIp(ip, privacy) {
    if (!ip) return "unknown";
    const s = String(ip).trim();
    if (!s) return "unknown";
    if (!privacy) return s;
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.[xX]$/.test(s)) {
      return s.slice(0, -1) + "x";
    }
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) {
      return s.replace(/\.\d+$/, ".x");
    }
    if (s.includes(":")) {
      if (/::[xX]$/.test(s)) return s.slice(0, -1) + "x";
      const halves = s.split("::");
      if (halves.length <= 2) {
        const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
        const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
        const fill = halves.length === 2 ? Math.max(0, 8 - (left.length + right.length)) : 0;
        const full = [...left, ...Array(fill).fill("0"), ...right];
        if (full.length >= 3) {
          const prefix = full.slice(0, 3).map((g) => {
            const n = parseInt(g, 16);
            return Number.isFinite(n) ? n.toString(16) : g.toLowerCase();
          });
          while (prefix.length && prefix[prefix.length - 1] === "0") prefix.pop();
          return prefix.length ? `${prefix.join(":")}::x` : "::x";
        }
      }
      return "xxxx:xxxx::x";
    }
    return "xxx.xxx.xxx.x";
  }

  class ThreatVectorEngine {
    constructor(opts) {
      this.els = opts || {};
      this.fx = mulberry32(77);
      this.rm = Boolean(
        typeof global.matchMedia === "function" && global.matchMedia("(prefers-reduced-motion: reduce)").matches
      );

      this.mapCv = this.els.mapCanvas;
      this.mctx = this.mapCv && this.mapCv.getContext ? this.mapCv.getContext("2d") : null;
      this.baseCv = document.createElement("canvas");
      this.bctx = this.baseCv.getContext ? this.baseCv.getContext("2d") : null;
      this.tlCv = this.els.timelineCanvas;
      this.tctx = this.tlCv && this.tlCv.getContext ? this.tlCv.getContext("2d") : null;
      this.flCv = this.els.flowCanvas;
      this.fctx = this.flCv && this.flCv.getContext ? this.flCv.getContext("2d") : null;

      this.SPR = SEV.map((s) => makeSprite(s.rgb, true));
      this.SOFT = SEV.map((s) => makeSprite(s.rgb, false));
      this.maskBytes = decodeLandMask(global.THREAT_VECTOR_LANDMASK || "");

      this.rawTargets = {
        house: { id: "house", name: "HOUSE", sub: "Home edge", lat: 39.8283, lon: -98.5795 },
        vps: { id: "vps", name: "VPS", sub: "Cloud edge", lat: 50.1109, lon: 8.6821 },
      };
      this.NP = [];
      this.DOTS = [];
      this.dotBuckets = Array.from({ length: DOT_BUCKETS }, () => []);

      this.cam = { tilt: this.rm ? TILT : 0.25, yaw: 0, D: 2.6, scale: 1, cx: 0, cy: 0 };
      this.introA = this.rm ? 1 : 0;
      this.MW = 960;
      this.MH = 480;
      this.TW = 800;
      this.TH = 64;
      this.FW = 640;
      this.FH = 300;
      this.DPR = 1;
      this.baseKey = "";

      this.T = 0;
      this.S = {
        source: "all",
        range: "15m",
        privacy: false,
        mode: "idle",
        playing: false,
        rt: 0,
        emit: 0,
        win: [],
        allEvents: [],
        truncated: false,
        total: 0,
        liveError: false,
        blocked: 0,
        nextIdle: 900,
        lastTick: 0,
        tickDirty: false,
        nowMs: Date.now(),
      };
      this.targets = this._effectiveTargets();

      this.arcs = [];
      this.impacts = [];
      this.sparks = [];
      this.ripples = [];
      this.tags = [];
      this.launches = [];
      this.pend = new Map();
      this.lastSpawn = new Map();
      this.queued = 0;
      this.tickerRows = [];
      this.tlB = [];
      this.FL = null;
      this.PW = 56;
      this.visible = { map: true, flow: true };
      this.rafId = 0;
      this.destroyed = false;

      this._rebuildNodesAndDots();
      this._bindInteractions();
      this.resize();
      this._startLoop();
    }

    _land(lat, lon) {
      if (!this.maskBytes) return 0;
      const x = Math.floor((lon + 180) * 2);
      const y = Math.floor((84 - lat) * 2);
      if (x < 0 || x >= MASK_W || y < 0 || y >= MASK_H) return 0;
      const i = y * MASK_W + x;
      return (this.maskBytes[i >> 3] >> (i & 7)) & 1;
    }

    _P(x, h, z) {
      const cy = Math.cos(this.cam.yaw);
      const sy = Math.sin(this.cam.yaw);
      const X = x * cy - z * sy;
      const Z = x * sy + z * cy;
      const ct = Math.cos(this.cam.tilt);
      const st = Math.sin(this.cam.tilt);
      const yv = Z * ct - h * st;
      const dep = this.cam.D - Z * st - h * ct;
      const f = this.cam.D / dep;
      return [this.cam.cx + X * f * this.cam.scale, this.cam.cy + yv * f * this.cam.scale, f];
    }

    _fit() {
      this.cam.cx = 0;
      this.cam.cy = 0;
      this.cam.scale = 1;
      const zN = toPlane(LAT_N, 0)[1];
      const zS = toPlane(LAT_S, 0)[1];
      let x0 = 1e9;
      let x1 = -1e9;
      let y0 = 1e9;
      let y1 = -1e9;
      for (const [x, z] of [
        [-1, zN],
        [1, zN],
        [-1, zS],
        [1, zS],
      ]) {
        const p = this._P(x, 0, z);
        x0 = Math.min(x0, p[0]);
        x1 = Math.max(x1, p[0]);
        y0 = Math.min(y0, p[1]);
        y1 = Math.max(y1, p[1]);
      }
      const top = this.MH * 0.13;
      const sc = Math.min((this.MW * 1.2) / (x1 - x0), (this.MH - top) / (y1 - y0));
      this.cam.scale = sc;
      this.cam.cx = this.MW / 2 - ((x0 + x1) / 2) * sc;
      this.cam.cy = top + (this.MH - top) / 2 - ((y0 + y1) / 2) * sc;
      if (this.MW < 640) {
        this.cam.scale = sc * 2.3;
        this.cam.cx = this.MW / 2 - ((x0 + x1) / 2) * this.cam.scale + 0.42 * this.cam.scale;
        this.cam.cy = this.MH * 0.62 - ((y0 + y1) / 2) * this.cam.scale;
      }
    }

    _rebuildNodesAndDots() {
      this.NP = this.targets.map((n) => {
        const [x, z] = toPlane(n.lat, n.lon);
        return { x, z, heat: [0, 0, 0], hits: 0, flash: 0 };
      });
      this.DOTS = [];
      this.dotBuckets = Array.from({ length: DOT_BUCKETS }, () => []);
      const step = 1.0;
      for (let lat = LAT_N; lat >= LAT_S; lat -= step) {
        for (let lon = -180 + step / 2; lon < 180; lon += step) {
          if (Math.abs(wrapLon(lon)) > 176) continue;
          if (!this._land(lat, lon)) continue;
          const [x, z] = toPlane(lat, lon);
          let b = 0;
          for (const n of this.targets) {
            const d2 = (lat - n.lat) ** 2 + ((lon - n.lon) * Math.cos((lat * Math.PI) / 180)) ** 2;
            b = Math.max(b, Math.exp(-d2 / 420));
          }
          this.DOTS.push({ x, z, b, lat });
        }
      }
      for (const d of this.DOTS) {
        const fog = 0.5 + 0.5 * clamp(((d.lat - LAT_S) / (LAT_N - LAT_S)) * -1 + 1, 0, 1);
        const a = (0.26 + 0.6 * d.b) * fog;
        const bi = clamp(Math.floor((a / 0.8) * DOT_BUCKETS), 0, DOT_BUCKETS - 1);
        this.dotBuckets[bi].push(d);
      }
      this.baseKey = "";
    }

    _effectiveTargets() {
      const h = (this.rawTargets && this.rawTargets.house) || {};
      const v = (this.rawTargets && this.rawTargets.vps) || {};
      if (this.S && this.S.privacy) {
        return [
          { id: "house", name: "HOUSE", sub: "US edge (masked)", lat: 39.8283, lon: -98.5795 },
          { id: "vps", name: "VPS", sub: "Cloud edge (masked)", lat: 39.0, lon: -114.0 },
        ];
      }
      return [
        {
          id: "house",
          name: "HOUSE",
          sub: h.sub || "Home edge",
          lat: Number.isFinite(Number(h.lat)) ? Number(h.lat) : 39.8283,
          lon: Number.isFinite(Number(h.lon)) ? Number(h.lon) : -98.5795,
        },
        {
          id: "vps",
          name: "VPS",
          sub: v.sub || "Cloud edge",
          lat: Number.isFinite(Number(v.lat)) ? Number(v.lat) : 50.1109,
          lon: Number.isFinite(Number(v.lon)) ? Number(v.lon) : 8.6821,
        },
      ];
    }

    setTargets(cfgTargets) {
      if (!cfgTargets || typeof cfgTargets !== "object" || Array.isArray(cfgTargets)) return;
      const house = cfgTargets.house && typeof cfgTargets.house === "object" ? cfgTargets.house : {};
      const vps = cfgTargets.vps && typeof cfgTargets.vps === "object" ? cfgTargets.vps : {};
      this.rawTargets = {
        house: {
          id: "house",
          name: "HOUSE",
          sub: house.label || "Home edge",
          lat: Number.isFinite(Number(house.lat)) ? Number(house.lat) : 39.8283,
          lon: Number.isFinite(Number(house.lon)) ? Number(house.lon) : -98.5795,
        },
        vps: {
          id: "vps",
          name: "VPS",
          sub: vps.label || "Cloud edge",
          lat: Number.isFinite(Number(vps.lat)) ? Number(vps.lat) : 50.1109,
          lon: Number.isFinite(Number(vps.lon)) ? Number(vps.lon) : 8.6821,
        },
      };
      this.targets = this._effectiveTargets();
      this._rebuildNodesAndDots();
    }

    setPrivacy(on) {
      this.S.privacy = Boolean(on);
      this.targets = this._effectiveTargets();
      this.arcs = [];
      this.impacts = [];
      this.ripples = [];
      this.sparks = [];
      this.launches = [];
      this.tags = [];
      this.pend.clear();
      this.queued = 0;
      this._rebuildNodesAndDots();
      this._renderTicker(true);
    }

    setSource(src) {
      this.S.source = src || "all";
      this._syncWindowData();
      if (this.S.mode === "replay") this.startReplay();
    }

    setRange(range) {
      this.S.range = RANGES[range] ? range : "15m";
      this._syncWindowData();
    }

    setLiveError(isErr) {
      this.S.liveError = Boolean(isErr);
      if (isErr) {
        this.S.allEvents = [];
        this.S.win = [];
        this.S.truncated = false;
        this.S.total = 0;
        this.S.mode = "idle";
        this.S.playing = false;
        this.S.rt = 0;
        this.S.emit = 0;
        this.S.blocked = 0;
        this.arcs = [];
        this.impacts = [];
        this.ripples = [];
        this.sparks = [];
        this.tags = [];
        this.launches = [];
        this.pend.clear();
        this.lastSpawn.clear();
        this.queued = 0;
        this.NP.forEach((n) => {
          n.hits = 0;
          n.heat = [0, 0, 0];
          n.flash = 0;
        });
        this.tickerRows = [];
        this._renderTicker(true);
        this._updateTimelineData();
        this._updateFlowData();
        this._setPlayIcon();
        this._tickHud();
      }
    }

    setEvents(rawEvents, meta) {
      const m = meta || {};
      this.S.liveError = false;
      this.S.truncated = Boolean(m.truncated);
      this.S.total = Number(m.total ?? (rawEvents ? rawEvents.length : 0));
      this.S.nowMs = Date.now();

      const norm = [];
      (rawEvents || []).forEach((ev) => {
        if (!ev || typeof ev !== "object" || Array.isArray(ev)) return;
        const edge = ev.source === "house" ? 0 : 1;
        const sev = ev.level === "HIGH" ? 2 : ev.level === "MEDIUM" ? 1 : 0;
        const cc = ev.country && String(ev.country).trim() ? String(ev.country).trim().toUpperCase() : "??";
        let lat = ev.lat != null ? Number(ev.lat) : null;
        let lon = ev.lon != null ? Number(ev.lon) : null;
        if ((lat == null || lon == null || !Number.isFinite(lat) || !Number.isFinite(lon)) && COUNTRY_CENTROIDS[cc]) {
          lat = COUNTRY_CENTROIDS[cc][0];
          lon = COUNTRY_CENTROIDS[cc][1];
        }
        norm.push({
          t: Number(ev.ts || 0) * 1000,
          lat,
          lon,
          cc,
          ip: ev.src_ip || "",
          port: ev.dst_port != null ? Number(ev.dst_port) : 0,
          proto: ev.proto || "tcp",
          kind: ev.kind || "block",
          sev,
          edge,
          raw: ev,
        });
      });

      norm.sort((a, b) => a.t - b.t);
      this.S.allEvents = norm;
      this._syncWindowData();
      if (this.S.mode === "idle" && this.S.win.length && !this.arcs.length && !this.tickerRows.length) {
        this.S.win.slice(-5).forEach((e) => this._pushTicker(e));
        this._renderTicker(true);
      }
    }

    _syncWindowData() {
      const R = RANGES[this.S.range];
      const cutoff = this.S.nowMs - R.ms;
      this.S.win = this.S.allEvents.filter((e) => {
        if (e.t && e.t < cutoff) return false;
        if (this.S.source === "house" && e.edge !== 0) return false;
        if (this.S.source === "vps" && e.edge !== 1) return false;
        return true;
      });
      this._updateTimelineData();
      this._updateFlowData();
    }

    startReplay() {
      this._syncWindowData();
      this.S.mode = "replay";
      this.S.playing = true;
      this.S.rt = 0;
      this.S.emit = 0;
      this.S.blocked = 0;
      this.pend.clear();
      this.queued = 0;
      this.arcs = [];
      this.NP.forEach((n) => {
        n.hits = 0;
      });
      this.tickerRows = [];
      this._renderTicker(true);
      this._setPlayIcon();
    }

    togglePlay() {
      if (this.S.mode !== "replay") {
        this.startReplay();
      } else {
        this.S.playing = !this.S.playing;
        if (this.S.playing && this.S.rt >= RANGES[this.S.range].dur) {
          this.startReplay();
        }
      }
      this._setPlayIcon();
    }

    seek(fr) {
      const R = RANGES[this.S.range];
      this.S.mode = "replay";
      this.S.rt = fr * R.dur;
      const tw = this.S.nowMs - R.ms + fr * R.ms;
      let i = 0;
      let blocked = 0;
      while (i < this.S.win.length && this.S.win[i].t < tw) {
        if (isBlockedKind(this.S.win[i].kind)) blocked += 1;
        i++;
      }
      this.S.emit = i;
      this.pend.clear();
      this.queued = 0;
      this.S.blocked = blocked;
    }

    _setPlayIcon() {
      if (!this.els.playPathEl) return;
      const isPlaying = this.S.mode === "replay" && this.S.playing;
      this.els.playPathEl.setAttribute("d", isPlaying ? PAUSE_PATH : PLAY_PATH);
    }

    _enqueue(e) {
      if (e.lat == null || e.lon == null) {
        if (isBlockedKind(e.kind)) this.S.blocked += 1;
        return;
      }
      const key = `${e.cc}|${e.edge}|${e.lat.toFixed(1)}`;
      let p = this.pend.get(key);
      if (!p) {
        p = {
          key,
          cc: e.cc,
          edge: e.edge,
          lat: e.lat,
          lon: e.lon,
          count: 0,
          blockedCount: 0,
          sev: 0,
          sc: [0, 0, 0],
          port: e.port,
          kind: e.kind,
          ip: e.ip,
        };
        this.pend.set(key, p);
      }
      p.count += 1;
      if (isBlockedKind(e.kind)) p.blockedCount += 1;
      p.sc[e.sev] += 1;
      const w = [p.sc[0], p.sc[1] * 2.5, p.sc[2] * 6];
      p.sev = w[2] >= w[1] && w[2] >= w[0] ? 2 : w[1] >= w[0] ? 1 : 0;
      if (e.sev >= p.sev) {
        p.port = e.port;
        p.kind = e.kind;
      }
      this.queued += 1;
    }

    _arcPt(a, u) {
      return [a.sx + (a.dx - a.sx) * u, a.H * Math.sin(Math.PI * u), a.sz + (a.dz - a.sz) * u];
    }

    _spawnArc(p) {
      const n = this.NP[p.edge];
      if (!n) return;
      const [sx, sz] = toPlane(p.lat + (this.fx() - 0.5) * 1.5, p.lon + (this.fx() - 0.5) * 2);
      const dist = Math.hypot(n.x - sx, n.z - sz);
      const a = {
        sx,
        sz,
        dx: n.x,
        dz: n.z,
        H: 0.035 + dist * 0.2,
        count: p.count,
        blockedCount: p.blockedCount,
        sev: p.sev,
        edge: p.edge,
        cc: p.cc,
        port: p.port,
        kind: p.kind,
        t0: this.T,
        hit: false,
      };
      a.dur = this.rm ? 0 : (1100 + dist * 1100) * (this.S.range === "24h" && this.S.mode === "replay" ? 0.85 : 1);
      let u = 1;
      while (u > 0) {
        const q = this._arcPt(a, u);
        if (Math.hypot(q[0] - n.x, q[1], q[2] - n.z) > R_SH) break;
        u -= 0.002;
      }
      a.uEnd = u;
      a.w = Math.min(5.5, 1.15 + Math.log2(p.count) * 0.75);
      a.L = 0.2 + Math.min(0.16, Math.log2(p.count) * 0.03);
      this.arcs.push(a);
      this.launches.push({ x: sx, z: sz, t0: this.T, sev: p.sev, w: a.w });
    }

    _impact(a) {
      const n = this.NP[a.edge];
      if (!n) return;
      const q = this._arcPt(a, a.uEnd);
      const q0 = this._arcPt(a, Math.max(0, a.uEnd - 0.01));
      let d = [q[0] - q0[0], q[1] - q0[1], q[2] - q0[2]];
      const dl = Math.hypot(...d) || 1;
      d = d.map((v) => v / dl);
      let nn = [q[0] - n.x, q[1], q[2] - n.z];
      const nl = Math.hypot(...nn) || 1;
      nn = nn.map((v) => v / nl);
      const dot = d[0] * nn[0] + d[1] * nn[1] + d[2] * nn[2];
      const r = [d[0] - 2 * dot * nn[0], d[1] - 2 * dot * nn[1], d[2] - 2 * dot * nn[2]];
      const k = Math.min(1.6, 0.5 + Math.log2(a.count + 1) * 0.25);
      n.heat[a.sev] += 0.45 * k + (a.sev === 2 ? 0.6 : 0);
      n.hits += a.count;
      n.flash = 1;
      this.impacts.push({ p: q, t0: this.T, sev: a.sev, k });
      if (!this.rm) {
        this.ripples.push({ c: [n.x, 0, n.z], nrm: nn, t0: this.T, sev: a.sev, k });
        const ns = a.sev === 2 ? 16 : a.sev === 1 ? 10 : 6;
        for (let i = 0; i < ns; i++) {
          const sp = 0.09 + this.fx() * 0.12;
          const v = [
            r[0] * 0.65 + (this.fx() - 0.5) * 0.8,
            Math.abs(r[1] * 0.65 + (this.fx() - 0.5) * 0.8) + 0.15,
            r[2] * 0.65 + (this.fx() - 0.5) * 0.8,
          ];
          const vl = Math.hypot(...v) || 1;
          this.sparks.push({ p: q.slice(), pp: q.slice(), v: v.map((x) => (x / vl) * sp), t0: this.T, life: 380 + this.fx() * 520, sev: a.sev });
        }
      }
      if (a.sev === 2 && this.MW >= 640 && this.tags.length < 2 && !this.tags.some((t) => t.edge === a.edge)) {
        const portPart = a.port ? `:${a.port}` : a.kind;
        const countPart = a.count > 1 ? ` ×${a.count}` : "";
        const tagPrefix = a.blockedCount > 0 ? "BLOCKED" : a.kind === "snort" ? "ALERT" : "EVENT";
        this.tags.push({ edge: a.edge, t0: this.T, txt: `${tagPrefix} · ${a.cc} → ${portPart}${countPart}` });
      }
      this.S.blocked += a.blockedCount || 0;
    }

    _pump() {
      if (!this.pend.size) return;
      let spawned = 0;
      const gap = this.S.mode === "replay" ? (this.S.range === "24h" ? 520 : 300) : 0;
      for (const [k, p] of this.pend) {
        if (this.arcs.length >= CAP || spawned >= 6) break;
        if (gap && (this.lastSpawn.get(k) || -1e9) > this.T - gap) continue;
        this._spawnArc(p);
        this.queued -= p.count;
        this.pend.delete(k);
        this.lastSpawn.set(k, this.T);
        spawned += 1;
      }
    }

    _cull(arr, keep) {
      let j = 0;
      for (let i = 0; i < arr.length; i++) {
        if (keep(arr[i])) arr[j++] = arr[i];
      }
      arr.length = j;
    }

    _pushTicker(e) {
      this.tickerRows.unshift(e);
      if (this.tickerRows.length > 6) this.tickerRows.length = 6;
      this.S.tickDirty = true;
    }

    _renderTicker(force) {
      this.S.lastTick = this.T;
      if (!this.els.tickerEl || (!this.S.tickDirty && !force)) return;
      this.S.tickDirty = false;
      const host = this.els.tickerEl;
      while (host.firstChild) host.removeChild(host.firstChild);
      this.tickerRows.forEach((e) => {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "tick";
        const tSpan = document.createElement("span");
        tSpan.textContent = hhmmss(e.t);

        const ipSpan = document.createElement("span");
        ipSpan.className = "ip";
        const sv = document.createElement("span");
        sv.className = `sv sv-${e.sev}`;
        ipSpan.append(sv, document.createTextNode(maskIp(e.ip, this.S.privacy)));

        const ccSpan = document.createElement("span");
        ccSpan.textContent = e.cc;

        const portSpan = document.createElement("span");
        portSpan.className = "bk";
        portSpan.textContent = `${e.port ? `:${e.port}` : e.kind} ✕`;

        row.append(tSpan, ipSpan, ccSpan, portSpan);
        if (typeof this.els.onSelectIp === "function" && e.ip) {
          row.addEventListener("click", () => this.els.onSelectIp(e.ip, row));
        }
        host.append(row);
      });
    }

    _renderBase() {
      const g = this.bctx;
      if (!g) return;
      g.setTransform(this.DPR, 0, 0, this.DPR, 0, 0);
      g.clearRect(0, 0, this.MW, this.MH);

      const zN = toPlane(LAT_N, 0)[1];
      const zS = toPlane(LAT_S, 0)[1];
      const c = [this._P(-1, 0, zN), this._P(1, 0, zN), this._P(1, 0, zS), this._P(-1, 0, zS)];
      g.beginPath();
      c.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
      g.closePath();
      const gr = g.createLinearGradient(0, c[0][1], 0, c[2][1]);
      gr.addColorStop(0, "rgba(16,194,253,0.00)");
      gr.addColorStop(1, "rgba(54,151,247,0.05)");
      g.fillStyle = gr;
      g.fill();

      g.lineWidth = 1;
      g.strokeStyle = `rgba(16,194,253,${0.06 * this.introA})`;
      g.beginPath();
      for (let lon = -180; lon <= 180; lon += 30) {
        for (let lat = LAT_N; lat >= LAT_S; lat -= 4) {
          const z = -(lat - LAT0) / 180;
          const x = lon / 180;
          const p = this._P(x, 0, z);
          if (lat === LAT_N) g.moveTo(p[0], p[1]);
          else g.lineTo(p[0], p[1]);
        }
      }
      for (let lat = -30; lat <= 60; lat += 30) {
        for (let lon = -180; lon <= 180; lon += 6) {
          const z = -(lat - LAT0) / 180;
          const x = lon / 180;
          const p = this._P(x, 0, z);
          if (lon === -180) g.moveTo(p[0], p[1]);
          else g.lineTo(p[0], p[1]);
        }
      }
      g.stroke();

      for (let b = 0; b < DOT_BUCKETS; b++) {
        const arr = this.dotBuckets[b];
        if (!arr.length) continue;
        const a = Math.min(1, ((b + 0.5) / DOT_BUCKETS) * 0.8 * 1.15) * this.introA;
        g.fillStyle = b >= 5 ? `rgba(140,225,255,${a})` : `rgba(16,194,253,${a})`;
        for (const d of arr) {
          const p = this._P(d.x, 0, d.z);
          const s = (1.05 + d.b * 0.7) * p[2] * (this.MW / 1200) * 1.35;
          g.fillRect(p[0] - s / 2, p[1] - s / 2, s, s);
        }
      }
    }

    _shieldColor(n) {
      const h = n.heat;
      const w = [0.7 + h[0], h[1] * 1.3, h[2] * 1.6];
      const s = w[0] + w[1] + w[2];
      return [0, 1, 2].map((i) => Math.round((SEV[0].rgb[i] * w[0] + SEV[1].rgb[i] * w[1] + SEV[2].rgb[i] * w[2]) / s));
    }

    _drawShield(g, ni, px) {
      const n = this.NP[ni];
      const col = this._shieldColor(n);
      const e = Math.min(1.4, n.heat[0] + n.heat[1] + n.heat[2]);
      const ctr = this._P(n.x, 0, n.z);

      const gs = R_SH * this.cam.scale * ctr[2] * 2.6;
      g.globalAlpha = 0.55 + e * 0.3;
      g.drawImage(this.SOFT[0], ctr[0] - gs, ctr[1] - gs * 0.5, gs * 2, gs);
      g.globalAlpha = 1;

      const top = this._P(n.x, R_SH, n.z);
      const rr = Math.hypot(top[0] - ctr[0], top[1] - ctr[1]);
      const gr = g.createRadialGradient(ctr[0], ctr[1] - rr * 0.4, 0, ctr[0], ctr[1] - rr * 0.2, rr * 1.25);
      gr.addColorStop(0, rgba(col, 0.02 + e * 0.05));
      gr.addColorStop(0.8, rgba(col, 0.05 + e * 0.12));
      gr.addColorStop(1, rgba(col, 0));
      g.fillStyle = gr;
      g.beginPath();
      g.arc(ctr[0], ctr[1] - rr * 0.15, rr * 1.18, 0, Math.PI * 2);
      g.fill();

      const wa = 0.16 + Math.min(0.6, e * 0.35) + n.flash * 0.2;
      g.strokeStyle = rgba(col, wa);
      g.lineWidth = 1 * px * 1.1;
      for (const el of [0, 0.35, 0.7, 1.05, 1.35]) {
        const rc = Math.cos(el) * R_SH;
        const hc = Math.sin(el) * R_SH;
        g.beginPath();
        for (let i = 0; i <= 40; i++) {
          const f = (i / 40) * Math.PI * 2;
          const q = this._P(n.x + Math.cos(f) * rc, hc, n.z + Math.sin(f) * rc);
          if (i) g.lineTo(q[0], q[1]);
          else g.moveTo(q[0], q[1]);
        }
        g.stroke();
      }
      const rot = this.rm ? 0 : this.T / 5200 + ni;
      g.strokeStyle = rgba(col, wa * 0.8);
      for (let m = 0; m < 6; m++) {
        const f = rot + (m * Math.PI) / 6;
        g.beginPath();
        for (let i = 0; i <= 16; i++) {
          const el = (i / 16) * Math.PI;
          const q = this._P(
            n.x + Math.cos(f) * Math.cos(el) * R_SH,
            Math.sin(el) * R_SH,
            n.z + Math.sin(f) * Math.cos(el) * R_SH
          );
          if (i) g.lineTo(q[0], q[1]);
          else g.moveTo(q[0], q[1]);
        }
        g.stroke();
      }

      if (!this.rm) {
        const k = (this.T / 1800 + ni * 0.5) % 1;
        g.strokeStyle = rgba([16, 194, 253], (1 - k) * 0.35);
        g.beginPath();
        for (let i = 0; i <= 40; i++) {
          const f = (i / 40) * Math.PI * 2;
          const q = this._P(n.x + Math.cos(f) * R_SH * (1 + k * 0.9), 0, n.z + Math.sin(f) * R_SH * (1 + k * 0.9));
          if (i) g.lineTo(q[0], q[1]);
          else g.moveTo(q[0], q[1]);
        }
        g.stroke();
      }

      const cs = (18 + e * 10) * px;
      g.drawImage(this.SPR[0], ctr[0] - cs / 2, ctr[1] - cs / 2, cs, cs);
    }

    _drawLabel(g, ni, px) {
      const n = this.NP[ni];
      const N = this.targets[ni];
      const top = this._P(n.x, 0, n.z);
      const sc = Math.max(0.85, px);
      const rr = R_SH * this.cam.scale * top[2];
      const right = ni === 1 && this.MW >= 640;
      let lx = top[0] + (right ? -1 : 1) * (rr + 14);
      let ly = top[1] + (right ? -6 : rr * 0.55 + 40);
      if (this.MW < 640 && ni === 1) {
        lx = top[0] - rr * 1.4;
        ly = top[1] - rr * 1.6;
      }
      if (this.MW < 640 && ni === 0) {
        lx = top[0] - rr * 0.6;
      }
      g.font = `700 ${11 * sc}px system-ui,sans-serif`;
      const w1 = g.measureText(N.name).width;
      g.font = `500 ${10 * sc}px system-ui,sans-serif`;
      const sub = `${N.sub} · ${fmt(n.hits)} events`;
      const w2 = g.measureText(sub).width;
      const W = Math.max(w1, w2) + 20;
      const H = 36 * sc;
      const x = right ? lx - W : lx;
      const y = ly - H;

      g.fillStyle = "rgba(5,8,17,0.78)";
      g.strokeStyle = `rgba(16,194,253,${0.35 + n.flash * 0.4})`;
      g.lineWidth = 1;
      roundRectPath(g, x, y, W, H, 8);
      g.fill();
      g.stroke();

      g.textAlign = "left";
      g.textBaseline = "alphabetic";
      g.fillStyle = "#f1f5f9";
      g.font = `700 ${11 * sc}px system-ui,sans-serif`;
      g.fillText(N.name, x + 10, y + 15 * sc);
      g.fillStyle = "#8fb7cf";
      g.font = `500 ${10 * sc}px system-ui,sans-serif`;
      g.fillText(sub, x + 10, y + 29 * sc);
      g.strokeStyle = "rgba(16,194,253,0.35)";
      g.beginPath();
      g.moveTo(right ? x + W : x, y + H / 2);
      g.lineTo(top[0], top[1]);
      g.stroke();
    }

    _renderMap() {
      const g = this.mctx;
      if (!g) return;
      const key = `${this.cam.tilt.toFixed(4)}|${this.cam.yaw.toFixed(4)}|${this.introA.toFixed(3)}|${this.MW}x${this.MH}`;
      if (key !== this.baseKey) {
        this._fit();
        this._renderBase();
        this.baseKey = key;
      }

      g.setTransform(1, 0, 0, 1, 0, 0);
      g.clearRect(0, 0, this.mapCv.width, this.mapCv.height);
      g.drawImage(this.baseCv, 0, 0);
      g.setTransform(this.DPR, 0, 0, this.DPR, 0, 0);
      g.globalCompositeOperation = "lighter";
      const px = this.MW / 1200;

      if (!this.rm) {
        const ph = (this.T % 9000) / 9000;
        const bx = -1.15 + ph * 2.3;
        const zN = toPlane(LAT_N, 0)[1];
        const zS = toPlane(LAT_S, 0)[1];
        const a = this._P(bx - 0.14, 0, zN);
        const b = this._P(bx + 0.02, 0, zN);
        const c = this._P(bx + 0.02, 0, zS);
        const d = this._P(bx - 0.14, 0, zS);
        const gr = g.createLinearGradient(d[0], 0, c[0], 0);
        gr.addColorStop(0, "rgba(16,194,253,0)");
        gr.addColorStop(0.85, "rgba(16,194,253,0.045)");
        gr.addColorStop(1, "rgba(16,194,253,0)");
        g.fillStyle = gr;
        g.beginPath();
        g.moveTo(a[0], a[1]);
        g.lineTo(b[0], b[1]);
        g.lineTo(c[0], c[1]);
        g.lineTo(d[0], d[1]);
        g.closePath();
        g.fill();
      }

      for (const l of this.launches) {
        const k = (this.T - l.t0) / 700;
        const p = this._P(l.x, 0, l.z);
        const s = (10 + l.w * 5) * (1 + k * 1.4) * px;
        g.globalAlpha = (1 - k) * 0.9;
        g.drawImage(this.SOFT[l.sev], p[0] - s, p[1] - s * 0.55, s * 2, s * 1.1);
        g.globalAlpha = 1;
      }

      const order = this.arcs.slice().sort((a, b) => a.sev - b.sev);
      for (const a of order) {
        const age = this.T - a.t0;
        const pr = a.dur ? Math.min(1, age / a.dur) : 1;
        const hu = a.uEnd * pr;
        const post = Math.max(0, age - a.dur);
        const ga = (this.rm ? Math.max(0, 1 - post / 2600) * 0.55 : 0.09 * (1 - Math.min(1, post / 420))) * (a.sev ? 1.25 : 1);
        if (ga > 0.004) {
          g.strokeStyle = rgba(SEV[a.sev].rgb, ga);
          g.lineWidth = this.rm ? Math.max(1, a.w * 0.7) : 1;
          g.beginPath();
          const N = 26;
          for (let i = 0; i <= N; i++) {
            const q = this._P(...this._arcPt(a, (hu * i) / N));
            if (i) g.lineTo(q[0], q[1]);
            else g.moveTo(q[0], q[1]);
          }
          g.stroke();
        }
        if (this.rm) continue;
        let tu = Math.max(0, hu - a.L);
        const hu2 = hu;
        if (post > 0) tu = Math.min(a.uEnd, tu + ((a.uEnd - tu) * post) / 420);
        if (hu2 - tu < 0.002) continue;
        const pts = [];
        const N = 14;
        for (let i = 0; i <= N; i++) pts.push(this._P(...this._arcPt(a, tu + ((hu2 - tu) * i) / N)));
        const h = pts[N];
        const t = pts[0];
        const col = SEV[a.sev].rgb;
        for (const [lw, al] of [
          [a.w * 3.2, 0.16],
          [a.w, 0.95],
        ]) {
          const gr = g.createLinearGradient(t[0], t[1], h[0], h[1]);
          gr.addColorStop(0, rgba(col, 0));
          gr.addColorStop(1, rgba(col, al));
          g.strokeStyle = gr;
          g.lineWidth = lw * px * 1.1 * h[2];
          g.lineCap = "round";
          g.beginPath();
          pts.forEach((q, i) => (i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1])));
          g.stroke();
        }
        if (post === 0) {
          const s = (12 + a.w * 5) * px * h[2];
          g.drawImage(this.SPR[a.sev], h[0] - s / 2, h[1] - s / 2, s, s);
        }
      }

      for (let ni = 0; ni < this.NP.length; ni++) this._drawShield(g, ni, px);

      for (const r of this.ripples) {
        const k = (this.T - r.t0) / 700;
        const al = (1 - k) * (1 - k) * 0.9;
        const ang = 0.12 + k * 1.25;
        const nn = r.nrm;
        const ax = Math.abs(nn[1]) < 0.9 ? [0, 1, 0] : [1, 0, 0];
        let u = [nn[1] * ax[2] - nn[2] * ax[1], nn[2] * ax[0] - nn[0] * ax[2], nn[0] * ax[1] - nn[1] * ax[0]];
        const ul = Math.hypot(...u) || 1;
        u = u.map((v) => v / ul);
        const v = [nn[1] * u[2] - nn[2] * u[1], nn[2] * u[0] - nn[0] * u[2], nn[0] * u[1] - nn[1] * u[0]];
        g.strokeStyle = rgba(SEV[r.sev].rgb, al);
        g.lineWidth = (1.2 + r.k) * px * 1.2;
        g.beginPath();
        let pen = false;
        for (let i = 0; i <= 28; i++) {
          const f = (i / 28) * Math.PI * 2;
          const ca = Math.cos(ang);
          const sa = Math.sin(ang);
          const w = [
            nn[0] * ca + (u[0] * Math.cos(f) + v[0] * Math.sin(f)) * sa,
            nn[1] * ca + (u[1] * Math.cos(f) + v[1] * Math.sin(f)) * sa,
            nn[2] * ca + (u[2] * Math.cos(f) + v[2] * Math.sin(f)) * sa,
          ];
          if (w[1] < 0) {
            pen = false;
            continue;
          }
          const q = this._P(r.c[0] + w[0] * R_SH * 1.01, w[1] * R_SH * 1.01, r.c[2] + w[2] * R_SH * 1.01);
          if (pen) g.lineTo(q[0], q[1]);
          else g.moveTo(q[0], q[1]);
          pen = true;
        }
        g.stroke();
      }

      for (const im of this.impacts) {
        const k = (this.T - im.t0) / 650;
        const q = this._P(...im.p);
        const s = (22 + im.k * 18 + (im.sev === 2 ? 22 : 0)) * px * (1 + k * 0.6);
        const al = Math.pow(1 - k, 1.8) * (this.impacts.length > 8 ? 0.5 : 0.85);
        g.globalAlpha = al;
        g.drawImage(this.SOFT[im.sev], q[0] - s / 2, q[1] - s / 2, s, s);
        g.globalAlpha = al * (this.impacts.length > 8 ? 0.5 : 1);
        const s2 = s * 0.38;
        g.drawImage(this.SPR[im.sev], q[0] - s2 / 2, q[1] - s2 / 2, s2, s2);
        g.globalAlpha = 1;
      }

      g.lineCap = "round";
      for (const s of this.sparks) {
        const k = (this.T - s.t0) / s.life;
        const a = this._P(...s.p);
        const b = this._P(...s.pp);
        g.strokeStyle = rgba(k < 0.25 ? [255, 255, 255] : SEV[s.sev].rgb, (1 - k) * 0.95);
        g.lineWidth = 1.4 * px;
        g.beginPath();
        g.moveTo(b[0], b[1]);
        g.lineTo(a[0] + (a[0] - b[0]) * 2, a[1] + (a[1] - b[1]) * 2);
        g.stroke();
      }

      g.globalCompositeOperation = "source-over";
      for (let ni = 0; ni < this.NP.length; ni++) this._drawLabel(g, ni, px);

      g.font = `600 ${10.5 * Math.max(0.85, px)}px ui-monospace,SFMono-Regular,Menlo,monospace`;
      for (const t of this.tags) {
        const k = (this.T - t.t0) / 1700;
        const n = this.NP[t.edge];
        const q = this._P(n.x, R_SH * 1.15, n.z);
        q[0] += (t.edge === 1 && this.MW >= 640 ? -1 : 1) * 30 * px;
        const y = q[1] - 26 - k * 22;
        const w = g.measureText(t.txt).width + 14;
        const al = k < 0.1 ? k / 0.1 : k > 0.7 ? (1 - k) / 0.3 : 1;
        g.globalAlpha = al;
        g.fillStyle = "rgba(40,6,18,0.82)";
        g.strokeStyle = "rgba(255,77,122,0.7)";
        g.lineWidth = 1;
        roundRectPath(g, q[0] - w / 2, y - 11, w, 20, 6);
        g.fill();
        g.stroke();
        g.fillStyle = "#ffd0dc";
        g.textAlign = "center";
        g.textBaseline = "middle";
        g.fillText(t.txt, q[0], y);
        g.globalAlpha = 1;
      }
    }

    _updateTimelineData() {
      const R = RANGES[this.S.range];
      const nb = R.buckets;
      this.tlB = Array.from({ length: nb }, () => [0, 0, 0]);
      const t0 = this.S.nowMs - R.ms;
      for (const e of this.S.win) {
        if (!e.t) continue;
        const b = clamp(Math.floor(((e.t - t0) / R.ms) * nb), 0, nb - 1);
        this.tlB[b][e.sev] += 1;
      }
      if (this.els.timelineLeftLblEl) {
        this.els.timelineLeftLblEl.textContent = R.lbl;
      }
    }

    _renderTimeline() {
      const g = this.tctx;
      if (!g) return;
      g.setTransform(this.DPR, 0, 0, this.DPR, 0, 0);
      g.clearRect(0, 0, this.TW, this.TH);
      const nb = this.tlB.length;
      if (!nb) return;

      let mx = 1;
      let totalInBuckets = 0;
      for (const b of this.tlB) {
        const tot = b[0] + b[1] + b[2];
        totalInBuckets += tot;
        mx = Math.max(mx, tot);
      }

      const R = RANGES[this.S.range];
      const fr = this.S.mode === "replay" ? this.S.rt / R.dur : 1;
      const bw = this.TW / nb;
      const H = this.TH - 8;

      g.strokeStyle = "rgba(255,255,255,0.05)";
      g.lineWidth = 1;
      for (let i = 1; i < 4; i++) {
        const yy = Math.round((H * i) / 4) + 0.5;
        g.beginPath();
        g.moveTo(0, yy);
        g.lineTo(this.TW, yy);
        g.stroke();
      }

      if (!totalInBuckets) {
        g.fillStyle = "#94a3b8";
        g.font = "500 11px system-ui,sans-serif";
        g.textAlign = "center";
        g.textBaseline = "middle";
        g.fillText(
          this.S.liveError ? "Telemetry unavailable" : `No events in ${this.S.range} window`,
          this.TW / 2,
          H / 2
        );
        return;
      }

      for (let i = 0; i < nb; i++) {
        const b = this.tlB[i];
        const played = (i + 1) / nb <= fr + 1e-6;
        let y = H;
        const tot = b[0] + b[1] + b[2];
        if (!tot) continue;
        const hh = Math.sqrt(tot / mx) * (H - 4);
        for (let s = 0; s < 3; s++) {
          if (!b[s]) continue;
          const h = (hh * b[s]) / tot;
          g.fillStyle = rgba(SEV[s].rgb, played ? (s ? 0.95 : 0.75) : 0.18);
          g.fillRect(i * bw + 1, y - h, Math.max(1, bw - 2), h);
          y -= h;
        }
      }

      if (this.S.truncated) {
        g.fillStyle = "#fbbf24";
        g.font = "700 10px ui-monospace,SFMono-Regular,Menlo,monospace";
        g.textAlign = "right";
        g.textBaseline = "top";
        g.fillText(`SAMPLED (${this.S.allEvents.length}/${this.S.total})`, this.TW - 8, 2);
      }

      const x = fr * this.TW;
      const gr = g.createLinearGradient(x - 40, 0, x, 0);
      gr.addColorStop(0, "rgba(16,194,253,0)");
      gr.addColorStop(1, "rgba(16,194,253,0.18)");
      g.fillStyle = gr;
      g.fillRect(x - 40, 0, 40, H);
      g.fillStyle = "#10c2fd";
      g.shadowColor = "#10c2fd";
      g.shadowBlur = 10;
      g.fillRect(x - 1, 0, 2, H + 6);
      g.shadowBlur = 0;
      g.fillStyle = "#e0f7ff";
      g.beginPath();
      g.arc(x, H + 3, 4, 0, Math.PI * 2);
      g.fill();
    }

    _updateFlowData() {
      const w = this.S.win;
      if (!w.length) {
        this.FL = null;
        if (this.els.flowSubEl) {
          this.els.flowSubEl.textContent = this.S.liveError
            ? `Observed ${this.S.range} flows unavailable`
            : `Observed ${this.S.range} flows · no events`;
        }
        return;
      }

      const cc = new Map();
      const pc = new Map();
      for (const e of w) {
        cc.set(e.cc, (cc.get(e.cc) || 0) + 1);
        const pk = e.port ? `${e.port}` : e.kind;
        pc.set(pk, (pc.get(pk) || 0) + 1);
      }
      const topC = [...cc.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]);
      const topP = [...pc.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]);

      const L = [
        ...topC.map((c) => ({ id: c, lbl: c, name: c, n: 0, sev: [0, 0, 0] })),
        { id: "__other__", lbl: "··", name: "Other", n: 0, sev: [0, 0, 0] },
      ];
      const M = this.targets.map((n, i) => ({ id: i, lbl: n.name, n: 0, sev: [0, 0, 0] }));
      const Rr = [
        ...topP.map((p) => {
          const num = Number(p);
          return {
            id: p,
            lbl: Number.isFinite(num) && num > 0 ? `:${num}` : p,
            n: 0,
            sev: [0, 0, 0],
            hot: Number.isFinite(num) && SENSITIVE_PORTS.has(num),
          };
        }),
        { id: "__other__", lbl: "other", n: 0, sev: [0, 0, 0], hot: false },
      ];

      const lm = new Map();
      const rm = new Map();
      for (const e of w) {
        const li = topC.indexOf(e.cc);
        const l = L[li < 0 ? L.length - 1 : li];
        const pk = e.port ? `${e.port}` : e.kind;
        const ri = topP.indexOf(pk);
        const r = Rr[ri < 0 ? Rr.length - 1 : ri];
        const m = M[e.edge];
        l.n += 1;
        l.sev[e.sev] += 1;
        m.n += 1;
        m.sev[e.sev] += 1;
        r.n += 1;
        r.sev[e.sev] += 1;

        const k1 = `${L.indexOf(l)}>${e.edge}`;
        if (!lm.has(k1)) lm.set(k1, { a: l, b: m, n: 0, sev: [0, 0, 0] });
        const o1 = lm.get(k1);
        o1.n += 1;
        o1.sev[e.sev] += 1;

        const k2 = `${e.edge}>${Rr.indexOf(r)}`;
        if (!rm.has(k2)) rm.set(k2, { a: m, b: r, n: 0, sev: [0, 0, 0] });
        const o2 = rm.get(k2);
        o2.n += 1;
        o2.sev[e.sev] += 1;
      }

      this.FL = {
        L: L.filter((x) => x.n > 0),
        M: M.filter((x) => x.n > 0),
        R: Rr.filter((x) => x.n > 0),
        links: [...lm.values(), ...rm.values()],
      };

      const fx = this.fx;
      this.FL.links.forEach((k) => {
        const count = clamp(Math.round(Math.log2(k.n + 1) * 2.2), 2, 18);
        k.parts = Array.from({ length: count }, () => {
          const weights = [
            [0, k.sev[0]],
            [1, k.sev[1] * 2],
            [2, k.sev[2] * 3],
          ];
          const sum = weights[0][1] + weights[1][1] + weights[2][1] || 1;
          let v = fx() * sum;
          let sev = 0;
          for (const item of weights) {
            v -= item[1];
            if (v <= 0) {
              sev = item[0];
              break;
            }
          }
          return { ph: fx(), sp: 0.18 + fx() * 0.16, sev };
        });
      });

      const H = w.filter((e) => e.edge === 0).length;
      const tot = w.length || 1;
      if (this.els.flowSubEl) {
        const sample = this.S.truncated ? ` (sampled ${this.S.allEvents.length}/${this.S.total})` : "";
        this.els.flowSubEl.textContent = `Observed ${this.S.range} flows${sample} · House ${Math.round((H / tot) * 100)}% / VPS ${Math.round(((tot - H) / tot) * 100)}%`;
      }
      this._layoutFlow();
    }

    _layoutFlow() {
      if (!this.FL || !this.FW) return;
      const FH = this.FH;
      const FW = this.FW;
      const place = (col, x) => {
        if (!col.length) return;
        const gap = col === this.FL.M ? 26 : 8;
        const avail = Math.max(40, FH - 30 - gap * (col.length - 1));
        let y = 15;
        const sum = col.reduce((s, c) => s + c.n, 0) || 1;
        for (const c of col) {
          c.h = Math.max(col === this.FL.M ? 60 : 24, (avail * c.n) / sum);
          c.x = x;
          c.y = y;
          c.oy = 0;
          c.iy = 0;
          y += c.h + gap;
        }
        const used = y - gap - 15;
        const off = (FH - 30 - used) / 2;
        for (const c of col) c.y += off;
      };
      this.PW = FW < 600 ? 40 : 56;
      place(this.FL.L, FW < 600 ? 62 : 120);
      place(this.FL.M, FW / 2);
      place(this.FL.R, FW < 600 ? FW - 62 : FW - 110);
      for (const k of this.FL.links) {
        const wa = (k.a.h * k.n) / k.a.n;
        const wb = (k.b.h * k.n) / k.b.n;
        k.w = Math.max(1.5, Math.min(wa, wb));
        k.y0 = k.a.y + k.a.oy + wa / 2;
        k.a.oy += wa;
        k.y1 = k.b.y + k.b.iy + wb / 2;
        k.b.iy += wb;
        k.x0 = k.a.x + (this.FL.M.includes(k.a) ? this.PW : 6);
        k.x1 = k.b.x - (this.FL.M.includes(k.b) ? this.PW : 6);
      }
    }

    _renderFlow() {
      const g = this.fctx;
      if (!g) return;
      g.setTransform(this.DPR, 0, 0, this.DPR, 0, 0);
      g.clearRect(0, 0, this.FW, this.FH);

      if (!this.FL) {
        g.fillStyle = "#94a3b8";
        g.font = "500 12px system-ui,sans-serif";
        g.textAlign = "center";
        g.textBaseline = "middle";
        g.fillText(
          this.S.liveError ? "Observed vector flows unavailable" : `No observed flows in ${this.S.range} window`,
          this.FW / 2,
          this.FH / 2
        );
        return;
      }

      for (const k of this.FL.links) {
        const cx = (k.x0 + k.x1) / 2;
        const sv = k.sev;
        const c = sv[2] / k.n > 0.2 ? SEV[2].rgb : sv[1] / k.n > 0.3 ? SEV[1].rgb : [16, 194, 253];
        const gr = g.createLinearGradient(k.x0, 0, k.x1, 0);
        gr.addColorStop(0, rgba([16, 194, 253], 0.1));
        gr.addColorStop(1, rgba(c, 0.17));
        g.strokeStyle = gr;
        g.lineWidth = k.w;
        g.lineCap = "butt";
        g.beginPath();
        g.moveTo(k.x0, k.y0);
        g.bezierCurveTo(cx, k.y0, cx, k.y1, k.x1, k.y1);
        g.stroke();
      }

      if (!this.rm) {
        g.globalCompositeOperation = "lighter";
        for (const k of this.FL.links) {
          for (const p of k.parts) {
            const u = (p.ph + (this.T / 1000) * p.sp) % 1;
            const q = bez(k, u);
            const y = q[1] + (p.ph - 0.5) * k.w * 0.7;
            const s = p.sev === 2 ? 11 : p.sev === 1 ? 9 : 7;
            g.globalAlpha = Math.sin(u * Math.PI);
            g.drawImage(this.SPR[p.sev], q[0] - s / 2, y - s / 2, s, s);
          }
        }
        g.globalAlpha = 1;
        g.globalCompositeOperation = "source-over";
      }

      g.textBaseline = "middle";
      for (const c of this.FL.L) {
        g.fillStyle = "rgba(16,194,253,0.9)";
        roundRectPath(g, c.x, c.y, 6, c.h, 3);
        g.fill();
        g.textAlign = "right";
        g.fillStyle = "#e2e8f0";
        g.font = "600 12px system-ui,sans-serif";
        g.fillText(`${c.id === "__other__" ? "Other" : c.lbl}  ${fmt(c.n)}`, c.x - 10, c.y + c.h / 2);
      }

      for (const c of this.FL.R) {
        g.fillStyle = c.hot ? "#ffb547" : "#3697f7";
        roundRectPath(g, c.x - 6, c.y, 6, c.h, 3);
        g.fill();
        g.textAlign = "left";
        g.fillStyle = c.hot ? "#ffd18a" : "#e2e8f0";
        g.font = "600 12px ui-monospace,SFMono-Regular,Menlo,monospace";
        const two = c.h >= 34;
        g.fillText(c.lbl + (two ? "" : `  ${fmt(c.n)}`), c.x + 10, c.y + c.h / 2 - (two ? 6 : 0));
        if (two) {
          g.fillStyle = "#64748b";
          g.font = "500 10.5px system-ui,sans-serif";
          g.fillText(`${fmt(c.n)}${c.hot ? " · sensitive" : ""}`, c.x + 10, c.y + c.h / 2 + 8);
        }
      }

      const PW = this.PW;
      for (const m of this.FL.M) {
        const cx = m.x;
        const cy = m.y + m.h / 2;
        const x = cx - PW;
        const w = PW * 2;
        const pulse = this.rm ? 0 : (this.T / 1600 + m.id * 0.5) % 1;
        g.save();
        g.shadowColor = "rgba(16,194,253,0.45)";
        g.shadowBlur = 24;
        g.fillStyle = "rgba(8,14,30,0.96)";
        roundRectPath(g, x, m.y, w, m.h, 12);
        g.fill();
        g.restore();

        g.strokeStyle = "rgba(16,194,253,0.55)";
        g.lineWidth = 1.2;
        roundRectPath(g, x, m.y, w, m.h, 12);
        g.stroke();

        g.strokeStyle = rgba([16, 194, 253], (1 - pulse) * 0.35);
        roundRectPath(g, x - pulse * 8, m.y - pulse * 8, w + pulse * 16, m.h + pulse * 16, 12 + pulse * 8);
        g.stroke();

        const gg = g.createLinearGradient(x, 0, x + w, 0);
        gg.addColorStop(0, "#10c2fd");
        gg.addColorStop(1, "#3697f7");
        g.fillStyle = gg;
        g.fillRect(x + 12, m.y, w - 24, 2);

        g.textAlign = "center";
        g.fillStyle = "#64748b";
        g.font = "600 9.5px ui-monospace,SFMono-Regular,Menlo,monospace";
        if (PW > 50) g.fillText("EDGE · SHIELD", cx, cy - 17);
        g.fillStyle = "#f1f5f9";
        g.font = "700 14px system-ui,sans-serif";
        g.fillText(m.lbl, cx, cy);
        g.fillStyle = "#7dd3fc";
        g.font = "600 11px ui-monospace,SFMono-Regular,Menlo,monospace";
        g.fillText(`${fmt(m.n)} events`, cx, cy + 16);
      }
    }

    _tickHud() {
      if (this.els.hudFlightEl) {
        this.els.hudFlightEl.textContent = String(this.arcs.filter((a) => this.T - a.t0 < a.dur).length);
      }
      if (this.els.hudQueueEl) {
        this.els.hudQueueEl.textContent = `+${fmt(this.queued)}`;
      }
      if (this.els.hudQueueBoxEl) {
        this.els.hudQueueBoxEl.classList.toggle("hot", this.queued > 0);
      }
      if (this.els.hudBlockedEl) {
        this.els.hudBlockedEl.textContent = this.S.liveError ? "—" : fmt(this.S.blocked);
      }
      const R = RANGES[this.S.range];
      if (this.els.modeChipEl && this.els.modeTxtEl && this.els.clockEl) {
        if (this.S.mode === "replay") {
          this.els.modeChipEl.classList.add("replay");
          this.els.modeTxtEl.textContent = `${this.S.playing ? "REPLAY" : "PAUSED"} ${this.S.range.toUpperCase()} · ${Math.round(R.ms / R.dur)}×`;
          this.els.clockEl.textContent = hhmmss(this.S.nowMs - R.ms + (this.S.rt / R.dur) * R.ms);
        } else {
          this.els.modeChipEl.classList.remove("replay");
          this.els.modeTxtEl.textContent = this.S.liveError ? "DEGRADED" : "LIVE · IDLE";
          this.els.clockEl.textContent = hhmmss(Date.now());
        }
      }
    }

    _update(dt) {
      if (this.introA < 1) this.introA = Math.min(1, this.introA + dt / 1600);
      if (this.cam.tilt < TILT && !this.rm) {
        this.cam.tilt = Math.min(TILT, this.cam.tilt + (TILT - this.cam.tilt) * Math.min(1, dt / 520) + 0.0004 * dt);
      }
      this.cam.yaw = this.rm ? 0 : Math.sin(this.T / 11000) * 0.022;

      if (this.S.mode === "replay") {
        if (this.S.playing) {
          const R = RANGES[this.S.range];
          this.S.rt += dt;
          const tw = this.S.nowMs - R.ms + (this.S.rt / R.dur) * R.ms;
          while (this.S.emit < this.S.win.length && this.S.win[this.S.emit].t <= tw) {
            const e = this.S.win[this.S.emit++];
            this._enqueue(e);
            this._pushTicker(e);
          }
          if (this.S.rt >= R.dur) {
            this.S.rt = R.dur;
            this.S.playing = false;
            this.S.mode = "idle";
            this.S.nextIdle = this.T + 2200;
            this._setPlayIcon();
          }
        }
      } else if (this.T >= this.S.nextIdle && this.S.win.length) {
        const e = this.S.win[Math.floor(this.fx() * this.S.win.length)];
        this._enqueue(e);
        this._pushTicker(e);
        this.S.nextIdle = this.T + (this.rm ? 4000 : 900 + this.fx() * 1100);
      }

      this._pump();

      for (const a of this.arcs) {
        if (!a.hit && this.T - a.t0 >= a.dur) {
          a.hit = true;
          this._impact(a);
        }
      }
      for (const n of this.NP) {
        for (let i = 0; i < 3; i++) n.heat[i] *= Math.exp(-dt / 650);
        n.flash *= Math.exp(-dt / 220);
      }
      for (const s of this.sparks) {
        const k = dt / 1000;
        s.pp = s.p.slice();
        s.p[0] += s.v[0] * k;
        s.p[1] += s.v[1] * k;
        s.p[2] += s.v[2] * k;
        s.v = s.v.map((x) => x * Math.exp(-dt / 420));
        if (s.p[1] < 0) {
          s.p[1] = 0;
          s.v[1] = -s.v[1] * 0.5;
        }
      }

      this._cull(this.sparks, (s) => this.T - s.t0 < s.life);
      this._cull(this.ripples, (r) => this.T - r.t0 < 700);
      this._cull(this.impacts, (i) => this.T - i.t0 < 650);
      this._cull(this.tags, (t) => this.T - t.t0 < 1700);
      this._cull(this.launches, (l) => this.T - l.t0 < 700);
      this._cull(this.arcs, (a) => this.T - a.t0 < a.dur + (this.rm ? 2600 : 420));
      if (this.T - this.S.lastTick > 130) this._renderTicker(false);
    }

    step(dt) {
      this.T += dt;
      this._update(dt);
      if (this.visible.map) {
        this._renderMap();
        this._renderTimeline();
      }
      if (this.visible.flow) {
        this._renderFlow();
      }
      this._tickHud();
    }

    resize() {
      this.DPR = Math.min(2, Number(global.devicePixelRatio || 1));
      if (this.els.mapWrap && this.mapCv && typeof this.els.mapWrap.getBoundingClientRect === "function") {
        const r = this.els.mapWrap.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          this.MW = r.width;
          this.MH = r.height;
          this.mapCv.width = this.baseCv.width = Math.round(this.MW * this.DPR);
          this.mapCv.height = this.baseCv.height = Math.round(this.MH * this.DPR);
          this.baseKey = "";
        }
      }
      if (this.els.timelineWrap && this.tlCv && typeof this.els.timelineWrap.getBoundingClientRect === "function") {
        const t = this.els.timelineWrap.getBoundingClientRect();
        if (t.width > 0 && t.height > 0) {
          this.TW = t.width;
          this.TH = t.height;
          this.tlCv.width = Math.round(this.TW * this.DPR);
          this.tlCv.height = Math.round(this.TH * this.DPR);
        }
      }
      if (this.flCv && this.flCv.parentElement && typeof this.flCv.parentElement.getBoundingClientRect === "function") {
        const f = this.flCv.parentElement.getBoundingClientRect();
        if (f.width > 0 && f.height > 0) {
          this.FW = f.width;
          this.FH = f.height;
          this.flCv.width = Math.round(this.FW * this.DPR);
          this.flCv.height = Math.round(this.FH * this.DPR);
          this._layoutFlow();
        }
      }
    }

    _bindInteractions() {
      const tlw = this.els.timelineWrap;
      if (tlw && typeof tlw.addEventListener === "function") {
        let dragging = false;
        const doSeek = (ev) => {
          if (typeof tlw.getBoundingClientRect !== "function") return;
          const r = tlw.getBoundingClientRect();
          if (!r.width) return;
          if (this.S.mode !== "replay") this.startReplay();
          this.seek(clamp((ev.clientX - r.left) / r.width, 0, 0.999));
        };
        tlw.addEventListener("pointerdown", (ev) => {
          dragging = true;
          if (typeof tlw.setPointerCapture === "function") tlw.setPointerCapture(ev.pointerId);
          doSeek(ev);
        });
        tlw.addEventListener("pointermove", (ev) => {
          if (dragging) doSeek(ev);
        });
        tlw.addEventListener("pointerup", () => {
          dragging = false;
        });
      }

      if (this.els.playBtnEl && typeof this.els.playBtnEl.addEventListener === "function") {
        this.els.playBtnEl.addEventListener("click", () => this.togglePlay());
      }

      if (typeof global.ResizeObserver === "function" && document.body) {
        this.resizeObs = new global.ResizeObserver(() => this.resize());
        this.resizeObs.observe(document.body);
      }

      if (typeof global.IntersectionObserver === "function") {
        this.interObs = new global.IntersectionObserver((entries) => {
          entries.forEach((e) => {
            if (e.target === this.els.mapWrap) this.visible.map = e.isIntersecting;
            else this.visible.flow = e.isIntersecting;
          });
        });
        if (this.els.mapWrap) this.interObs.observe(this.els.mapWrap);
        if (this.flCv && this.flCv.parentElement) this.interObs.observe(this.flCv.parentElement);
      }
    }

    _startLoop() {
      if (typeof global.requestAnimationFrame !== "function") return;
      let last = typeof performance !== "undefined" ? performance.now() : Date.now();
      const loop = (ts) => {
        if (this.destroyed) return;
        const dt = Math.min(50, Math.max(0, ts - last));
        last = ts;
        this.step(dt);
        this.rafId = global.requestAnimationFrame(loop);
      };
      this.rafId = global.requestAnimationFrame(loop);
    }

    destroy() {
      this.destroyed = true;
      if (this.rafId && typeof global.cancelAnimationFrame === "function") {
        global.cancelAnimationFrame(this.rafId);
      }
      if (this.resizeObs) this.resizeObs.disconnect();
      if (this.interObs) this.interObs.disconnect();
    }
  }

  global.ThreatVectorEngine = ThreatVectorEngine;
})(window);
