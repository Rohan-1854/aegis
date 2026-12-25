import * as T3 from "three";
import { SAMPLES } from "./samples";

// The signal film: one 3D scene driven by scroll position (or by the Play buttons).
// It draws only SAMPLES. It never reads the message box: see engine.d.ts.
// Styling is by classes on <body> (sf-*) and by element.style, which the CSP allows.

const mix = (a, b, k) => a + (b - a) * k,
  cl = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)),
  sm = (k) => k * k * (3 - 2 * k);
const key = (t, K) => {
  if (t <= K[0][0]) return K[0][1];
  for (let i = 1; i < K.length; i++)
    if (t <= K[i][0]) {
      const [a, u] = K[i - 1],
        [b, v] = K[i],
        k = sm((t - a) / (b - a));
      return Array.isArray(u) ? u.map((x, j) => mix(x, v[j], k)) : mix(u, v, k);
    }
  return K[K.length - 1][1];
};
const END = 1.3;
// Which phrases to underline in the samples, and the label for each. Not a detector: the real checks run in the API.
const F = [
  [/https?:|www\.|\.top\b/gi, "Not the real website"],
  [/upi:|\bfee\b|\bpay\b/gi, "Asks for money"],
  [/\botp\b|\bpin\b|password/gi, "Wants a secret code"],
  [/refund|receive|prize|winner/gi, "Offers you money"],
  [/today|\bnow\b|urgent|blocked|on hold/gi, "Rushing you"],
];
const flag = (s) => F.find((f) => s.search(f[0]) >= 0);
const uniq = (p) => [...new Set(p.map(flag).filter(Boolean))];
const cut = (t) => {
  const o = [];
  let c = "";
  const push = () => {
    if (c) {
      o.push(c);
      c = "";
    }
  };
  for (const w of t.trim().split(/\s+/)) {
    if (/:\/\//.test(w)) {
      if (c.length > 22) push();
      c = c ? c + " " + w : w;
      push();
    } else {
      c = c ? c + " " + w : w;
      if ((/[.!?:]$/.test(w) && c.length >= 18) || c.length > 70) push();
    }
  }
  push();
  return o.slice(0, 4).map((s) => (s.length > 92 ? s.slice(0, 90) + "…" : s));
};
const PRIVATE = ["Your message stays in the form."];
export async function createFilm(family, signal) {
  const $ = (i) => document.getElementById(i),
    B = document.body,
    q = matchMedia("(prefers-reduced-motion: reduce)"),
    off = new AbortController();
  const on = (t, e, f, o) => t.addEventListener(e, f, { ...o, signal: off.signal });
  await Promise.race([
    Promise.all(
      ["900 expanded 90px ", "900 extra-condensed 90px ", "600 33px ", "800 40px "].map((f) =>
        document.fonts.load(f + family, "Stop.Check"),
      ),
    ),
    new Promise((r) => setTimeout(r, 3500)),
  ]).catch(() => {});
  if (signal.aborted || !$("track")) return null;
  let R;
  const cv = document.createElement("canvas");
  cv.id = "gl";
  cv.setAttribute("aria-hidden", "true");
  try {
    R = new T3.WebGLRenderer({ canvas: cv, antialias: false, powerPreference: "high-performance" });
  } catch {
    return null;
  }
  $("track").before(cv);
  let story = 0,
    raf = 0,
    active = 0;
  const live = { phase: "idle", v: "", t: 0, sample: -1 };
  let ac,
    mas,
    beat = 0;
  const boom = (g = 1) => {
    if (!ac || mas.gain.value < 0.01) return;
    const n = ac.currentTime,
      o = ac.createOscillator(),
      e = ac.createGain();
    o.frequency.setValueAtTime(110, n);
    o.frequency.exponentialRampToValueAtTime(28, n + 0.7);
    e.gain.setValueAtTime(g, n);
    e.gain.exponentialRampToValueAtTime(0.001, n + 1.5);
    o.connect(e).connect(mas);
    o.start();
    o.stop(n + 1.6);
    const L = ac.sampleRate * 0.6,
      b = ac.createBuffer(1, L, ac.sampleRate),
      d = b.getChannelData(0);
    for (let i = 0; i < L; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / L, 4);
    const s = ac.createBufferSource(),
      f = ac.createBiquadFilter(),
      h = ac.createGain();
    f.frequency.value = 900;
    h.gain.value = g * 0.5;
    s.buffer = b;
    s.connect(f).connect(h).connect(mas);
    s.start();
  };
  const swell = () => {
    if (!ac) return;
    const n = ac.currentTime;
    [196, 246.9, 293.7, 392, 587.3].forEach((f, i) => {
      const o = ac.createOscillator(),
        e = ac.createGain(),
        s = n + i * 0.22;
      o.type = "triangle";
      o.frequency.value = f;
      e.gain.setValueAtTime(0.0001, s);
      e.gain.linearRampToValueAtTime(0.13, s + 0.5);
      e.gain.exponentialRampToValueAtTime(0.001, s + 3.6);
      o.connect(e).connect(mas);
      o.start(s);
      o.stop(s + 3.7);
    });
  };
  const thump = () => {
    if (!ac) return;
    for (const d of [0, 0.19]) {
      const n = ac.currentTime + d,
        o = ac.createOscillator(),
        e = ac.createGain();
      o.frequency.setValueAtTime(64, n);
      o.frequency.exponentialRampToValueAtTime(34, n + 0.13);
      e.gain.setValueAtTime(0.0001, n);
      e.gain.linearRampToValueAtTime(0.55, n + 0.02);
      e.gain.exponentialRampToValueAtTime(0.001, n + 0.24);
      o.connect(e).connect(mas);
      o.start(n);
      o.stop(n + 0.3);
    }
  };
  $("snd").onclick = () => {
    if (!ac) {
      ac = new (window.AudioContext || webkitAudioContext)();
      mas = ac.createGain();
      mas.gain.value = 0;
      mas.connect(ac.destination);
      const f = ac.createBiquadFilter(),
        g = ac.createGain();
      f.frequency.value = 190;
      g.gain.value = 0.11;
      for (const h of [41, 41.4, 61.6]) {
        const o = ac.createOscillator();
        o.type = "sawtooth";
        o.frequency.value = h;
        o.connect(f);
        o.start();
      }
      f.connect(g).connect(mas);
    }
    const on = $("snd").getAttribute("aria-pressed") !== "true";
    $("snd").setAttribute("aria-pressed", on);
    $("snd").textContent = on ? "Turn sound off" : "Turn sound on";
    mas.gain.setTargetAtTime(on ? 0.8 : 0, ac.currentTime, 0.1);
  };
  const scene = new T3.Scene(),
    cam = new T3.PerspectiveCamera(30, 1, 0.1, 80);
  R.shadowMap.enabled = true;
  R.shadowMap.type = T3.PCFShadowMap;
  R.toneMapping = T3.NoToneMapping;
  const C = (h) => new T3.Color(h);
  /* reflections: a small studio of light strips */
  {
    const e = new T3.Scene(),
      b = (w, h, x, y, z, c, i) => {
        const m = new T3.Mesh(
          new T3.PlaneGeometry(w, h),
          new T3.MeshBasicMaterial({ color: C(c).multiplyScalar(i), side: 2 }),
        );
        m.position.set(x, y, z);
        m.lookAt(0, 0, 0);
        e.add(m);
      };
    b(2, 9, -6, 1, 2, "#fff", 5);
    b(1, 9, 6, 0, 1, "#ff2a3c", 7);
    b(9, 1.5, 0, 7, 0, "#fff", 3);
    b(3, 3, 2, -2, 7, "#fff", 0.6);
    const p = new T3.PMREMGenerator(R);
    scene.environment = p.fromScene(e, 0.03).texture;
  }
  /* studio wall that curves into the floor */
  let backdrop;
  const wallM = new T3.MeshStandardMaterial({
    color: "#d9041b",
    roughness: 0.78,
    metalness: 0,
    envMapIntensity: 0.12,
  });
  {
    const g = new T3.PlaneGeometry(90, 60, 1, 90),
      p = g.attributes.position,
      r = 2.4,
      fy = -2.35,
      bz = -3.1;
    for (let i = 0; i < p.count; i++) {
      const s = ((p.getY(i) + 30) / 60) * 56;
      let y, z;
      const fl = 26;
      if (s < fl) {
        y = fy;
        z = bz + r + fl - s;
      } else if (s < fl + r * 1.5708) {
        const a = (s - fl) / r;
        y = fy + r - Math.cos(a) * r;
        z = bz + r - Math.sin(a) * r;
      } else {
        y = fy + r + s - fl - r * 1.5708;
        z = bz;
      }
      p.setXYZ(i, p.getX(i), y, z);
    }
    g.computeVertexNormals();
    backdrop = new T3.Mesh(g, wallM);
    backdrop.receiveShadow = true;
    scene.add(backdrop);
  }
  const hemi = new T3.HemisphereLight("#fff", "#401015", 0.9);
  scene.add(hemi);
  const spot = new T3.SpotLight("#fff", 420, 60, 0.62, 0.55, 2);
  spot.position.set(-5, 9, 10);
  spot.target.position.set(-1, -0.3, -1);
  spot.castShadow = true;
  spot.shadow.mapSize.set(2048, 2048);
  spot.shadow.bias = -0.0004;
  spot.shadow.radius = 5;
  scene.add(spot, spot.target);
  const rim = new T3.PointLight("#ff1f33", 30, 14, 2);
  rim.position.set(2.6, 1.6, -1.4);
  scene.add(rim);
  const glow = new T3.PointLight("#dfe9ff", 0, 7, 2);
  glow.position.set(0, 0, 1.3);
  scene.add(glow);
  /* letters: trace the real typeface, then extrude it */
  const trace = (txt, font) => {
    const H = 170,
      c = document.createElement("canvas"),
      x = c.getContext("2d", { willReadFrequently: true });
    x.font = font.replace(/\$/g, H);
    const cap = x.measureText("H").actualBoundingBoxAscent;
    const W = Math.ceil(x.measureText(txt).width) + 24;
    c.width = W;
    c.height = H + 50;
    x.font = font.replace(/\$/g, H);
    x.fillStyle = "#fff";
    x.fillText(txt, 10, H + 10);
    const D = x.getImageData(0, 0, W, c.height).data,
      h = c.height,
      v = (i, j) => D[(j * W + i) * 4 + 3] / 255,
      nx = new Map(),
      pt = new Map();
    const E = (i, j, s) => {
      let id, a, b, p;
      if (s === "T" || s === "B") {
        const y = s === "T" ? j : j + 1;
        id = 2 * (y * W + i);
        a = v(i, y);
        b = v(i + 1, y);
        p = [i + (0.5 - a) / (b - a), y];
      } else {
        const X = s === "L" ? i : i + 1;
        id = 2 * (j * W + X) + 1;
        a = v(X, j);
        b = v(X, j + 1);
        p = [X, j + (0.5 - a) / (b - a)];
      }
      pt.set(id, p);
      return id;
    };
    const Q = [
      "",
      "LB",
      "BR",
      "LR",
      "RT",
      "RTLB",
      "BT",
      "LT",
      "TL",
      "TB",
      "TLBR",
      "TR",
      "RL",
      "RB",
      "BL",
      "",
    ];
    for (let j = 0; j < h - 1; j++)
      for (let i = 0; i < W - 1; i++) {
        const k =
            (v(i, j) > 0.5 ? 8 : 0) |
            (v(i + 1, j) > 0.5 ? 4 : 0) |
            (v(i + 1, j + 1) > 0.5 ? 2 : 0) |
            (v(i, j + 1) > 0.5 ? 1 : 0),
          s = Q[k];
        for (let n = 0; n < s.length; n += 2) nx.set(E(i, j, s[n]), E(i, j, s[n + 1]));
      }
    const rdp = (P, e) => {
      if (P.length < 3) return P;
      const [a, b] = [P[0], P[P.length - 1]],
        dx = b[0] - a[0],
        dy = b[1] - a[1],
        l = Math.hypot(dx, dy) || 1;
      let m = 0,
        k = 0;
      for (let i = 1; i < P.length - 1; i++) {
        const d =
          l < 1.01 && dx * dx + dy * dy < 1e-6
            ? Math.hypot(P[i][0] - a[0], P[i][1] - a[1])
            : Math.abs(dy * (P[i][0] - a[0]) - dx * (P[i][1] - a[1])) / l;
        if (d > m) {
          m = d;
          k = i;
        }
      }
      return m > e
        ? rdp(P.slice(0, k + 1), e)
            .slice(0, -1)
            .concat(rdp(P.slice(k), e))
        : [a, b];
    };
    const loops = [];
    while (nx.size) {
      let s = nx.keys().next().value,
        k = s;
      const P = [];
      while (nx.has(k)) {
        P.push(pt.get(k));
        const n = nx.get(k);
        nx.delete(k);
        k = n;
      }
      if (P.length > 8) {
        const m = P.length >> 1;
        const S2 = rdp(P.slice(0, m + 1), 0.13)
          .slice(0, -1)
          .concat(rdp(P.slice(m).concat([P[0]]), 0.13).slice(0, -1));
        loops.push(S2.map((p) => new T3.Vector2((p[0] - 10) / cap, (H + 10 - p[1]) / cap)));
      }
    }
    const inside = (p, L) => {
      let r = false;
      for (let i = 0, j = L.length - 1; i < L.length; j = i++)
        if (
          L[i].y > p.y !== L[j].y > p.y &&
          p.x < ((L[j].x - L[i].x) * (p.y - L[i].y)) / (L[j].y - L[i].y) + L[i].x
        )
          r = !r;
      return r;
    };
    const outer = [];
    loops.forEach((L) => {
      L.d = loops.filter((M) => M !== L && inside(L[0], M)).length % 2;
    });
    loops
      .filter((L) => !L.d)
      .forEach((L) => {
        const s = new T3.Shape(L);
        s.L = L;
        outer.push(s);
      });
    loops
      .filter((L) => L.d)
      .forEach((L) => {
        const o = outer.find((s) => inside(L[0], s.L));
        if (o) o.holes.push(new T3.Path(L));
      });
    const g = new T3.ExtrudeGeometry(outer, {
      depth: 0.3,
      bevelEnabled: true,
      bevelThickness: 0.018,
      bevelSize: 0.014,
      bevelSegments: 2,
      curveSegments: 1,
    });
    g.computeBoundingBox();
    g.w = g.boundingBox.max.x;
    return g;
  };
  const WD = "900 expanded $px " + family,
    NR = "900 extra-condensed $px " + family,
    wm = new T3.MeshStandardMaterial({ color: "#fff", roughness: 0.42, envMapIntensity: 0.35 }),
    km = new T3.MeshStandardMaterial({ color: "#0a0607", roughness: 0.3, envMapIntensity: 0.7 });
  const mk = (g, m) => {
    const o = new T3.Mesh(g, m);
    o.castShadow = o.receiveShadow = true;
    scene.add(o);
    return o;
  };
  const gs = {},
    G = (t, f) => gs[t + f] || (gs[t + f] = trace(t, f));
  const poster = [
    ["Stop.", WD, wm],
    ["Check.", WD, wm],
    ["Then tap.", NR, wm],
  ].map(([t, f, m]) => mk(G(t, f), m));
  const word = (t, f, m) => ({ a: mk(G(t, f), m), k: 0 }),
    gm = wm.clone();
  gm.color.set("#8d8a8a");
  const W = {
    stop: word("Stop.", WD, wm),
    check: word("Check.", WD, gm),
    tap: word("Then tap.", NR, km),
    bad: word("Scam.", WD, wm),
    warn: word("Careful.", NR, km),
    calm: word("No flags.", NR, km),
  };
  /* phone */
  const phone = new T3.Group();
  scene.add(phone);
  const rr = (w, h, r) => {
    const s = new T3.Shape(),
      x = -w / 2,
      y = -h / 2;
    s.moveTo(x + r, y);
    s.lineTo(x + w - r, y);
    s.absarc(x + w - r, y + r, r, -Math.PI / 2, 0);
    s.lineTo(x + w, y + h - r);
    s.absarc(x + w - r, y + h - r, r, 0, Math.PI / 2);
    s.lineTo(x + r, y + h);
    s.absarc(x + r, y + h - r, r, Math.PI / 2, Math.PI);
    s.lineTo(x, y + r);
    s.absarc(x + r, y + r, r, Math.PI, Math.PI * 1.5);
    return s;
  };
  const body = new T3.Mesh(
    new T3.ExtrudeGeometry(rr(1.5, 3.1, 0.2), {
      depth: 0.1,
      bevelEnabled: true,
      bevelThickness: 0.035,
      bevelSize: 0.035,
      bevelSegments: 5,
      curveSegments: 14,
    }),
    new T3.MeshStandardMaterial({ color: "#17171a", metalness: 0.95, roughness: 0.22, envMapIntensity: 1.5 }),
  );
  body.position.z = -0.1;
  body.castShadow = true;
  phone.add(body);
  const sc = document.createElement("canvas");
  sc.width = 568;
  sc.height = 1208;
  const sx = sc.getContext("2d"),
    tex = (c) => {
      const t = new T3.CanvasTexture(c);
      t.colorSpace = T3.SRGBColorSpace;
      t.anisotropy = 8;
      return t;
    },
    st = tex(sc);
  const sg = new T3.ShapeGeometry(rr(1.42, 3.02, 0.17), 14);
  {
    const p = sg.attributes.position,
      u = sg.attributes.uv;
    for (let i = 0; i < p.count; i++) u.setXY(i, p.getX(i) / 1.42 + 0.5, p.getY(i) / 3.02 + 0.5);
  }
  const sm3 = new T3.MeshBasicMaterial({ map: st });
  const scr = new T3.Mesh(sg, sm3);
  scr.position.z = 0.04;
  phone.add(scr);
  let blk = null;
  const drawS = (v) => {
    if (v === blk) return;
    blk = v;
    const x = sx;
    x.textAlign = "left";
    x.fillStyle = "#f1efee";
    x.fillRect(0, 0, 568, 1208);
    x.fillStyle = "#0a0607";
    x.beginPath();
    x.roundRect(214, 22, 140, 36, 18);
    x.fill();
    x.font = "700 26px " + family;
    x.fillText("9:41", 44, 52);
    x.font = "800 36px " + family;
    x.fillText("Unknown sender", 40, 136);
    x.font = "500 24px " + family;
    x.fillStyle = "#555";
    x.fillText("Text message, today", 40, 172);
    x.fillStyle = v !== "Check with Aegis" ? "#0a0607" : "#d9041b";
    x.fillRect(40, 1040, 488, 104);
    x.fillStyle = "#fff";
    x.font = "800 36px " + family;
    x.textAlign = "center";
    x.fillText(v, 284, 1104);
    x.textAlign = "left";
    st.needsUpdate = true;
  };
  drawS("Check with Aegis");
  /* message pieces that lift off the glass */
  const slabs = [];
  let linkY = 0.1,
    buzz = 0,
    spread = 0,
    wasLive = false,
    playing = false;
  const wrap = (x, t, w) => {
    const o = [];
    let l = "";
    for (let s of t.split(" ")) {
      while (x.measureText(s).width > w) {
        let n = s.length;
        while (x.measureText(s.slice(0, n)).width > w) n--;
        const b =
          Math.max(s.lastIndexOf("/", n - 1), s.lastIndexOf("-", n - 1), s.lastIndexOf("?", n - 1)) + 1;
        if (b > 9) n = b;
        if (l) {
          o.push(l);
          l = "";
        }
        o.push(s.slice(0, n));
        s = s.slice(n);
      }
      const m = l ? l + " " + s : s;
      if (x.measureText(m).width > w) {
        o.push(l);
        l = s;
      } else l = m;
    }
    if (l) o.push(l);
    return o;
  };
  const card = (lines, bg, fg, f, pad, lh, W2) => {
    const c = document.createElement("canvas");
    c.width = W2;
    c.height = lines.length * lh + pad * 2;
    const x = c.getContext("2d");
    x.fillStyle = bg;
    x.fillRect(0, 0, c.width, c.height);
    x.fillStyle = fg;
    x.font = f;
    lines.forEach((l, i) => x.fillText(l, pad, pad + lh * (i + 0.76)));
    return c;
  };
  const box = (c, edge) => {
    const w = c.width / 400,
      h = c.height / 400,
      e = new T3.MeshStandardMaterial({ color: edge, roughness: 0.5 }),
      f = new T3.MeshBasicMaterial({ map: tex(c) });
    const m = new T3.Mesh(new T3.BoxGeometry(w, h, 0.035), [e, e, e, e, f, e]);
    m.castShadow = true;
    m.h = h;
    m.w = w;
    return m;
  };
  const setMsg = (parts) => {
    linkY = 0.35;
    slabs.splice(0).forEach((s) => {
      phone.remove(s.m);
      s.m.traverse((o) => {
        if (o.geometry) {
          o.geometry.dispose();
          [].concat(o.material).forEach((a) => {
            a.map?.dispose();
            a.dispose();
          });
        }
      });
    });
    const x = sx,
      U = uniq(parts);
    let y = 1;
    parts.forEach((t, i) => {
      x.font = "600 33px " + family;
      const ls = wrap(x, t, 452).slice(0, 5),
        fl = flag(t),
        m = box(
          card(ls, "#ffffff", "#0a0607", "600 33px " + family, 18, 42, 488),
          fl ? "#d9041b" : "#cfcaca",
        );
      const s = { m, y: y - m.h / 2, i, fl, n: parts.length, f: 0, k: 0 };
      if (fl) {
        const c = document.createElement("canvas");
        c.width = 488;
        c.height = ls.length * 42 + 36;
        const u = c.getContext("2d");
        u.font = "600 33px " + family;
        u.fillStyle = "#d9041b";
        let inL = false;
        ls.forEach((l, q) => {
          const bar = (a, b) =>
            u.fillRect(
              18 + u.measureText(l.slice(0, a)).width,
              18 + 42 * (q + 0.76) + 6,
              u.measureText(l.slice(a, b)).width,
              6,
            );
          if (fl === F[0]) {
            const a = l.indexOf("http");
            if (a >= 0) {
              inL = true;
              bar(a, l.length);
            } else if (inL) bar(0, l.length);
          } else for (const z of l.matchAll(fl[0])) bar(z.index, z.index + z[0].length);
        });
        s.u = new T3.Mesh(
          new T3.PlaneGeometry(m.w, m.h),
          new T3.MeshBasicMaterial({ map: tex(c), transparent: true, opacity: 0, depthWrite: false }),
        );
        s.u.position.z = 0.022;
        m.add(s.u);
        x.font = "800 40px " + family;
        const tt = U.indexOf(fl) + 1 + "  " + fl[1];
        s.tag = box(
          card(
            [tt],
            "#d9041b",
            "#fff",
            "800 40px " + family,
            20,
            46,
            Math.ceil(x.measureText(tt).width) + 44,
          ),
          "#8d0010",
        );
        m.add(s.tag);
        s.ln = new T3.Mesh(new T3.BoxGeometry(1, 0.03, 0.02), new T3.MeshBasicMaterial({ color: "#d9041b" }));
        m.add(s.ln);
        if (/:\/\//.test(t)) linkY = s.y;
      }
      slabs.push(s);
      phone.add(m);
      y -= m.h + 0.05;
    });
  };
  const showStory = () => setMsg(cut(SAMPLES[story].text)),
    showLive = () => setMsg(live.sample >= 0 ? cut(SAMPLES[live.sample].text) : PRIVATE);
  showStory();
  const setStory = (i) => {
    story = i;
    showStory();
    $("says").textContent = SAMPLES[i].says;
  };
  /* thumb */
  const hand = new T3.Group();
  {
    const P = [];
    for (let i = 0; i <= 16; i++) {
      const a = ((i / 16) * Math.PI) / 2;
      P.push(new T3.Vector2(Math.sin(a) * 0.27, 0.3 - Math.cos(a) * 0.3));
    }
    P.push(
      new T3.Vector2(0.292, 0.62),
      new T3.Vector2(0.262, 1.05),
      new T3.Vector2(0.3, 1.5),
      new T3.Vector2(0.36, 2.3),
      new T3.Vector2(0.42, 7),
    );
    const cu = new T3.SplineCurve(P).getPoints(70);
    cu[0].x = 0;
    const g = new T3.LatheGeometry(cu, 40);
    g.scale(1.08, 1, 0.86);
    const f = new T3.Mesh(
      g,
      new T3.MeshStandardMaterial({ color: "#9a5f42", roughness: 0.55, envMapIntensity: 0.5 }),
    );
    f.castShadow = true;
    const n = new T3.Mesh(
      new T3.SphereGeometry(0.17, 24, 18),
      new T3.MeshStandardMaterial({ color: "#d9a88f", roughness: 0.25 }),
    );
    n.scale.set(0.98, 1.3, 0.32);
    n.position.set(0, 0.33, 0.2);
    hand.add(f, n);
  }
  hand.rotation.set(-1.02, -0.1, -2.72, "YXZ");
  scene.add(hand);
  const bc = document.createElement("canvas");
  bc.width = bc.height = 64;
  {
    const x = bc.getContext("2d"),
      g = x.createRadialGradient(32, 32, 2, 32, 32, 32);
    g.addColorStop(0, "rgba(0,0,0,1)");
    g.addColorStop(1, "rgba(0,0,0,0)");
    x.fillStyle = g;
    x.fillRect(0, 0, 64, 64);
  }
  const blob = new T3.Mesh(
    new T3.PlaneGeometry(1, 1),
    new T3.MeshBasicMaterial({ map: new T3.CanvasTexture(bc), transparent: true, depthWrite: false }),
  );
  phone.add(blob);
  /* dust and burst */
  const N = 520,
    dp = new Float32Array(N * 3),
    dv = [];
  for (let i = 0; i < N; i++) {
    dp.set([(Math.random() - 0.5) * 16, (Math.random() - 0.5) * 8, Math.random() * 11 - 3], i * 3);
    dv.push(Math.random() * 6.28);
  }
  const dot = document.createElement("canvas");
  dot.width = dot.height = 64;
  {
    const x = dot.getContext("2d"),
      g = x.createRadialGradient(32, 32, 0, 32, 32, 32);
    g.addColorStop(0, "rgba(255,255,255,1)");
    g.addColorStop(0.5, "rgba(255,255,255,.5)");
    g.addColorStop(1, "rgba(255,255,255,0)");
    x.fillStyle = g;
    x.fillRect(0, 0, 64, 64);
  }
  const dg = new T3.BufferGeometry();
  dg.setAttribute("position", new T3.BufferAttribute(dp, 3));
  const dm = new T3.PointsMaterial({
    map: new T3.CanvasTexture(dot),
    size: 0.05,
    transparent: true,
    opacity: 0.4,
    depthWrite: false,
    blending: T3.AdditiveBlending,
  });
  scene.add(new T3.Points(dg, dm));
  /* the field: the same text on hundreds of phones; the wave starts at yours */
  scene.fog = new T3.Fog("#000", 900, 1000);
  const cells = [];
  for (let z = -22; z <= 2; z++)
    for (let x = -15; x <= 15; x++) {
      const X = x * 2.5 + (z & 1 ? 1.25 : 0),
        Z = z * 3.3;
      if (Math.hypot(X, Z) < 2.4 || (z > 0 && Math.abs(X) < 4)) continue;
      cells.push({
        x: X,
        z: Z,
        y: Math.sin(x * 12.9 + z * 78.2) * 0.5 * 0.5,
        t: Math.sin(x * 4.1 + z * 9.7) * 0.5 + 0.5,
        d: Math.hypot(X, Z),
      });
    }
  const NC = cells.length,
    cb = new T3.InstancedMesh(
      new T3.BoxGeometry(1.5, 3.1, 0.12),
      new T3.MeshStandardMaterial({ color: "#1a1a1e", metalness: 0.8, roughness: 0.35 }),
      NC,
    );
  const mc = document.createElement("canvas");
  mc.width = 128;
  mc.height = 264;
  {
    const x = mc.getContext("2d");
    x.fillStyle = "#fff";
    x.fillRect(0, 0, 128, 264);
    x.fillStyle = "#888";
    for (const [a, b, c] of [
      [12, 26, 70],
      [12, 52, 104],
      [12, 66, 88],
      [12, 92, 104],
      [12, 106, 60],
      [12, 132, 96],
    ])
      x.fillRect(a, b, c, 7);
    x.fillStyle = "#444";
    x.fillRect(12, 222, 104, 24);
  }
  const cs = new T3.InstancedMesh(
    new T3.PlaneGeometry(1.38, 2.96),
    new T3.MeshBasicMaterial({ map: tex(mc) }),
    NC,
  );
  for (const m of [cb, cs]) {
    m.frustumCulled = false;
    m.visible = false;
    scene.add(m);
  }
  const du = new T3.Object3D(),
    dc = new T3.Color(),
    hot = C("#ff1026").multiplyScalar(1.15),
    safe = C("#f4f2f1").multiplyScalar(0.92);
  let rang = false;
  const crowd = (T, act, now) => {
    const on = act === "crowd" && T > 0.955;
    cb.visible = cs.visible = on;
    backdrop.visible = !(on && T > 0.975);
    scene.fog.near = on ? 20 : 900;
    scene.fog.far = on ? 84 : 1000;
    if (T < 1.05) rang = false;
    if (!on) return;
    const w = key(T, [
      [1.075, -3],
      [1.21, 92],
    ]);
    if (w > 0 && !rang) {
      rang = true;
      swell();
    }
    cells.forEach((c, i) => {
      const lit = cl((T - 0.96 - c.d * 0.0014 - c.t * 0.02) / 0.012),
        k = cl((w - c.d) / 7),
        bump = Math.sin(k * Math.PI);
      du.position.set(c.x, c.y + Math.sin(now * 0.0007 + c.t * 9) * 0.05 + bump * 1.1, c.z);
      du.rotation.set(0, sm(k) * Math.PI * 2 + (c.t - 0.5) * 0.24, 0);
      du.updateMatrix();
      cb.setMatrixAt(i, du.matrix);
      du.translateZ(0.075);
      du.updateMatrix();
      cs.setMatrixAt(i, du.matrix);
      dc.copy(hot)
        .multiplyScalar(lit * (0.72 + 0.28 * Math.sin(now * 0.004 + c.t * 40)))
        .lerp(safe, sm(k))
        .multiplyScalar(1 + bump * 1.2);
      cs.setColorAt(i, dc);
    });
    cb.instanceMatrix.needsUpdate = cs.instanceMatrix.needsUpdate = cs.instanceColor.needsUpdate = true;
  };
  /* broken pieces that hang in the air when Stop lands */
  const NS = 210,
    sh = new T3.InstancedMesh(
      new T3.TetrahedronGeometry(0.11),
      new T3.MeshStandardMaterial({ color: "#fff", roughness: 0.35, envMapIntensity: 0.8 }),
      NS,
    ),
    sd = [];
  for (let i = 0; i < NS; i++) {
    const a = Math.random() * 6.283,
      b = Math.random();
    sd.push({
      x: Math.cos(a),
      y: Math.sin(a) * 0.72,
      z: 0.15 + b * 1.15,
      r: 1.6 + Math.random() * 4.6,
      s: 0.35 + Math.random() * Math.random() * 2.1,
      a: Math.random() * 6,
      b: Math.random() * 6,
    });
    sh.setColorAt(i, C(i % 3 ? "#ffffff" : i % 2 ? "#0a0607" : "#ff2438"));
  }
  sh.castShadow = true;
  sh.frustumCulled = false;
  sh.visible = false;
  scene.add(sh);
  const shards = (T, act) => {
    sh.visible = act === "stop";
    if (!sh.visible) return;
    const t = T - 0.342,
      e = 1 - Math.exp(-t * 95) + t * 1.1;
    sd.forEach((s, i) => {
      const R = 1 + s.r * e;
      du.position.set(s.x * R, s.y * R * 0.8 - t * t * 16, s.z * R * 0.72 - 0.5);
      du.rotation.set(s.a + e * 3 + t * 9, s.b + e * 2 + t * 7, 0);
      du.scale.setScalar(s.s);
      du.updateMatrix();
      sh.setMatrixAt(i, du.matrix);
    });
    du.scale.setScalar(1);
    sh.instanceMatrix.needsUpdate = true;
  };
  /* light shaft */
  const shaft = new T3.Mesh(
    new T3.ConeGeometry(2.6, 11, 48, 1, true),
    new T3.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      side: 2,
      blending: T3.AdditiveBlending,
      uniforms: { o: { value: 0 } },
      vertexShader:
        "varying vec2 u;varying float f;void main(){u=uv;vec4 m=modelViewMatrix*vec4(position,1.);f=abs(dot(normalize(normalMatrix*normal),normalize(-m.xyz)));gl_Position=projectionMatrix*m;}",
      fragmentShader:
        "uniform float o;varying vec2 u;varying float f;void main(){gl_FragColor=vec4(1.,.93,.9,1.)*o*pow(clamp(f,0.001,1.),2.2)*pow(clamp(u.y,0.001,1.),1.3);}",
    }),
  );
  shaft.position.set(-0.6, 3.1, -1);
  shaft.rotation.z = -0.14;
  scene.add(shaft);
  /* grade: glow, lens fringe, grain, vignette */
  const rt = (w, h, s) => new T3.WebGLRenderTarget(w, h, { type: T3.HalfFloatType, samples: s || 0 });
  let A, B1, B2;
  const oc = new T3.OrthographicCamera(-1, 1, 1, -1, 0, 1),
    qs = new T3.Scene(),
    qm = new T3.Mesh(new T3.PlaneGeometry(2, 2));
  qs.add(qm);
  const vs = "varying vec2 u;void main(){u=uv;gl_Position=vec4(position.xy,0.,1.);}";
  const bl = new T3.ShaderMaterial({
    vertexShader: vs,
    uniforms: { t: { value: null }, d: { value: new T3.Vector2() }, c: { value: 0 } },
    fragmentShader:
      "uniform sampler2D t;uniform vec2 d;uniform float c;varying vec2 u;void main(){vec3 s=vec3(0.);float w=0.;for(int i=-8;i<=8;i++){float g=exp(-float(i*i)/26.);vec3 p=texture2D(t,u+d*float(i)).rgb;if(c>.5)p*=smoothstep(.85,1.5,max(p.r,max(p.g,p.b)));s+=clamp(p,0.,4.)*g;w+=g;}gl_FragColor=vec4(s/w,1.);}",
  });
  const fx = new T3.ShaderMaterial({
    vertexShader: vs,
    uniforms: {
      t: { value: null },
      b: { value: null },
      n: { value: 0 },
      k: { value: 0 },
      f: { value: 0 },
      a: { value: 1 },
      gl: { value: 0.55 },
    },
    fragmentShader: `uniform sampler2D t,b;uniform float n,k,f,a,gl;varying vec2 u;float r(vec2 p){return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453);}vec3 aces(vec3 x){return clamp((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14),0.,1.);}void main(){vec2 c=u-.5;float d=dot(c,c);vec2 o=c*(.0022+k*.02)*(.4+d*3.);vec3 s=vec3(0.);for(int i=0;i<6;i++){float j=float(i)/6.*k*.09;s+=vec3(texture2D(t,u-c*j+o).r,texture2D(t,u-c*j).g,texture2D(t,u-c*j-o).b);}s/=6.;s+=texture2D(b,u).rgb*gl;s*=1.-smoothstep(.12,.75,d)*.8;s=aces(s*.92);s=pow(s,vec3(1./2.2));s+=(r(u*vec2(a,1.)+fract(n))-.5)*.055;s=mix(s,vec3(1.),f);gl_FragColor=vec4(s,1.);}`,
  });
  /* frame */
  let ql = 1,
    aa = 4,
    step = 0,
    slow = 0,
    seen = -120,
    lt = 0; /* ql: sharpness, lowered when the device cannot keep up */
  let w = 0,
    h = 0,
    asp = 1,
    por = false;
  const size = () => {
    w = innerWidth;
    h = innerHeight;
    asp = w / h;
    por = asp < 0.95;
    const d = Math.min(devicePixelRatio || 1, w < 800 ? 1.6 : 1.5) * ql;
    R.setPixelRatio(d);
    R.setSize(w, h, false);
    [A, B1, B2].forEach((x) => x && x.dispose());
    A = rt((w * d) | 0, (h * d) | 0, aa);
    B1 = rt((w / 4) | 0, (h / 4) | 0);
    B2 = rt((w / 4) | 0, (h / 4) | 0);
    fx.uniforms.a.value = asp;
    const D = 13 * (por ? 1.32 : 1),
      vh = 2 * D * Math.tan(Math.PI / 12),
      vw = vh * asp;
    if (por) {
      const c = (vw * 0.9) / poster[1].geometry.w;
      poster.forEach((p, i) => {
        p.scale.setScalar(c);
        p.position.set(-vw * 0.45, 1.8 + (2 - i) * c * 1.1, -0.6);
      });
    } else {
      const L = -vw * (0.46 + 0.27),
        av = vw * 0.74 - 1.35,
        c = Math.min(1.1, av / poster[1].geometry.w);
      poster.forEach((p, i) => {
        p.scale.setScalar(c);
        p.position.set(L, 0.8 + (1 - i) * c * 1.17 - c * 0.35, -0.5);
      });
    }
    for (const n in W) {
      const o = W[n],
        g = o.a.geometry.w,
        lv = n === "bad" || n === "calm" || n === "warn",
        dist = (lv && !por ? 11.7 : 9.6) * (por ? 1.25 : 1) + 1.3,
        wv = 2 * dist * Math.tan(Math.PI / 12) * asp;
      if (por) {
        o.c = (wv * (n === "check" ? 0.76 : n === "calm" || n === "warn" ? 0.6 : 0.84)) / g;
        o.xa = (-o.c * g) / 2;
        o.y = 1.95;
      } else if (lv) {
        o.c = Math.min(n !== "bad" ? 0.8 : 0.95, (wv * 0.4) / g);
        o.xa = (-o.c * g) / 2;
        o.y = n !== "bad" ? 2.02 : 1.8;
      } else {
        o.c = Math.min(2.2, (wv * 0.655 - 1.05) / g) * (n === "check" ? 0.76 : n === "tap" ? 0.87 : 1);
        o.xa = -1.05 - g * o.c;
        o.y = -o.c * 0.5 + 0.1;
      }
    }
  };
  /* camera: time, eye, target, screen shift */
  const Kc = [
    [0, [0, 0.25, 13, 0, 0, 0, -0.27, 0]],
    [0.055, [0, 0.2, 12.6, 0, 0, 0, -0.27, 0]],
    [0.15, [1.5, 0.5, 6.4, 0, 0.1, 0, -0.06, 0]],
    [0.24, [-2.3, -1.1, 5.2, 0.1, 0, 0.2, 0.03, 0]],
    [0.325, [-1.75, -0.75, 3.9, 0.1, 0.12, 0.35, 0.02, 0]],
    [0.35, [0, -0.5, 9.3, 0, 0.05, 0, -0.2, 0]],
    [0.48, [0, -0.3, 9.8, 0, 0.05, 0, -0.2, 0]],
    [0.53, [1.1, 0.45, 8.3, 0.1, 0.05, 0.2, -0.17, 0]],
    [0.7, [-0.9, 0.3, 8.1, 0, 0.05, 0.2, -0.17, 0]],
    [0.76, [0.4, -0.2, 9.6, 0, 0.05, 0, -0.2, 0]],
    [0.9, [-0.4, 0.1, 9.2, 0, 0.05, 0, -0.2, 0]],
    [0.95, [0, 0.1, 9.4, 0, 0.05, 0, 0, 0]],
    [1.07, [-3.2, 3.4, 18, 0, -0.2, -5, 0, 0]],
    [1.2, [2.4, 8.6, 25, 0, -1.4, -15, 0, 0]],
    [1.255, [2.8, 9.2, 26, 0, -1.4, -15, 0, 0]],
    [1.3, [0, 0.1, 9.4, 0, 0.05, 0, -0.23, 0]],
  ];
  const Kp = (k) => {
    const v = k.slice();
    v[2] *= por ? 1.28 : 1;
    v[0] *= por ? 0.7 : 1;
    if (por) v[6] = 0;
    return v;
  };
  const wall = { red: C("#d9041b"), black: C("#0b0708"), white: C("#efeceb") };
  let T = 0,
    last = 0,
    shake = 0,
    punch = 0,
    
    prev = "red",
    auto = 0,
    mx = 0,
    my = 0,
    scan = 0;
  const dmp = (a, b, r, dt) => mix(a, b, 1 - Math.exp(-r * dt));
  const CH = [
    ["Text", 0.075],
    ["Stop", 0.342],
    ["Check", 0.495],
    ["Tap", 0.735],
    ["Warn", 0.94],
  ];
  const bars = CH.map(([n, t]) => {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("aria-label", "Go to " + n);
    const bar = document.createElement("b"),
      rail = document.createElement("i"),
      lab = document.createElement("span");
    rail.append(bar);
    lab.textContent = n;
    b.append(rail, lab);
    b.onclick = () => {
      const f = (t + 0.012) / END;
      scrollTo(0, f * ($("track").offsetHeight - innerHeight));
      if (auto > 0) auto = f;
    };
    $("ch").append(b);
    return bar;
  });
  const caps = [...$("sub").children],
    cr = [
      [0.1, 0.165],
      [0.175, 0.24],
      [0.25, 0.335],
      [0.36, 0.48],
      [0.535, 0.715],
      [0.775, 0.925],
      [0.985, 1.075],
      [1.1, 1.24],
    ];
  const target = () => {
    const m = $("track").offsetHeight - innerHeight;
    return m > 0 && !q.matches ? cl(scrollY / m) * END : 0;
  };
  const L3 = new T3.Vector3(),
    frame = (now, force) => {
      const gapS = (now - last) / 1000 || 0.016,
        dt = Math.min(0.05, gapS);
      last = now;
      const rm = q.matches,
        ck = $("check").getBoundingClientRect(),
        lv = ck.top < innerHeight * 0.55;
      const goal = lv ? END : target();
      T = rm || force ? goal : dmp(T, goal, 7, dt);
      if (rm) auto = 0; // reduced motion can be switched on mid-film; never scroll for the visitor then
      if (auto && !force) {
        const m = $("track").offsetHeight - innerHeight;
        auto = Math.min(1, auto + Math.min(0.5, gapS) / 40);
        scrollTo(0, auto * m);
        if (auto >= 1) {
          auto = 0;
          scrollTo({ top: $("check").offsetTop, behavior: "smooth" });
        }
      }
      live.t += dt;
      const inF = !lv && T > 0.075 && T < 1.285 && !rm;
      B.classList.toggle("sf-film", inF);
      $("open").classList.toggle("gone", T > 0.03 || lv);
      B.classList.toggle("sf-done", lv);
      bars.forEach(
        (b, i) =>
          (b.style.transform =
            "scaleX(" + cl((T - CH[i][1]) / ((CH[i + 1] ? CH[i + 1][1] : END) - CH[i][1])) + ")"),
      );
      if (auto > 0 !== playing) {
        playing = auto > 0;
        $("pp").textContent = playing ? "Pause" : "Play";
      }
      if (lv !== wasLive) {
        if (!lv) showStory();
        else if (live.phase !== "idle") showLive();
      }
      wasLive = lv;
      caps.forEach((c, i) => c.classList.toggle("on", inF && T > cr[i][0] && T < cr[i][1]));
      const act =
        T < 0.075
          ? "open"
          : T < 0.342
            ? "night"
            : T < 0.495
              ? "stop"
              : T < 0.735
                ? "check"
                : T < 0.94
                  ? "tap"
                  : T < 1.275
                    ? "crowd"
                    : "live";
      let g =
        act === "open" || act === "stop"
          ? "red"
          : act === "night" || act === "check" || act === "crowd"
            ? "black"
            : "white";
      if (act === "live") g = live.phase === "check" ? "black" : live.v === "bad" ? "red" : "white";
      if (g !== prev) {
        if ((g === "red" && act === "stop") || (live.v === "bad" && g === "red")) {
          shake = 1;
          punch = 1;
          if (act === "stop") boom(1);
        } else {
          punch = 0.55;
          boom(0.4);
        }
        prev = g;
      }
      B.classList.toggle("sf-ink", g === "white");
      const r1 = rm || force ? 99 : g === "red" ? 16 : 8;
      wallM.color.lerp(wall[g], 1 - Math.exp(-r1 * dt));
      const dark = g === "black";
      spot.intensity = dmp(spot.intensity, dark ? 46 : g === "white" ? 560 : 620, r1, dt);
      hemi.intensity = dmp(hemi.intensity, dark ? 0.09 : g === "white" ? 1.5 : 1.05, r1, dt);
      rim.intensity = dmp(rim.intensity, dark ? 46 : 12, r1, dt);
      shaft.material.uniforms.o.value = dmp(shaft.material.uniforms.o.value, dark ? 0.42 : 0.03, 6, dt);
      body.material.envMapIntensity = dark ? 1.1 : 1.5;
      const on = key(T, [
        [0.055, 1],
        [0.075, 0],
        [0.1, 0],
        [0.115, 1.12],
        [0.14, 1],
        [1, 1],
      ]);
      sm3.color.setScalar(on * (act === "check" ? 0.62 : 1));
      slabs.forEach((s) => {
        s.m.material[4].color.setScalar(Math.max(on, 0.02));
      });
      glow.intensity = dark ? on * 5 : 0;
      poster.forEach((p, i) => {
        const k = cl((T - 0.05 - i * 0.006) / 0.07);
        p.visible = k < 1;
        p.position.z = (por ? -0.6 : -0.5) + sm(k) * (i === 1 ? 7 : 5);
        p.rotation.y = sm(k) * 0.5;
      });
      const tg = {
        stop: act === "stop",
        check: act === "check",
        tap: act === "tap",
        bad: act === "live" && live.v === "bad",
        warn: act === "live" && live.v === "warn",
        calm: act === "live" && live.v === "calm",
      };
      for (const n in W) {
        const o = W[n];
        o.k = rm || force ? +tg[n] : dmp(o.k, +tg[n], tg[n] ? (n === "stop" || n === "bad" ? 11 : 7) : 9, dt);
        const k = 1 - o.k;
        {
          const m = o.a;
          m.visible = o.k > 0.004;
          m.scale.setScalar(o.c);
          let x = o.xa,
            y = o.y;
          if (n === "stop" || n === "bad") y += k * 9;
          else if (n === "check") x -= k * 16;
          else y -= k * 7;
          m.position.set(x, y, n === "check" ? -0.75 : -1.35);
          m.rotation.z = n === "stop" || n === "bad" ? k * 0.2 : 0;
        }
      }
      /* pieces */
      scan = live.phase === "check" && act === "live" ? live.t / 1.9 : -1;
      let up =
        act === "live"
          ? live.phase === "check"
            ? sm(cl(live.t * 1.4))
            : live.v === "bad" || live.v === "warn"
              ? 0.85
              : 0
          : key(T, [
              [0.5, 0],
              [0.56, 1],
              [0.71, 1],
              [0.745, 0],
            ]);
      phone.lift = rm || force ? up : dmp(phone.lift || 0, up, 9, dt);
      const fall =
        act === "live"
          ? 0
          : key(T, [
              [0.845, 0],
              [0.9, 1],
            ]);
      slabs.forEach((s) => {
        const film = act !== "live",
          w = 0.19 / s.n,
          st = 0.522 + s.i * w,
          out = film
            ? 1 -
              key(T, [
                [0.715, 0],
                [0.735, 1],
              ])
            : 1,
          a =
            (film
              ? key(T, [
                  [st, 0],
                  [st + 0.014, 1],
                ])
              : phone.lift) * out,
          foc = film
            ? key(T, [
                [st + w, 1],
                [st + w + 0.012, 0],
              ])
            : 1;
        s.k = rm || force ? a : dmp(s.k, a, 12, dt);
        s.f = rm || force ? a * foc : dmp(s.f, a * (film ? 0.12 + 0.88 * foc : 0.7), 10, dt);
        const ar = T < 0.07 || T > 0.2 || !film ? 1 : cl((T - 0.112 - s.i * 0.014) / 0.008);
        if (ar > 0 && ar < 1) buzz = 1;
        s.m.visible = fall < 0.999 && ar > 0;
        s.m.position.set(
          fall * (s.i % 2 ? -2.4 : 2.6),
          s.y - (por ? s.i * 0.2 * spread : 0) - fall * fall * 5.5,
          0.06 + s.f * (por ? 0.45 : 0.8) + (1 - ar) * 0.5 + fall * 1.6,
        );
        s.m.rotation.set(fall * 2.4 * (s.i % 2 ? 1 : -1), -0.07 * s.f, fall * 2.1 * (s.i % 2 ? 1 : -1));
        const lit =
          act === "check"
            ? 0.34 +
              0.66 *
                Math.max(
                  s.k * foc,
                  T < 0.52
                    ? 1 -
                        key(T, [
                          [0.5, 0],
                          [0.52, 1],
                        ])
                    : 0,
                  T > 0.712
                    ? key(T, [
                        [0.712, 0],
                        [0.73, 1],
                      ])
                    : 0,
                )
            : 1;
        s.m.material[4].color.setScalar(Math.max(on, 0.02) * lit);
        if (s.tag) {
          s.u.material.opacity = s.k;
          const z = Math.max(0.01, s.k * (por ? 0.82 : 1.1));
          s.tag.visible = s.ln.visible = s.k > 0.02;
          s.tag.scale.setScalar(z);
          if (por) {
            s.tag.position.set(0, -s.m.h / 2 - 0.1, 0.03);
            s.ln.visible = false;
          } else {
            s.tag.position.set(s.m.w / 2 + 0.16 + (s.tag.w * z) / 2, 0, 0.02);
            s.ln.scale.x = 0.2 * s.k;
            s.ln.position.set(s.m.w / 2 + 0.1 * s.k, 0, 0.01);
          }
        }
      });
      spread =
        rm || force
          ? +(act === "check" || act === "live")
          : dmp(spread, +(act === "check" || act === "live"), 8, dt);
      /* thumb */
      const d =
          act === "live"
            ? 6
            : key(T, [
                [0.12, 5],
                [0.21, 1.9],
                [0.29, 0.55],
                [0.328, 0.27],
                [0.488, 0.27],
                [0.525, 5],
                [0.77, 4],
                [0.832, 0.02],
                [0.86, 0.02],
                [0.93, 6],
              ]),
        tY = T < 0.62 ? linkY - 0.04 : -1.12,
        tX = T < 0.62 ? 0.22 : 0.18;
      const fr = T > 0.342 && T < 0.49 ? 0 : Math.sin(now * 0.013) * 0.006 * cl(1.5 - d);
      hand.position.set(tX + d * 0.32, tY - d * 0.55 + fr, 0.13 + d * 0.62);
      hand.visible = d < 4.9;
      blob.visible = d < 2;
      blob.position.set(tX - 0.03, tY + 0.02, 0.105);
      blob.scale.setScalar(0.42 + d * 0.75);
      blob.material.opacity = cl(0.62 - d * 0.42);
      drawS(
        (act === "tap" || act === "crowd") && T > 0.842
          ? "Scam found"
          : act === "live" && live.v === "bad"
            ? "Scam found"
            : act === "live" && live.v === "calm"
              ? "No flags"
              : act === "live" && live.v === "warn"
                ? "Be careful"
                : "Check with Aegis",
      );
      /* dust */
      const slow = act === "stop" ? 0.06 : act === "night" ? 0.5 : 1;
      for (let i = 0; i < N && !rm; i++) {
        dp[i * 3 + 1] += dt * slow * (0.05 + 0.05 * Math.sin(dv[i]));
        dp[i * 3] += dt * slow * 0.05 * Math.sin(now * 0.0004 + dv[i]);
        if (dp[i * 3 + 1] > 4) dp[i * 3 + 1] = -4;
      }
      dg.attributes.position.needsUpdate = true;
      dm.opacity = g === "white" ? 0 : dark ? 0.5 : 0.28;
      /* camera */
      const v = Kp(key(T, Kc));
      if (por) v[7] = act === "live" ? 0.2 : 0;
      if (por && act === "live") v[2] *= 1.42;
      if (act === "live" && !por) {
        v[2] += 2;
        v[7] = -0.065;
      }
      if (act === "live" && live.phase === "check") {
        v[2] -= 1.1 * sm(cl(live.t));
      }
      if (act === "live" && live.v) {
        v[2] -= 0.25;
      }
      shake *= Math.exp(-5.5 * dt);
      punch *= Math.exp(-5 * dt);
      if (rm) shake = punch = 0;
      const n = now * 0.001;
      cam.position.set(
        v[0] + mx * 0.35 + Math.sin(n * 0.6) * 0.04 + shake * 0.22 * Math.sin(n * 71),
        v[1] - my * 0.2 + Math.cos(n * 0.47) * 0.035 + shake * 0.26 * Math.sin(n * 83),
        v[2],
      );
      L3.set(v[3], v[4], v[5]);
      cam.lookAt(L3);
      cam.rotation.z += shake * 0.02 * Math.sin(n * 60);
      phone.ox = force || rm ? v[6] : dmp(phone.ox ?? v[6], v[6], 6, dt);
      phone.oy = force || rm ? v[7] : dmp(phone.oy ?? v[7], v[7], 6, dt);
      cam.aspect = asp;
      cam.setViewOffset(w, h, phone.ox * w, phone.oy * h, w, h);
      phone.rotation.y =
        act === "open" || T < 0.12
          ? -0.3 + mx * 0.2
          : key(T, [
              [0.12, -0.3],
              [0.2, 0],
              [1, 0],
            ]) + (act === "live" ? -0.16 + mx * 0.12 : 0);
      phone.rotation.x = act === "open" ? 0.02 : 0;
      buzz *= Math.exp(-7 * dt);
      phone.rotation.z = rm ? 0 : Math.sin(now * 0.11) * 0.022 * buzz;
      crowd(T, act, now);
      shards(T, act);
      /* scan light */
      if (scan >= 0) {
        sbar.visible = true;
        sbar.position.y = 1.5 - 3 * ((scan * 1.5) % 1);
      } else sbar.visible = false;
      if (act === "night" && T > 0.16 && (beat -= dt) < 0) {
        thump();
        beat = mix(1.1, 0.52, cl((T - 0.16) / 0.18));
      }
      R.setRenderTarget(A);
      R.render(scene, cam);
      const ps = (m, t) => {
        qm.material = m;
        R.setRenderTarget(t);
        R.render(qs, oc);
      };
      bl.uniforms.t.value = A.texture;
      bl.uniforms.c.value = 1;
      bl.uniforms.d.value.set(4 / w, 0);
      ps(bl, B1);
      bl.uniforms.t.value = B1.texture;
      bl.uniforms.c.value = 0;
      bl.uniforms.d.value.set(0, 4 / h);
      ps(bl, B2);
      fx.uniforms.t.value = A.texture;
      fx.uniforms.gl.value = dmp(fx.uniforms.gl.value, act === "check" ? 0.14 : 0.5, 5, dt);
      fx.uniforms.b.value = B2.texture;
      fx.uniforms.n.value = rm ? 0.3 : (now * 0.00137) % 1;
      fx.uniforms.k.value = punch * 0.8 + (rm ? 0 : Math.min(0.25, Math.abs(goal - T) * 1.2));
      ps(fx, null);
    };
  const sbar = new T3.Mesh(
    new T3.PlaneGeometry(1.9, 0.035),
    new T3.MeshBasicMaterial({ color: C("#ff2036").multiplyScalar(5) }),
  );
  sbar.position.z = 1.35;
  phone.add(sbar);
  size();
  on(window, "resize", () => {
    size();
    last = 0;
    active = performance.now();
  });
  on(
    window,
    "pointermove",
    (e) => {
      active = performance.now();
      if (e.pointerType === "mouse") {
        mx += (e.clientX / innerWidth - 0.5 - mx) * 0.12;
        my += (e.clientY / innerHeight - 0.5 - my) * 0.12;
      }
    },
    { passive: true },
  );
  on(
    window,
    "scroll",
    () => {
      active = performance.now();
    },
    { passive: true },
  );
  // Anything the visitor does outside the film's own buttons ends autoplay, or it would pull them back.
  // Clicks count too: Skip is a link, and assistive tech can click without a pointer or key event.
  // Capture runs this before a story button starts the film.
  const stop = (e) => {
    if (e.target.closest?.(e.type === "click" ? ".ctl button" : ".ctl")) return;
    auto = 0;
  };
  on(window, "click", stop, { capture: true });
  ["wheel", "touchstart", "keydown", "pointerdown"].forEach((e) => on(window, e, stop, { passive: true }));
  const span = () => $("track").offsetHeight - innerHeight;
  const playFrom = () => {
    scrollTo(0, 0);
    T = 0;
    auto = 0.03;
    active = performance.now();
  };
  $("pp").onclick = () => {
    auto = auto > 0 ? 0 : Math.min(0.98, Math.max(0.03, scrollY / span()));
  };
  const mode = () => {
    B.classList.toggle("sf-still", q.matches);
    active = performance.now();
    size();
  };
  on(q, "change", () => {
    // The film's track changes height here: keep the checker where it was, or go back to the opening.
    const top = () => $("check").getBoundingClientRect().top,
      was = top();
    auto = 0;
    mode();
    if (was < innerHeight) scrollBy(0, top() - was);
    else scrollTo(0, 0);
  });
  mode();
  // Slow devices get a softer picture; a scene nobody has touched for 5 seconds stops moving, so it
  // doesn't distract from reading or drain a battery.
  const loop = (n) => {
    if (!cv.isConnected) return dispose(); // the page has been left; React cleans up a moment later
    raf = requestAnimationFrame(loop);
    const gap = n - lt;
    lt = n;
    if (auto > 0 || live.phase === "check") active = n;
    if (document.hidden || n - active > 5000 || $("check").getBoundingClientRect().bottom <= 0) return;
    if (gap < 120) {
      slow = slow * 0.96 + gap * 0.04;
      if (++seen > 80 && slow > 25 && step < 3) {
        step++;
        seen = 0;
        slow = 16;
        if (step === 1) {
          aa = 2;
          spot.shadow.mapSize.set(1024, 1024);
          if (spot.shadow.map) {
            spot.shadow.map.dispose();
            spot.shadow.map = null;
          }
        } else ql = step === 2 ? 0.88 : 0.78;
        size();
      }
    }
    frame(n);
  };
  const dispose = () => {
    if (off.signal.aborted) return;
    off.abort();
    cancelAnimationFrame(raf);
    B.classList.remove("sf-on", "sf-film", "sf-done", "sf-ink", "sf-still");
    $("ch")?.replaceChildren();
    if (ac) ac.close();
    for (const root of [scene, qs])
      root.traverse((o) => {
        o.geometry?.dispose();
        [].concat(o.material || []).forEach((m) => {
          m.map?.dispose();
          m.dispose();
        });
      });
    [A, B1, B2].forEach((x) => x && x.dispose());
    scene.environment?.dispose();
    R.dispose();
    R.forceContextLoss();
    cv.remove();
  };
  on(cv, "webglcontextlost", dispose);
  signal.addEventListener("abort", dispose, { once: true });
  // The page grows when the film arrives. If the visitor has already scrolled to the checker, keep it where it was.
  const before = $("check").getBoundingClientRect().top;
  B.classList.add("sf-on");
  if (scrollY > 0) scrollBy(0, $("check").getBoundingClientRect().top - before);
  active = performance.now();
  raf = requestAnimationFrame(loop);
  return {
    play: (i) => {
      setStory(i);
      playFrom();
    },
    live: (phase, v, sample) => {
      live.phase = phase;
      live.v = v;
      live.t = 0;
      live.sample = sample;
      active = performance.now();
      if (wasLive) {
        if (phase === "idle") showStory();
        else showLive();
      }
      if (phase === "done") boom(v === "bad" ? 1 : 0.35);
    },
    dispose,
  };
}
