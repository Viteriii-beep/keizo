// Keizo · Centro en vivo.
// Tu web flota dentro del domo de energía de Keizo. Todo lo que pasa en la escena sale de datos reales:
// cada ataque que bloquea el agente llega como un cometa desde la dirección de su IP y revienta contra
// el domo; cada revisión 24/7 es un rayo del dron de Keizo hacia tu web. Si no pasa nada, el domo
// solo vigila: nunca se inventan eventos.
(function () {
  "use strict";
  var box = document.querySelector("[data-live]");
  var dataEl = document.getElementById("live-data");
  if (!box || !dataEl || !window.fetch) return;

  var initial;
  try { initial = JSON.parse(dataEl.textContent); } catch (e) { return; }

  var endpoint = box.getAttribute("data-live");
  var canvas = box.querySelector("[data-live-canvas]");
  var ctx = canvas && canvas.getContext ? canvas.getContext("2d") : null;
  var stage = box.querySelector("[data-live-stage]");
  var feed = box.querySelector("[data-live-feed]");
  var clockEl = box.querySelector("[data-live-clock]");
  var badge = box.querySelector("[data-live-badge]");
  var badgeText = box.querySelector("[data-live-badge-text]");
  var modeEl = box.querySelector("[data-live-mode]");
  var modeText = box.querySelector("[data-live-mode-text]");
  var toast = box.querySelector("[data-live-toast]");
  var reduced = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  var POLL_MS = 2000;
  var FEED_MAX = 14;
  var COMBAT_MS = 6000;
  var cursor = initial.cursor || { a: 0, c: 0 };
  var stats = initial.stats || {};
  var skew = Date.parse(initial.now) - Date.now(); // reloj del servidor vs. el del navegador

  function serverNow() { return Date.now() + skew; }
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function miles(n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, "."); }
  function ago(iso) {
    var s = Math.max(0, Math.round((serverNow() - Date.parse(iso)) / 1000));
    if (s < 5) return "ahora";
    if (s < 60) return "hace " + s + " s";
    if (s < 3600) return "hace " + Math.floor(s / 60) + " min";
    if (s < 86400) return "hace " + Math.floor(s / 3600) + " h";
    return "hace " + Math.floor(s / 86400) + " d";
  }
  function duration(seconds) {
    var d = Math.floor(seconds / 86400);
    var text = pad(Math.floor((seconds % 86400) / 3600)) + ":" + pad(Math.floor((seconds % 3600) / 60)) + ":" + pad(seconds % 60);
    return d ? d + " d " + text : text;
  }

  // ------------------------------------------------------------------ Marcador
  var statEls = {};
  Array.prototype.forEach.call(box.querySelectorAll("[data-stat]"), function (el) {
    statEls[el.getAttribute("data-stat")] = el;
  });
  var calmLabel = box.querySelector("[data-stat-label=calm]");

  function setText(el, text) {
    if (el.firstChild && el.firstChild.nodeType === 3) el.firstChild.nodeValue = text;
    else el.insertBefore(document.createTextNode(text), el.firstChild);
  }
  function bump(el) {
    el.classList.remove("is-bump");
    void el.offsetWidth; // reinicia la animación
    el.classList.add("is-bump");
  }
  function countTo(el, from, to) {
    if (reduced || from === to) { setText(el, miles(to)); return; }
    var start = performance.now();
    function step(t) {
      var p = Math.min(1, (t - start) / 700);
      setText(el, miles(from + (to - from) * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }
  function setNumber(key, value, celebrate) {
    var el = statEls[key];
    if (!el) return;
    var unit = el.querySelector("small");
    if (value === null || value === undefined) {
      setText(el, "—");
      if (unit) unit.hidden = true;
      return;
    }
    if (unit) unit.hidden = false;
    var before = stats[key];
    if (typeof before !== "number") { setText(el, miles(value)); return; }
    if (before !== value) {
      countTo(el, before, value);
      if (celebrate && value > before) bump(el);
    }
  }
  function renderCalm() {
    var el = statEls.calm;
    if (!el) return;
    var down = stats.status === "down";
    var since = down ? stats.down_since : stats.calm_since;
    if (calmLabel) calmLabel.textContent = down ? "Caída desde" : "Sin caídas";
    el.classList.toggle("is-red", down);
    setText(el, since ? duration(Math.max(0, Math.floor((serverNow() - Date.parse(since)) / 1000))) : "—");
  }
  function applyStats(next) {
    setNumber("blocked_today", next.blocked_today, true);
    setNumber("inspected", next.inspected, true);
    setNumber("checks_today", next.checks_today, true);
    setNumber("response_ms", next.response_ms, false);
    if (statEls.uptime) setText(statEls.uptime, next.uptime_label);
    stats = next;
    renderCalm();
    renderMode();
  }

  // ------------------------------------------------------- Registro en vivo
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text; // siempre texto: las rutas e IPs vienen de atacantes
    return node;
  }
  function feedItem(ev) {
    var attack = ev.kind === "attack";
    var li = el("li", "feed-item is-new " + (attack ? "feed-attack" : "feed-check" + (ev.ok ? "" : " feed-fail")));
    var title = el("div", "feed-title");
    title.appendChild(el("span", "feed-name", attack ? ev.label : "Revisión 24/7"));
    title.appendChild(el("span", "feed-tag", attack
      ? (ev.blocked ? "Bloqueado" : "Detectado")
      : (ev.ok ? ev.status + " · " + miles(ev.ms || 0) + " ms" : "Sin respuesta")));
    var sub = el("div", "feed-sub");
    if (attack) {
      sub.appendChild(el("code", "", ev.ip));
      sub.appendChild(document.createTextNode(" · " + ev.path));
    } else {
      sub.textContent = ev.ok ? "Tu web respondió como a un cliente" : (ev.error || "No respondió");
    }
    var body = el("div", "feed-body");
    body.appendChild(title);
    body.appendChild(sub);
    var time = el("time", "feed-time", ago(ev.at));
    time.setAttribute("datetime", ev.at);
    li.appendChild(el("span", "feed-dot"));
    li.appendChild(body);
    li.appendChild(time);
    return li;
  }
  function addToFeed(ev) {
    if (!feed) return;
    var empty = feed.querySelector("[data-live-empty]");
    if (empty) empty.remove();
    feed.insertBefore(feedItem(ev), feed.firstChild);
    while (feed.children.length > FEED_MAX) feed.removeChild(feed.lastChild);
  }
  function refreshTimes() {
    if (!feed) return;
    Array.prototype.forEach.call(feed.querySelectorAll("time[datetime]"), function (t) {
      t.textContent = ago(t.getAttribute("datetime"));
    });
  }

  // ------------------------------------------------- Modo de la escena (estilo juego)
  var MODES = {
    down: "Web caída",
    combat: "Bloqueando ataques",
    detect: "Ataque detectado",
    hold: "Vigilando al atacante",
    expelled: "Atacante expulsado",
    clear: "Amenaza neutralizada",
    shield: "Escudo activo",
    offline: "Agente desconectado",
    watch: "Vigilancia 24/7"
  };
  var combatUntil = 0, combatBlocked = true, clearUntil = 0;
  function renderMode() {
    var now = performance.now(), mode, foe = activeFoe();
    if (stats.status === "down") mode = "down";
    else if (now < combatUntil) mode = combatBlocked ? "combat" : "detect";
    else if (foe) mode = foe.banned ? "expelled" : "hold";
    else if (now < clearUntil) mode = "clear";
    else if (stats.agent === "online") mode = "shield";
    else if (stats.agent === "offline") mode = "offline";
    else mode = "watch";
    if (stage) stage.classList.toggle("is-combat", mode === "combat" || mode === "detect");
    if (!modeEl || modeEl.getAttribute("data-live-mode") === mode) return;
    modeEl.setAttribute("data-live-mode", mode);
    if (modeText) modeText.textContent = MODES[mode];
  }
  function startCombat(now, blocked) {
    combatUntil = now + COMBAT_MS;
    combatBlocked = blocked;
    renderMode();
  }

  // --------------------------------------------------------- Escena: el domo
  var TAU = Math.PI * 2;
  var SKY = "125, 211, 252", BLUE = "56, 189, 248", WHITE = "255, 255, 255";
  var RED = "255, 69, 58", RED_SOFT = "255, 120, 110", ORANGE = "255, 159, 10";
  var W = 0, H = 0, R = 0, cx = 0, cy = 0;
  var bg = null;
  var family = getComputedStyle(document.body).fontFamily || "sans-serif";
  var shieldPath = window.Path2D ? new Path2D("M32 11.5 49 17.8v12.6c0 10.6-7.2 18.1-17 21.6-9.8-3.5-17-11-17-21.6V17.8Z") : null;
  var kPath = window.Path2D ? new Path2D("M26.6 23.2v18.6M38.2 23.6l-9.5 9.2M30.7 31l7.8 10.8") : null;

  // Malla del domo: puntos repartidos en una esfera (espiral de Fibonacci), cada uno unido a sus vecinos.
  var N = 140, NEIGHBORS = 6, TILT = 0.38, ORBIT = 1.3;
  var cosT = Math.cos(TILT), sinT = Math.sin(TILT);
  var px = new Float32Array(N), py = new Float32Array(N), pz = new Float32Array(N);
  var vx = new Float32Array(N), vy = new Float32Array(N), vz = new Float32Array(N);
  var heat = new Float32Array(N), scar = new Float32Array(N), built = new Uint8Array(N);
  var links = [], edges = [];
  (function buildMesh() {
    var golden = Math.PI * (3 - Math.sqrt(5)), i, j;
    for (i = 0; i < N; i++) {
      var y = 1 - (i + 0.5) * 2 / N, r = Math.sqrt(1 - y * y);
      px[i] = Math.cos(golden * i) * r; py[i] = -y; pz[i] = Math.sin(golden * i) * r;
      links.push([]);
      built[i] = 1;
    }
    var seen = {};
    for (i = 0; i < N; i++) {
      var near = [];
      for (j = 0; j < N; j++) {
        if (j === i) continue;
        var dx = px[i] - px[j], dy = py[i] - py[j], dz = pz[i] - pz[j];
        near.push([dx * dx + dy * dy + dz * dz, j]);
      }
      near.sort(function (a, b) { return a[0] - b[0]; });
      for (var k = 0; k < NEIGHBORS; k++) {
        j = near[k][1];
        var key = i < j ? i + "-" + j : j + "-" + i;
        if (seen[key]) continue;
        seen[key] = 1;
        edges.push(i, j);
        links[i].push(j);
        links[j].push(i);
      }
    }
  })();

  var shots = [], beams = [], waves = [], sparks = [], popups = [], pending = [];
  var shake = 0, tint = 0, plateFx = null, combo = { count: 0, last: 0 };
  var introStart = -1, arcFrom = 0, arcStart = reduced ? -Infinity : performance.now(), lastNow = 0;

  function easeOut(p) { return 1 - Math.pow(1 - p, 3); }
  function easeOutBack(p) { var c = 1.6; return 1 + (c + 1) * Math.pow(p - 1, 3) + c * Math.pow(p - 1, 2); }
  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

  // Gira el domo (eje vertical) y lo inclina hacia la cámara, que lo mira un poco desde arriba.
  function spin(angle) {
    var c = Math.cos(angle), s = Math.sin(angle);
    for (var i = 0; i < N; i++) {
      var x = px[i] * c + pz[i] * s, z = -px[i] * s + pz[i] * c, y = py[i];
      vx[i] = x;
      vy[i] = y * cosT + z * sinT;
      vz[i] = -y * sinT + z * cosT;
    }
  }
  function phase(now) { return reduced ? 0.6 : now * 0.00011; }

  // Punto del domo donde pega un ataque que llega desde un ángulo (0° = arriba): en la cara visible.
  function nearestVertex(dx, dy) {
    var tx = dx * 0.9, ty = dy * 0.9, tz = 0.436, best = 0, bestDot = -9;
    for (var i = 0; i < N; i++) {
      var d = vx[i] * tx + vy[i] * ty + vz[i] * tz;
      if (d > bestDot) { bestDot = d; best = i; }
    }
    return best;
  }
  function direction(angle) {
    var rad = (angle || 0) * Math.PI / 180;
    return { dx: Math.sin(rad), dy: -Math.cos(rad) };
  }

  // El golpe se propaga por la malla como una onda (vecino a vecino).
  function ripple(v0, now, amount) {
    var depth = new Int8Array(N).fill(-1), queue = [v0];
    depth[v0] = 0;
    for (var q = 0; q < queue.length; q++) {
      var v = queue[q];
      if (depth[v] >= 4) continue;
      for (var k = 0; k < links[v].length; k++) {
        var u = links[v][k];
        if (depth[u] < 0) { depth[u] = depth[v] + 1; queue.push(u); }
      }
    }
    queue.forEach(function (v) {
      pending.push({ v: v, at: now + depth[v] * 75, amount: amount * (1 - depth[v] * 0.19) });
    });
  }
  function updateHeat(now, dt) {
    var decay = Math.exp(-dt / 520);
    for (var i = 0; i < N; i++) heat[i] *= decay;
    for (var j = pending.length - 1; j >= 0; j--) {
      if (now < pending[j].at) continue;
      heat[pending[j].v] = Math.max(heat[pending[j].v], pending[j].amount);
      pending.splice(j, 1);
    }
  }

  function resize() {
    if (!ctx) return;
    var rect = canvas.getBoundingClientRect();
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = rect.width; H = rect.height;
    if (!W || !H) return;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cx = W / 2; cy = H * 0.47; R = Math.min(W, H) * 0.32;
    bg = buildBackground(dpr);
    if (reduced) draw(performance.now());
  }

  // Capa fija: polvo de estrellas y suelo en perspectiva. Se dibuja una vez por tamaño.
  function buildBackground(dpr) {
    var layer = document.createElement("canvas");
    layer.width = canvas.width; layer.height = canvas.height;
    var g = layer.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    var seed = 20261215; // siempre el mismo cielo: es decoración, no un dato
    function rnd() { seed = (seed * 16807) % 2147483647; return seed / 2147483647; }
    for (var i = 0; i < 80; i++) {
      var sx = rnd() * W, sy = rnd() * H * 0.78, sr = 0.3 + rnd() * 0.9;
      g.fillStyle = "rgba(200, 230, 255, " + (0.05 + rnd() * 0.22) + ")";
      g.beginPath(); g.arc(sx, sy, sr, 0, TAU); g.fill();
    }
    var floor = document.createElement("canvas");
    floor.width = layer.width; floor.height = layer.height;
    var f = floor.getContext("2d");
    f.setTransform(dpr, 0, 0, dpr, 0, 0);
    var hy = cy + R * 0.42, vy0 = hy - R * 1.4, t = (hy - vy0) / (H - vy0);
    f.strokeStyle = "rgb(" + SKY + ")";
    f.lineWidth = 1;
    f.beginPath();
    for (var c = -16; c <= 16; c++) {
      var bx = cx + c * W / 9;
      f.moveTo(cx + (bx - cx) * t, hy); f.lineTo(bx, H);
    }
    for (var k = 1; k <= 9; k++) {
      var ly = hy + (H - hy) * Math.pow(k / 9, 1.9);
      f.moveTo(0, ly); f.lineTo(W, ly);
    }
    f.stroke();
    f.globalCompositeOperation = "destination-in";
    var fade = f.createLinearGradient(0, hy, 0, H);
    fade.addColorStop(0, "rgba(0, 0, 0, 0)");
    fade.addColorStop(1, "rgba(0, 0, 0, 0.17)");
    f.fillStyle = fade; f.fillRect(0, 0, W, H);
    var sides = f.createRadialGradient(cx, H, 0, cx, H, W * 0.75);
    sides.addColorStop(0, "rgba(0, 0, 0, 1)");
    sides.addColorStop(1, "rgba(0, 0, 0, 0)");
    f.fillStyle = sides; f.fillRect(0, 0, W, H);
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.drawImage(floor, 0, 0);
    return layer;
  }

  // Base luminosa bajo el domo; su anillo es la disponibilidad real de las últimas 24 h.
  function drawPad(now, tone) {
    var y = cy + R * 0.97;
    ctx.save();
    ctx.translate(cx, y); ctx.scale(1, 0.24);
    var glow = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 1.2);
    glow.addColorStop(0, "rgba(" + tone + ", 0.28)");
    glow.addColorStop(0.5, "rgba(" + tone + ", 0.09)");
    glow.addColorStop(1, "rgba(" + tone + ", 0)");
    ctx.fillStyle = glow;
    ctx.beginPath(); ctx.arc(0, 0, R * 1.2, 0, TAU); ctx.fill();
    ctx.restore();
    var rx = R * 0.84, ry = rx * 0.24;
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "rgba(255, 255, 255, 0.06)";
    ctx.beginPath(); ctx.ellipse(cx, y, rx, ry, 0, 0, TAU); ctx.stroke();
    var p = Math.min(1, (now - arcStart) / 1600);
    var target = typeof stats.uptime === "number" ? stats.uptime / 100 : 0;
    var value = arcFrom + (target - arcFrom) * easeOut(p);
    if (value > 0.001) {
      var g = ctx.createLinearGradient(cx - rx, y, cx + rx, y);
      g.addColorStop(0, stats.status === "down" ? "rgba(255, 138, 128, 0.75)" : "rgba(125, 211, 252, 0.7)");
      g.addColorStop(1, stats.status === "down" ? "rgba(255, 69, 58, 0.75)" : "rgba(10, 132, 255, 0.7)");
      ctx.strokeStyle = g;
      ctx.lineCap = "round";
      ctx.beginPath(); ctx.ellipse(cx, y, rx, ry, 0, Math.PI / 2, Math.PI / 2 + value * TAU); ctx.stroke();
      ctx.lineCap = "butt";
    }
  }

  var BANDS = [[-2, -0.45, 0.05], [-0.45, 0, 0.08], [0, 0.45, 0.14], [0.45, 2, 0.22]];
  function strokeBands(from, to, tone, boost) {
    ctx.lineWidth = 1;
    for (var b = from; b < to; b++) {
      var lo = BANDS[b][0], hi = BANDS[b][1];
      ctx.beginPath();
      for (var e = 0; e < edges.length; e += 2) {
        var a = edges[e], c = edges[e + 1], z = (vz[a] + vz[c]) / 2;
        if (z < lo || z >= hi || !built[a] || !built[c]) continue;
        ctx.moveTo(cx + vx[a] * R, cy + vy[a] * R);
        ctx.lineTo(cx + vx[c] * R, cy + vy[c] * R);
      }
      ctx.strokeStyle = "rgba(" + tone + ", " + Math.min(0.6, BANDS[b][2] * boost) + ")";
      ctx.stroke();
    }
  }
  // Franja de escaneo que recorre el domo de arriba abajo (decoración: no representa datos).
  function drawShimmer(now, tone, boost) {
    if (reduced) return;
    var band = ((now / 5200) % 1) * 2.6 - 1.3, any = false;
    ctx.beginPath();
    for (var e = 0; e < edges.length; e += 2) {
      var a = edges[e], c = edges[e + 1];
      if (vz[a] + vz[c] < 0 || !built[a] || !built[c]) continue;
      if (Math.abs((vy[a] + vy[c]) / 2 - band) > 0.09) continue;
      ctx.moveTo(cx + vx[a] * R, cy + vy[a] * R);
      ctx.lineTo(cx + vx[c] * R, cy + vy[c] * R);
      any = true;
    }
    if (!any) return;
    ctx.lineWidth = 1.3;
    ctx.strokeStyle = "rgba(" + tone + ", " + Math.min(0.7, 0.3 * boost) + ")";
    ctx.stroke();
  }
  function drawRim(tone, boost) {
    var g = ctx.createRadialGradient(cx, cy, R * 0.7, cx, cy, R * 1.03);
    g.addColorStop(0, "rgba(" + tone + ", 0)");
    g.addColorStop(0.86, "rgba(" + tone + ", " + 0.09 * boost + ")");
    g.addColorStop(1, "rgba(" + tone + ", 0)");
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.arc(cx, cy, R * 1.03, 0, TAU); ctx.fill();
    ctx.lineWidth = 1;
    ctx.strokeStyle = "rgba(" + tone + ", " + 0.2 * boost + ")";
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.stroke();
  }
  // Golpes que siguen brillando en la malla.
  function drawHot() {
    ctx.lineCap = "round";
    for (var e = 0; e < edges.length; e += 2) {
      var a = edges[e], c = edges[e + 1], h = Math.min(1, Math.max(heat[a], heat[c]));
      if (h < 0.05 || !built[a] || !built[c]) continue;
      var depth = vz[a] + vz[c] > 0 ? 1 : 0.4;
      var x1 = cx + vx[a] * R, y1 = cy + vy[a] * R, x2 = cx + vx[c] * R, y2 = cy + vy[c] * R;
      ctx.strokeStyle = "rgba(" + BLUE + ", " + h * 0.45 * depth + ")";
      ctx.lineWidth = 2 + h * 4;
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
      ctx.strokeStyle = "rgba(" + WHITE + ", " + h * 0.9 * depth + ")";
      ctx.lineWidth = 1 + h;
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    }
    ctx.lineCap = "butt";
  }
  // Nodos, marcas de los ataques de las últimas 24 h y puntos calientes.
  function drawMarks(front, tone) {
    var i, x, y;
    if (front) {
      ctx.fillStyle = "rgba(" + tone + ", 0.45)";
      ctx.beginPath();
      for (i = 0; i < N; i++) {
        if (vz[i] < 0.15 || !built[i]) continue;
        x = cx + vx[i] * R; y = cy + vy[i] * R;
        ctx.moveTo(x + 1.3, y); ctx.arc(x, y, 1.3, 0, TAU);
      }
      ctx.fill();
    }
    for (i = 0; i < N; i++) {
      var z = vz[i];
      if ((front ? z < 0 : z >= 0) || !built[i]) continue;
      var depth = front ? 0.55 + z * 0.45 : 0.28;
      x = cx + vx[i] * R; y = cy + vy[i] * R;
      if (scar[i] > 0.01) {
        ctx.fillStyle = "rgba(" + RED + ", " + (0.35 + scar[i] * 0.6) * depth + ")";
        ctx.beginPath(); ctx.arc(x, y, 1.6 + scar[i] * 1.8, 0, TAU); ctx.fill();
      }
      if (heat[i] > 0.04) {
        ctx.fillStyle = "rgba(" + WHITE + ", " + Math.min(1, heat[i]) * depth + ")";
        ctx.beginPath(); ctx.arc(x, y, 1.2 + heat[i] * 2.6, 0, TAU); ctx.fill();
      }
    }
  }
  function drawCore(tone) {
    ctx.save();
    ctx.translate(cx, cy + R * 0.42); ctx.scale(0.42, 1);
    var g = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 0.62);
    g.addColorStop(0, "rgba(" + tone + ", 0.16)");
    g.addColorStop(1, "rgba(" + tone + ", 0)");
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.arc(0, 0, R * 0.62, 0, TAU); ctx.fill();
    ctx.restore();
  }

  // ----------------------------------------------------------- Tu web: tres capas
  function roundRect(x, y, w, h, r) {
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }
  function isoRect(x, y, s, r) {
    ctx.save();
    ctx.translate(x, y); ctx.scale(1, 0.5); ctx.rotate(Math.PI / 4);
    ctx.beginPath(); roundRect(-s / 2, -s / 2, s, s, r);
    ctx.restore();
  }
  function rise(i, now) {
    if (introStart < 0) return 0;
    var p = clamp((now - introStart - 150 - i * 160) / 750, 0, 1);
    return (1 - easeOutBack(p)) * R * 0.5;
  }
  function plateY(i, now) {
    var bob = reduced ? 0 : Math.sin(now / 950 + i * 0.9) * 2.2;
    var gap = stats.status === "down" ? 0.1 : 0.16; // caída: las capas se desploman
    return cy + R * (0.3 - i * gap) + bob + rise(i, now);
  }
  function plateLight(i, now) {
    if (!plateFx) return 0;
    var p = (now - plateFx.t0 - (2 - i) * 110) / 700;
    if (p <= 0 || p >= 1) return 0;
    return p < 0.18 ? p / 0.18 : 1 - (p - 0.18) / 0.82;
  }
  function drawPage(x, y, s, k, down) {
    var a = 0.6 + k * 0.4, p = s * 0.13, w = s - p * 2, top = -s / 2 + p, left = -s / 2 + p;
    ctx.save();
    ctx.translate(x, y); ctx.scale(1, 0.5); ctx.rotate(Math.PI / 4);
    ctx.fillStyle = "rgba(" + WHITE + ", " + a * 0.85 + ")";
    ctx.beginPath(); roundRect(left, top, w, s * 0.1, s * 0.035); ctx.fill();
    ctx.fillStyle = "rgba(" + (down ? RED_SOFT : SKY) + ", " + a * 0.8 + ")";
    ctx.beginPath(); roundRect(left, top + s * 0.16, w * 0.58, s * 0.3, s * 0.04); ctx.fill();
    ctx.fillStyle = "rgba(" + WHITE + ", " + a * 0.4 + ")";
    ctx.beginPath(); roundRect(left + w * 0.64, top + s * 0.16, w * 0.36, s * 0.13, s * 0.03); ctx.fill();
    ctx.beginPath(); roundRect(left + w * 0.64, top + s * 0.33, w * 0.36, s * 0.13, s * 0.03); ctx.fill();
    for (var c = 0; c < 3; c++) {
      ctx.beginPath(); roundRect(left + c * (w / 3), top + s * 0.53, w / 3 - s * 0.04, s * 0.2, s * 0.03); ctx.fill();
    }
    ctx.restore();
  }
  function drawPlates(now) {
    var down = stats.status === "down";
    var s = R * 0.5, r = s * 0.16, thick = Math.max(3, R * 0.045);
    var face = down ? RED_SOFT : SKY;
    for (var i = 0; i < 3; i++) {
      var y = plateY(i, now), k = plateLight(i, now);
      ctx.fillStyle = down ? "rgba(70, 12, 16, 0.95)" : "rgba(4, 34, 84, 0.95)";
      for (var d = 1; d <= 3; d++) { isoRect(cx, y + thick * d / 3, s, r); ctx.fill(); }
      isoRect(cx, y, s, r);
      var g = ctx.createLinearGradient(cx, y - s * 0.36, cx, y + s * 0.36);
      g.addColorStop(0, "rgba(" + face + ", " + (0.5 + k * 0.35) + ")");
      g.addColorStop(1, "rgba(" + (down ? RED : "10, 132, 255") + ", " + (0.42 + k * 0.3) + ")");
      ctx.fillStyle = g; ctx.fill();
      if (k > 0.02) { ctx.fillStyle = "rgba(" + plateFx.rgb + ", " + k * 0.5 + ")"; ctx.fill(); }
      ctx.lineWidth = 1;
      ctx.strokeStyle = "rgba(" + (k > 0.02 ? WHITE : face) + ", " + (0.6 + k * 0.4) + ")";
      ctx.stroke();
      if (i === 2) drawPage(cx, y, s, k, down);
    }
  }

  // ------------------------------------------------------- El dron de Keizo
  function dronePos(now) {
    var th = reduced ? 0.95 : (now / 1000) * 0.45, sn = Math.sin(th);
    return { th: th, x: cx + Math.cos(th) * ORBIT * R, y: cy + sn * sinT * ORBIT * R, z: sn };
  }
  function drawOrbit(tone) {
    ctx.setLineDash([2, 7]);
    ctx.lineWidth = 1;
    ctx.strokeStyle = "rgba(" + tone + ", 0.14)";
    ctx.beginPath(); ctx.ellipse(cx, cy, ORBIT * R, ORBIT * R * sinT, 0, 0, TAU); ctx.stroke();
    ctx.setLineDash([]);
  }
  function drawDrone(d) {
    var alpha = d.z < 0 ? 0.5 : 1;
    if (!reduced) {
      for (var j = 1; j <= 7; j++) {
        var th = d.th - j * 0.045;
        ctx.fillStyle = "rgba(" + SKY + ", " + (0.42 - j * 0.055) * alpha + ")";
        ctx.beginPath();
        ctx.arc(cx + Math.cos(th) * ORBIT * R, cy + Math.sin(th) * sinT * ORBIT * R, Math.max(0.4, 2.2 - j * 0.24), 0, TAU);
        ctx.fill();
      }
    }
    var size = clamp(R * 0.12, 13, 20) * (0.8 + (d.z + 1) * 0.15);
    var k = size / 40.5;
    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.shadowColor = "rgba(56, 189, 248, 0.9)";
    ctx.shadowBlur = 14;
    ctx.translate(d.x - 32 * k, d.y - 31.75 * k);
    ctx.scale(k, k);
    var fill = ctx.createLinearGradient(14, 10, 50, 54);
    fill.addColorStop(0, "#8fdcff"); fill.addColorStop(0.45, "#2f9bff"); fill.addColorStop(1, "#0a4fd6");
    ctx.fillStyle = fill;
    if (shieldPath) ctx.fill(shieldPath); else { ctx.beginPath(); ctx.arc(32, 32, 20, 0, TAU); ctx.fill(); }
    ctx.shadowBlur = 0;
    if (kPath) {
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 4.6;
      ctx.lineCap = "round"; ctx.lineJoin = "round";
      ctx.stroke(kPath);
    }
    ctx.restore();
  }

  // ------------------------------------------------- Eventos reales en la escena
  function line(x1, y1, x2, y2) { ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke(); }
  function dot(x, y, r, color, glow) {
    ctx.fillStyle = color;
    ctx.shadowColor = glow || "transparent";
    ctx.shadowBlur = glow ? 12 : 0;
    ctx.beginPath(); ctx.arc(x, y, r, 0, TAU); ctx.fill();
    ctx.shadowBlur = 0;
  }

  // Revisión 24/7: el dron lanza un rayo a tu web y las capas se encienden de arriba abajo.
  function beam(ev, prefix) {
    beams.push({
      t0: performance.now(), ok: ev.ok, hit: false,
      text: (prefix || "") + (ev.ok ? ev.status + " · " + miles(ev.ms || 0) + " ms" : "Sin respuesta")
    });
  }
  function drawBeams(now, d) {
    for (var i = beams.length - 1; i >= 0; i--) {
      var b = beams[i], p = (now - b.t0) / 1100;
      if (p < 0) continue;
      if (p >= 1) { beams.splice(i, 1); continue; }
      var rgb = b.ok ? SKY : RED, ty = plateY(2, now);
      var q = Math.min(1, p / 0.32), e = easeOut(q);
      var hx = d.x + (cx - d.x) * e, hy = d.y + (ty - d.y) * e;
      var fade = p < 0.32 ? 1 : 1 - (p - 0.32) / 0.68;
      var g = ctx.createLinearGradient(d.x, d.y, hx, hy);
      g.addColorStop(0, "rgba(" + rgb + ", " + 0.05 * fade + ")");
      g.addColorStop(1, "rgba(" + rgb + ", " + 0.9 * fade + ")");
      ctx.strokeStyle = g;
      ctx.lineWidth = 2;
      line(d.x, d.y, hx, hy);
      if (q < 1) dot(hx, hy, 3, "#ffffff", "rgba(" + rgb + ", 1)");
      if (q >= 1 && !b.hit) {
        b.hit = true;
        plateFx = { t0: now, rgb: rgb };
        waves.push({ x: cx, y: ty, t0: now, dur: 800, r0: R * 0.1, r1: R * 0.45, rgb: rgb, flat: true });
        addPopup({ x: cx, y: ty - R * 0.3, t0: now, dur: 2300, rgb: b.ok ? "159, 220, 255" : "255, 99, 88", text: b.text });
      }
    }
  }

  // Ataque real: cometa desde la dirección de su IP, mira roja sobre el domo y disparo de Keizo.
  function launch(ev, delay) {
    var dir = direction(ev.angle), blocked = ev.blocked !== false;
    shots.push({
      dx: dir.dx, dy: dir.dy, t0: performance.now() + delay, dur: 1150 + Math.random() * 250, trail: [], stage: 0,
      blocked: blocked, label: ev.label, rgb: blocked ? RED : ORANGE
    });
  }
  function mark(ev) {
    var dir = direction(ev.angle), v = nearestVertex(dir.dx, dir.dy);
    scar[v] = Math.min(1, scar[v] + 0.45);
  }
  function drawReticle(x, y, p, rgb) {
    var size = 15 - 6 * p;
    ctx.save();
    ctx.translate(x, y); ctx.rotate(p * Math.PI / 2);
    ctx.strokeStyle = "rgba(" + rgb + ", " + (0.35 + 0.65 * p) + ")";
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    for (var q = 0; q < 4; q++) {
      ctx.rotate(Math.PI / 2);
      ctx.moveTo(size, size - 5); ctx.lineTo(size, size); ctx.lineTo(size - 5, size);
    }
    ctx.stroke();
    ctx.restore();
  }
  function drawShots(now) {
    var far = Math.hypot(W, H) * 0.62;
    for (var i = shots.length - 1; i >= 0; i--) {
      var s = shots[i], x, y;
      var tx = cx + s.dx * R * 0.9, ty = cy + s.dy * R * 0.9;
      if (s.stage === 0) {
        var p = (now - s.t0) / s.dur;
        if (p < 0) continue;
        if (p >= 1) {
          impact(s, now, tx, ty);
          if (s.blocked) { shots.splice(i, 1); continue; }
          s.stage = 1; s.t1 = now; x = tx; y = ty;
        } else {
          var dist = far + (R * 0.9 - far) * p * p;
          x = cx + s.dx * dist; y = cy + s.dy * dist;
          drawReticle(tx, ty, p, s.rgb);
          if (s.blocked && p > 0.7) { // Keizo responde desde tu web
            var q = (p - 0.7) / 0.3, oy = plateY(2, now);
            var ix = cx + (tx - cx) * q, iy = oy + (ty - oy) * q;
            var g = ctx.createLinearGradient(cx, oy, ix, iy);
            g.addColorStop(0, "rgba(" + BLUE + ", 0)");
            g.addColorStop(1, "rgba(" + WHITE + ", 0.95)");
            ctx.strokeStyle = g; ctx.lineWidth = 2.2;
            line(cx, oy, ix, iy);
            dot(ix, iy, 2.6, "#ffffff", "rgba(" + BLUE + ", 1)");
          }
        }
      } else { // no se bloqueó: atraviesa el domo y llega a tu web
        var k = (now - s.t1) / 280;
        if (k >= 1) { hitWeb(s, now); shots.splice(i, 1); continue; }
        var wy = plateY(2, now);
        x = tx + (cx - tx) * k; y = ty + (wy - ty) * k;
      }
      s.trail.push({ x: x, y: y });
      if (s.trail.length > 12) s.trail.shift();
      for (var t = 1; t < s.trail.length; t++) {
        ctx.strokeStyle = "rgba(" + s.rgb + ", " + (t / s.trail.length) * 0.8 + ")";
        ctx.lineWidth = 1 + (t / s.trail.length) * 2.6;
        line(s.trail[t - 1].x, s.trail[t - 1].y, s.trail[t].x, s.trail[t].y);
      }
      dot(x, y, 3.3, "#ffffff", "rgba(" + s.rgb + ", 1)");
    }
  }
  function impact(s, now, tx, ty) {
    var v = nearestVertex(s.dx, s.dy);
    ripple(v, now, s.blocked ? 1 : 0.6);
    scar[v] = Math.min(1, scar[v] + 0.45);
    waves.push({ x: tx, y: ty, t0: now, dur: 650, r0: 4, r1: R * 0.32, rgb: s.blocked ? WHITE : ORANGE, burst: true });
    var away = Math.atan2(s.dy, s.dx);
    for (var i = 0; i < 16; i++) {
      var spread = away + (Math.random() - 0.5) * 2;
      sparks.push({
        x: tx, y: ty, dx: Math.cos(spread), dy: Math.sin(spread), reach: R * (0.1 + Math.random() * 0.2),
        t0: now, dur: 500 + Math.random() * 450, rgb: i % 3 ? s.rgb : WHITE
      });
    }
    shake = s.blocked ? 1 : 0.6;
    startCombat(now, s.blocked);
    if (!s.blocked) return;
    combo.count = now - combo.last < COMBAT_MS ? combo.count + 1 : 1;
    combo.last = now;
    addPopup({
      x: tx + s.dx * R * 0.3, y: clamp(ty + s.dy * R * 0.3, 70, H - 64),
      t0: now, dur: 1900, rgb: "255, 120, 110",
      text: "Bloqueado · " + s.label, sub: combo.count > 1 ? "×" + combo.count : ""
    });
  }
  function hitWeb(s, now) {
    plateFx = { t0: now, rgb: ORANGE };
    shake = 0.8;
    addPopup({ x: cx, y: plateY(2, now) - R * 0.3, t0: now, dur: 2200, rgb: "255, 179, 64", text: "Detectado · " + s.label });
  }
  // Un solo letrero por zona: el nuevo reemplaza al anterior (que se apaga rápido) en vez de encimarse.
  var POPUP_FADE_MS = 160;
  function addPopup(u) {
    popups.forEach(function (o) {
      if (!o.gone && Math.abs(o.x - u.x) < 150 && Math.abs(o.y - u.y) < 40) o.gone = u.t0;
    });
    popups.push(u);
  }

  function drawWaves(now) {
    for (var i = waves.length - 1; i >= 0; i--) {
      var w = waves[i], p = (now - w.t0) / w.dur;
      if (p >= 1) { waves.splice(i, 1); continue; }
      var r = w.r0 + w.r1 * easeOut(p);
      if (w.burst && p < 0.35) {
        var g = ctx.createRadialGradient(w.x, w.y, 0, w.x, w.y, R * 0.24);
        g.addColorStop(0, "rgba(" + WHITE + ", " + (1 - p / 0.35) * 0.75 + ")");
        g.addColorStop(1, "rgba(" + WHITE + ", 0)");
        ctx.fillStyle = g;
        ctx.beginPath(); ctx.arc(w.x, w.y, R * 0.24, 0, TAU); ctx.fill();
      }
      ctx.strokeStyle = "rgba(" + w.rgb + ", " + (1 - p) * 0.8 + ")";
      ctx.lineWidth = 2.5 * (1 - p) + 0.5;
      ctx.beginPath(); ctx.ellipse(w.x, w.y, r, w.flat ? r * 0.5 : r, 0, 0, TAU); ctx.stroke();
    }
  }
  function drawSparks(now) {
    for (var i = sparks.length - 1; i >= 0; i--) {
      var k = sparks[i], p = (now - k.t0) / k.dur;
      if (p >= 1) { sparks.splice(i, 1); continue; }
      var dist = easeOut(p) * k.reach;
      ctx.fillStyle = "rgba(" + k.rgb + ", " + (1 - p) + ")";
      ctx.beginPath(); ctx.arc(k.x + k.dx * dist, k.y + k.dy * dist, 1.7 * (1 - p) + 0.4, 0, TAU); ctx.fill();
    }
  }
  // Textos flotantes, estilo marcador de juego.
  function drawPopups(now) {
    ctx.textAlign = "center";
    ctx.shadowColor = "rgba(0, 0, 0, 0.9)";
    ctx.shadowBlur = 8;
    for (var i = popups.length - 1; i >= 0; i--) {
      var u = popups[i], p = (now - u.t0) / u.dur;
      if (p < 0) continue;
      var fade = u.gone ? 1 - (now - u.gone) / POPUP_FADE_MS : 1;
      if (p >= 1 || fade <= 0) { popups.splice(i, 1); continue; }
      var alpha = (p < 0.15 ? p / 0.15 : 1 - Math.max(0, (p - 0.6) / 0.4)) * Math.min(1, fade);
      var y = u.y - easeOut(p) * 24;
      ctx.font = "700 12.5px " + family;
      var half = ctx.measureText(u.text).width / 2 + 14; // siempre dentro de la escena
      var x = half * 2 > W ? cx : clamp(u.x, half, W - half);
      ctx.fillStyle = "rgba(" + u.rgb + ", " + alpha + ")";
      ctx.fillText(u.text, x, y);
      if (u.sub) {
        ctx.font = "800 14px " + family;
        ctx.fillStyle = "rgba(" + WHITE + ", " + alpha + ")";
        ctx.fillText(u.sub, x, y - 18);
      }
    }
    ctx.shadowBlur = 0;
  }
  // Alarma: los bordes laten en rojo mientras dura el combate.
  function drawAlarm(now) {
    var beat = 0.75 + 0.25 * Math.sin(now / 160);
    var g = ctx.createRadialGradient(cx, cy, Math.min(W, H) * 0.34, cx, cy, Math.hypot(W, H) * 0.56);
    g.addColorStop(0, "rgba(" + (combatBlocked ? RED : ORANGE) + ", 0)");
    g.addColorStop(1, "rgba(" + (combatBlocked ? RED : ORANGE) + ", " + 0.24 * tint * beat + ")");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, W, H);
  }

  // Recién verificada: el domo se arma nodo a nodo y tu web sube a su lugar.
  function startIntro(now) {
    introStart = now;
    for (var i = 0; i < N; i++) built[i] = 0;
  }
  function buildIntro(now) {
    var count = Math.min(N, Math.floor((now - introStart) / 8));
    for (var i = 0; i < count; i++) {
      if (!built[i]) { built[i] = 1; heat[i] = Math.max(heat[i], 0.9); }
    }
    if (now - introStart > 1800) {
      for (var j = 0; j < N; j++) built[j] = 1;
      introStart = -1;
    }
  }

  function draw(now) {
    if (!ctx || !W) return;
    var dt = lastNow ? clamp(now - lastNow, 0, 100) : 16;
    lastNow = now;
    var down = stats.status === "down";
    var tone = down ? RED_SOFT : SKY;
    var boost = stats.agent === "online" ? 1.3 : 1;
    if (down && !reduced) boost *= 0.7 + Math.random() * 0.3; // el domo parpadea si tu web se cae
    tint += ((now < combatUntil ? 1 : 0) - tint) * Math.min(1, dt / 350);
    if (introStart >= 0) buildIntro(now);
    spin(phase(now));
    updateHeat(now, dt);

    ctx.save();
    ctx.clearRect(0, 0, W, H);
    if (shake > 0.01 && !reduced) {
      ctx.translate((Math.random() - 0.5) * 6 * shake, (Math.random() - 0.5) * 6 * shake);
      shake *= 0.86;
    }
    if (bg) ctx.drawImage(bg, 0, 0, W, H);
    drawPad(now, tone);
    var drone = dronePos(now);
    drawOrbit(tone);
    if (drone.z < 0) drawDrone(drone);
    strokeBands(0, 2, tone, boost);
    drawMarks(false, tone);
    drawRim(tone, boost);
    drawCore(tone);
    drawPlates(now);
    strokeBands(2, 4, tone, boost);
    drawShimmer(now, tone, boost);
    drawHot();
    drawMarks(true, tone);
    if (drone.z >= 0) drawDrone(drone);
    drawBeams(now, drone);
    drawShots(now);
    drawWaves(now);
    drawSparks(now);
    drawFoes(now);
    drawPopups(now);
    if (tint > 0.01) drawAlarm(now);
    ctx.restore();
  }

  // Solo anima mientras se ve: ahorra batería en celulares.
  var running = false, onScreen = true;
  function frame(t) {
    if (!running) return;
    draw(t);
    requestAnimationFrame(frame);
  }
  function updateLoop() {
    var should = !!ctx && !reduced && onScreen && !document.hidden;
    if (should && !running) { running = true; lastNow = 0; requestAnimationFrame(frame); }
    if (!should) running = false;
  }
  if ("IntersectionObserver" in window && canvas) {
    new IntersectionObserver(function (entries) {
      onScreen = entries[0].isIntersecting;
      updateLoop();
    }).observe(canvas);
  }

  // Marcas de los ataques reales de las últimas 24 h, donde pegaron en el domo.
  spin(phase(performance.now()));
  (initial.ring || []).forEach(function (item) {
    var dir = direction(item.a), v = nearestVertex(dir.dx, dir.dy);
    scar[v] = Math.min(1, scar[v] + 0.25 + 0.5 * Math.max(0, 1 - item.s / 86400));
  });

  // ------------------------------------- Defensa en tiempo real (un atacante = una IP)
  // El servidor manda cada combate con los pasos que ya prueban sus eventos reales (detectado,
  // bloqueado, IP expulsada). Que el atacante se retiró se decide aquí: RETREAT_MS sin intentos.
  // En la escena, Keizo fija una mira sobre el atacante (en la dirección de su IP), lo encierra al
  // expulsarlo y lo ve alejarse cuando se rinde. Nada de esto ocurre sin un ataque real.
  var RETREAT_MS = (initial.retreat_s || 75) * 1000;
  var CLEAR_SHOW_MS = 20000; // cuánto queda a la vista el combate ganado
  var CLEAR_MODE_MS = 8000;
  var LEAVE_MS = 1800;
  var foes = {}, dismissed = {};
  var def = box.querySelector("[data-defense]");
  var defEls = { steps: {} };
  if (def) {
    ["state", "timer", "timer-label", "label", "sev", "what", "ip", "path", "how", "pct", "bar", "more", "wa"].forEach(function (k) {
      defEls[k] = def.querySelector("[data-def-" + k + "]");
    });
    Array.prototype.forEach.call(def.querySelectorAll("[data-def-step]"), function (li) {
      defEls.steps[li.getAttribute("data-def-step")] = {
        li: li, title: li.querySelector("[data-def-step-title]"), text: li.querySelector("[data-def-step-text]"), state: "", popAt: 0
      };
    });
  }

  function activeFoe() {
    var found = null;
    Object.keys(foes).forEach(function (ip) {
      var f = foes[ip];
      if (!f.gone && (!found || (found.banned && !f.banned))) found = f; // sin expulsar pesa más
    });
    return found;
  }
  function canAnimate() { return !!ctx && !reduced && running; }

  function syncFoes(list, quiet) {
    var nowS = serverNow();
    (list || []).forEach(function (d) {
      var key = d.ip + "|" + d.first_at, f = foes[d.ip], last = Date.parse(d.last_at);
      if (dismissed[key]) return;
      if (!f || f.first !== d.first_at) { // atacante nuevo (o volvió después de rendirse)
        var goneAt = last + RETREAT_MS;
        if (nowS - goneAt >= CLEAR_SHOW_MS) { dismissed[key] = 1; return; }
        f = foes[d.ip] = {
          ip: d.ip, first: d.first_at, d: d, banned: !!d.ban.active, gone: nowS >= goneAt, goneAt: goneAt,
          born: performance.now(), fx: 0, pushAt: 0
        };
        if (!quiet) lockOn(f);
        return;
      }
      var wasLast = Date.parse(f.d.last_at);
      f.d = d;
      if (d.ban.active && !f.banned) { f.banned = true; if (!quiet) expel(f); }
      if (f.gone && last > wasLast) { f.gone = false; f.fx = 0; comeback(f); }
    });
    checkRetreats();
    renderDefense();
  }

  function checkRetreats() {
    var nowS = serverNow();
    Object.keys(foes).forEach(function (ip) {
      var f = foes[ip], last = Date.parse(f.d.last_at);
      if (!f.gone && nowS - last >= RETREAT_MS) {
        f.gone = true;
        f.goneAt = last + RETREAT_MS;
        retreat(f, nowS - f.goneAt < 5000); // si la pestaña estuvo oculta, sin festejar algo viejo
      }
      if (f.gone && nowS - f.goneAt >= CLEAR_SHOW_MS) {
        dismissed[ip + "|" + f.first] = 1;
        delete foes[ip];
      }
    });
  }

  // Dónde está el atacante en la escena: fuera del domo, en la dirección de su IP.
  function foePos(f, now) {
    var dir = direction(f.d.angle), dist = R * 1.5, leave = f.fx ? clamp((now - f.fx) / LEAVE_MS, 0, 1) : 0;
    var x = cx + dir.dx * dist, y = cy + dir.dy * dist;
    x = clamp(x, 46, W - 46); y = clamp(y, 58, H - 52);
    if (leave) { x += dir.dx * R * 1.1 * easeOut(leave); y += dir.dy * R * 1.1 * easeOut(leave); }
    return { x: x, y: y, dir: dir, leave: leave };
  }

  // Al aparecer: Keizo fija la mira sobre el atacante.
  function lockOn(f) {
    if (!canAnimate()) return;
    var now = performance.now(), p = foePos(f, now);
    waves.push({ x: p.x, y: p.y, t0: now, dur: 750, r0: 4, r1: R * 0.2, rgb: RED });
  }
  // Expulsión real de su IP: Keizo lo empuja fuera y lo encierra (después de que llegan sus disparos).
  function expel(f) {
    if (!canAnimate()) return;
    setTimeout(function () {
      if (!running || foes[f.ip] !== f) return;
      var now = performance.now(), p = foePos(f, now);
      f.pushAt = now;
      waves.push({ x: p.x, y: p.y, t0: now, dur: 900, r0: 6, r1: R * 0.26, rgb: SKY });
      addPopup({
        x: p.x, y: p.y - 30, t0: now, dur: 2800, rgb: "159, 220, 255",
        text: f.d.ban.network ? "Lista negra de la red Keizo" : "IP expulsada" + (f.d.ban.length ? " · " + f.d.ban.length : "")
      });
      shake = Math.max(shake, 0.35);
    }, 1250);
  }
  // Se rindió: lleva RETREAT_MS sin intentar. El atacante se aleja y el domo confirma que todo está bien.
  function retreat(f, fresh) {
    if (!fresh) return;
    var now = performance.now(), won = f.d.mode === "block";
    if (won) clearUntil = now + CLEAR_MODE_MS;
    if (!canAnimate()) return;
    var p = foePos(f, now);
    f.fx = now;
    addPopup({ x: p.x, y: p.y - 30, t0: now, dur: 2400, rgb: "159, 220, 255", text: "Se retiró" });
    if (!won) return;
    waves.push({ x: cx, y: cy, t0: now, dur: 1500, r0: R * 0.92, r1: R * 0.45, rgb: "74, 222, 128" });
    for (var i = 0; i < N; i++) pending.push({ v: i, at: now + (vy[i] + 1) * 330, amount: 0.5 });
    addPopup({ x: cx, y: cy - R * 1.1, t0: now + 250, dur: 3400, rgb: "74, 222, 128", text: "Amenaza neutralizada" });
  }
  function comeback(f) {
    if (!canAnimate()) return;
    var now = performance.now(), p = foePos(f, now);
    addPopup({ x: p.x, y: p.y - 30, t0: now, dur: 2200, rgb: "255, 120, 110", text: "Volvió a atacar" });
  }

  function hexagon(r, rot) {
    ctx.beginPath();
    for (var k = 0; k < 6; k++) {
      var a = rot + k * Math.PI / 3;
      if (k) ctx.lineTo(Math.cos(a) * r, Math.sin(a) * r); else ctx.moveTo(Math.cos(a) * r, Math.sin(a) * r);
    }
    ctx.closePath();
  }
  function drawFoes(now) {
    Object.keys(foes).forEach(function (ip) {
      var f = foes[ip];
      if (f.gone && (!f.fx || now - f.fx >= LEAVE_MS)) return;
      var p = foePos(f, now), alpha = (1 - p.leave) * clamp((now - f.born) / 500, 0, 1);
      if (alpha <= 0.01) return;
      var hostile = f.d.mode === "monitor" ? ORANGE : RED, tone = f.banned || f.gone ? SKY : hostile;
      var hx = cx + p.dir.dx * R * 0.92, hy = cy + p.dir.dy * R * 0.92; // donde pegan sus disparos
      var pulse = 0.5 + 0.5 * Math.sin(now / 170);

      // Línea de seguimiento: la mira de Keizo no lo suelta.
      ctx.setLineDash([3, 6]);
      ctx.lineDashOffset = reduced ? 0 : -now / 45;
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = "rgba(" + tone + ", " + 0.42 * alpha + ")";
      line(hx, hy, p.x, p.y);
      ctx.setLineDash([]);
      ctx.lineDashOffset = 0;

      // Empujón al expulsarlo: un rayo del domo hacia el atacante.
      var push = f.pushAt ? (now - f.pushAt) / 700 : 1;
      if (push < 1) {
        var g = ctx.createLinearGradient(hx, hy, p.x, p.y);
        g.addColorStop(0, "rgba(" + WHITE + ", " + 0.9 * (1 - push) + ")");
        g.addColorStop(1, "rgba(" + SKY + ", " + 0.5 * (1 - push) + ")");
        ctx.strokeStyle = g;
        ctx.lineWidth = 4 * (1 - push) + 1;
        line(hx, hy, p.x, p.y);
      }

      ctx.save();
      ctx.globalAlpha = alpha;
      ctx.translate(p.x, p.y);
      if (f.banned || f.gone) { // encerrado por Keizo
        ctx.fillStyle = "rgba(" + SKY + ", 0.1)";
        hexagon(18, now / 2400); ctx.fill();
        ctx.strokeStyle = "rgba(" + SKY + ", " + (0.65 + 0.3 * pulse) + ")";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
      // Mira: cuatro esquinas que giran sobre él.
      ctx.save();
      ctx.rotate(reduced ? 0 : now / 900);
      ctx.strokeStyle = "rgba(" + hostile + ", " + (0.55 + 0.4 * pulse) + ")";
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      for (var q = 0; q < 4; q++) {
        ctx.rotate(Math.PI / 2);
        ctx.moveTo(11, 6); ctx.lineTo(11, 11); ctx.lineTo(6, 11);
      }
      ctx.stroke();
      ctx.restore();
      // El atacante.
      ctx.rotate(Math.PI / 4);
      ctx.shadowColor = "rgba(" + hostile + ", 1)";
      ctx.shadowBlur = 12;
      ctx.fillStyle = "rgba(" + hostile + ", " + (0.8 + 0.2 * pulse) + ")";
      ctx.fillRect(-4.5, -4.5, 9, 9);
      ctx.shadowBlur = 0;
      ctx.restore();

      // Etiqueta: qué es y desde dónde ataca (siempre como texto).
      var title = f.gone ? "SE RETIRÓ" : (f.banned ? "EXPULSADO" : f.d.label.toUpperCase());
      var below = p.dir.dy < 0.35, ty = p.y + (below ? 31 : -38);
      ctx.textAlign = "center";
      ctx.shadowColor = "rgba(0, 0, 0, 0.9)";
      ctx.shadowBlur = 6;
      ctx.font = "800 10.5px " + family;
      var half = Math.max(ctx.measureText(title).width, ctx.measureText(f.ip).width) / 2 + 6;
      var x = clamp(p.x, half, W - half);
      ctx.fillStyle = f.banned || f.gone ? "rgba(159, 220, 255, " + alpha + ")" : "rgba(255, 138, 128, " + alpha + ")";
      ctx.fillText(title, x, ty);
      ctx.font = "600 10.5px " + family;
      ctx.fillStyle = "rgba(235, 235, 245, " + 0.62 * alpha + ")";
      ctx.fillText(f.ip, x, ty + 13);
      ctx.shadowBlur = 0;
    });
  }

  // ------------------------------------------- Consola "Defensa en tiempo real"
  function setTextIf(node, text) { if (node && node.textContent !== text) node.textContent = text; }
  function mmss(ms) {
    var s = Math.max(0, Math.floor(ms / 1000)), h = Math.floor(s / 3600);
    return (h ? h + ":" + pad(Math.floor((s % 3600) / 60)) : pad(Math.floor(s / 60))) + ":" + pad(s % 60);
  }
  function setStep(key, state, title, text) {
    var s = defEls.steps[key];
    if (!s) return;
    if (state === "done" && s.state && s.state !== "done") s.popAt = Date.now(); // se acaba de lograr
    s.state = state;
    var cls = "defense-step is-" + state + (Date.now() - s.popAt < 700 ? " is-pop" : "");
    if (s.li.className !== cls) s.li.className = cls;
    setTextIf(s.title, title);
    setTextIf(s.text, text);
  }
  function pickFoe() {
    var best = null;
    Object.keys(foes).forEach(function (ip) {
      var f = foes[ip];
      if (!best) { best = f; return; }
      if (best.gone !== f.gone) { if (!f.gone) best = f; return; } // primero los combates en curso
      if (f.gone ? f.goneAt > best.goneAt : Date.parse(f.d.last_at) > Date.parse(best.d.last_at)) best = f;
    });
    return best;
  }
  function renderDefense() {
    if (!def) return;
    var f = pickFoe();
    if (!f) { def.hidden = true; return; }
    if (def.hidden) {
      def.hidden = false;
      def.classList.remove("is-in");
      void def.offsetWidth; // reinicia la animación de entrada
      def.classList.add("is-in");
    }
    var d = f.d, nowS = serverNow(), last = Date.parse(d.last_at), block = d.mode === "block";
    var state = f.gone ? (block ? "won" : "left") : (f.banned ? "expelled" : "fight");
    if (def.getAttribute("data-state") !== state) def.setAttribute("data-state", state);
    setTextIf(defEls.state, { fight: "Defensa en curso", expelled: "Atacante expulsado", won: "Amenaza neutralizada", left: "El atacante se fue" }[state]);
    if (f.gone) {
      setTextIf(defEls["timer-label"], d.count === 1 ? "Intento" : "Intentos");
      setTextIf(defEls.timer, miles(d.count));
    } else {
      setTextIf(defEls["timer-label"], "Combate");
      setTextIf(defEls.timer, mmss(nowS - Date.parse(d.first_at)));
    }
    setTextIf(defEls.label, d.label);
    setTextIf(defEls.sev, d.severity_label);
    if (defEls.sev && defEls.sev.getAttribute("data-sev") !== d.severity) defEls.sev.setAttribute("data-sev", d.severity);
    setTextIf(defEls.what, d.what);
    setTextIf(defEls.ip, d.ip);
    setTextIf(defEls.path, d.path);
    setTextIf(defEls.how, d.how);

    var steps = d.steps;
    setStep("detect", steps.detect.state, steps.detect.title, steps.detect.text);
    setStep("block", steps.block.state, steps.block.title, steps.block.text);
    if (steps.ban.state === "pending" && f.gone) setStep("ban", "skip", steps.ban.title, "No hizo falta: se rindió antes.");
    else setStep("ban", steps.ban.state, steps.ban.title, steps.ban.text);
    var quiet = Math.max(0, Math.round((nowS - last) / 1000));
    if (f.gone) {
      setStep("retreat", "done", block ? "Se rindió" : "Se fue", "Lleva más de " + Math.floor(RETREAT_MS / 60000) + " min sin intentar nada.");
    } else {
      setStep("retreat", "active", "Hasta que se rinda", quiet < 4
        ? "Atacando ahora: Keizo responde a cada intento."
        : "Vigilándolo · último intento hace " + quiet + " s.");
    }

    var pct = block ? (f.gone ? 100 : (f.banned ? 75 : 50)) : (f.gone ? 50 : 25);
    setTextIf(defEls.pct, pct + " %");
    if (defEls.bar) defEls.bar.style.transform = "scaleX(" + pct / 100 + ")";

    if (defEls.wa) {
      defEls.wa.hidden = d.notified !== "sent"; // solo si el aviso de verdad salió a tu WhatsApp
      setTextIf(defEls.wa, "Te avisamos por WhatsApp");
    }

    var others = Object.keys(foes).filter(function (ip) { return foes[ip] !== f && !foes[ip].gone; }).length;
    if (defEls.more) {
      defEls.more.hidden = !others;
      setTextIf(defEls.more, others ? "Keizo combate a " + (others === 1 ? "1 atacante más" : others + " atacantes más") + " al mismo tiempo." : "");
    }
  }

  // ------------------------------------------------------- Datos en vivo
  function handle(events) {
    var wave = 0, now = performance.now();
    events.forEach(function (ev) {
      addToFeed(ev);
      if (ev.kind === "attack") {
        // Sin animación (o con la escena fuera de vista) se marca el golpe sin repetirlo después.
        if (!ctx || reduced || !running || shots.length >= 30) { mark(ev); startCombat(now, ev.blocked !== false); }
        else launch(ev, wave++ * 380);
      } else if (ctx && !reduced && running) {
        beam(ev);
      }
    });
    if (reduced) draw(performance.now());
  }

  var timer = null, failures = 0;
  function setLive(ok) {
    if (!badge) return;
    badge.classList.toggle("is-paused", !ok);
    if (badgeText) badgeText.textContent = ok ? "EN VIVO" : "RECONECTANDO";
  }
  function schedule(ms) { if (!timer) timer = setTimeout(poll, ms); }
  function poll() {
    timer = null;
    if (document.hidden) return;
    var url = endpoint + "?a=" + encodeURIComponent(cursor.a) + "&c=" + encodeURIComponent(cursor.c);
    fetch(url, { credentials: "same-origin", cache: "no-store", headers: { "Accept": "application/json" } })
      .then(function (response) {
        if (!response.ok) throw new Error(String(response.status));
        return response.json();
      })
      .then(function (data) {
        failures = 0;
        setLive(true);
        skew = Date.parse(data.now) - Date.now();
        cursor = data.cursor;
        var before = stats.uptime;
        handle(data.events || []);
        applyStats(data.stats || stats);
        syncFoes(data.engagements, false);
        if (stats.uptime !== before && !reduced) { arcFrom = typeof before === "number" ? before / 100 : 0; arcStart = performance.now(); }
        schedule(POLL_MS);
      })
      .catch(function () {
        failures += 1;
        if (failures > 1) setLive(false);
        schedule(Math.min(30000, POLL_MS * Math.pow(2, failures)));
      });
  }

  document.addEventListener("visibilitychange", function () {
    updateLoop();
    if (!document.hidden) { clearTimeout(timer); timer = null; poll(); }
  });

  // Reloj, cronómetro, combates, modo y tiempos del registro: cada segundo.
  function tick() {
    if (clockEl) {
      var d = new Date();
      clockEl.textContent = pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
    }
    renderCalm();
    checkRetreats();
    renderDefense();
    renderMode();
    refreshTimes();
  }
  syncFoes(initial.engagements, true); // si al abrir ya hay un combate, se ve desde el primer segundo
  tick();
  setInterval(tick, 1000);

  // Al abrir: el dron repite la última revisión real (con su fecha a la vista en el registro).
  var lastCheck = (initial.feed || []).filter(function (ev) { return ev.kind === "check"; })[0];
  var welcome = 900;

  // Recién verificada: el domo se arma y aparece "Protección activada".
  if (/[?&]activada=1/.test(location.search)) {
    if (window.history && history.replaceState) history.replaceState(null, "", location.pathname + location.hash);
    if (toast) {
      toast.hidden = false;
      setTimeout(function () { toast.classList.add("is-leaving"); }, 3200);
      setTimeout(function () { toast.hidden = true; }, 3800);
    }
    if (!reduced && ctx) { startIntro(performance.now()); welcome = 2000; }
  }
  if (lastCheck && !reduced && ctx) setTimeout(function () { if (running) beam(lastCheck, "Última revisión · "); }, welcome);

  if (ctx) {
    resize();
    if ("ResizeObserver" in window) new ResizeObserver(resize).observe(canvas);
    else window.addEventListener("resize", resize);
    updateLoop();
  }
  schedule(POLL_MS);
})();

