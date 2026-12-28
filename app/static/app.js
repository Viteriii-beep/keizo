// Keizo · comportamiento de la interfaz (sin dependencias).
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.add("js");
  var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1) Barra superior: se marca al hacer scroll.
  var nav = document.querySelector(".nav");
  function onScroll() { if (nav) nav.classList.toggle("is-scrolled", window.scrollY > 8); }
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // 2) Aparición suave al hacer scroll, escalonada.
  var revealables = document.querySelectorAll("[data-reveal]");
  if ("IntersectionObserver" in window && !reducedMotion) {
    var revealer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var el = entry.target;
        var delay = parseInt(el.getAttribute("data-delay") || "0", 10);
        el.style.transitionDelay = delay + "ms";
        el.classList.add("is-visible");
        revealer.unobserve(el);
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    revealables.forEach(function (el) { revealer.observe(el); });
  } else {
    revealables.forEach(function (el) { el.classList.add("is-visible"); });
  }

  // 3) Cifras que cuentan hacia arriba cuando aparecen.
  function animateCount(el) {
    var target = parseFloat(el.getAttribute("data-count"));
    if (isNaN(target)) return;
    var suffix = el.getAttribute("data-suffix") || "";
    var prefix = el.getAttribute("data-prefix") || "";
    if (reducedMotion) { el.textContent = prefix + target.toLocaleString("es") + suffix; return; }
    var duration = 1400;
    var start = null;
    function frame(ts) {
      if (start === null) start = ts;
      var progress = Math.min((ts - start) / duration, 1);
      var eased = 1 - Math.pow(1 - progress, 3);
      el.textContent = prefix + Math.round(target * eased).toLocaleString("es") + suffix;
      if (progress < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }
  var counters = document.querySelectorAll("[data-count]");
  if ("IntersectionObserver" in window) {
    var counter = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) { animateCount(entry.target); counter.unobserve(entry.target); }
      });
    }, { threshold: 0.4 });
    counters.forEach(function (el) { counter.observe(el); });
  } else {
    counters.forEach(animateCount);
  }

  // 4) Botones "Analizando…": evitan doble envío y muestran que el sistema trabaja.
  document.querySelectorAll("form[data-loading]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector("button[type=submit]");
      if (button) {
        button.disabled = true;
        button.lastChild.textContent = " " + (form.getAttribute("data-loading") || "Procesando…");
      }
      var note = form.querySelector("[data-loading-note]");
      if (note) note.hidden = false;
    });
  });

  // 4b) Formularios de un solo envío: un doble clic no repite la acción, y el botón no cambia.
  document.querySelectorAll("form[data-once]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (form.getAttribute("data-sent")) { event.preventDefault(); return; }
      form.setAttribute("data-sent", "1");
      setTimeout(function () { form.removeAttribute("data-sent"); }, 8000);  // por si el usuario vuelve atrás
    });
  });

  // 4c) Código de 6 dígitos en casillas. Es un solo campo debajo: pegar y el autocompletado del teléfono
  //     funcionan igual. Al completar los 6 dígitos se confirma solo.
  document.querySelectorAll("[data-otp]").forEach(function (otp) {
    var input = otp.querySelector("input");
    var cells = otp.querySelectorAll(".otp-boxes span");
    var form = otp.closest("form");
    if (!input || cells.length !== 6) return;
    var focused = document.activeElement === input, sent = "";
    otp.classList.add("is-enhanced");
    input.setAttribute("maxlength", "6");
    input.setAttribute("pattern", "[0-9]{6}");
    function paint() {
      var value = input.value.replace(/\D/g, "").slice(0, 6);
      if (input.value !== value) input.value = value;
      for (var i = 0; i < cells.length; i++) {
        cells[i].textContent = value.charAt(i);
        cells[i].classList.toggle("is-filled", i < value.length);
        cells[i].classList.toggle("is-active", focused && i === Math.min(value.length, 5));
      }
      if (value.length === 6 && value !== sent && form) {
        sent = value;
        if (form.requestSubmit) form.requestSubmit(); else form.submit();
      }
    }
    input.addEventListener("input", paint);
    input.addEventListener("focus", function () { focused = true; paint(); });
    input.addEventListener("blur", function () { focused = false; paint(); });
    paint();
  });

  // 4d) "Reenviar en 0:45": el botón se activa solo cuando ya se puede pedir otro código.
  document.querySelectorAll("[data-countdown]").forEach(function (button) {
    var left = parseInt(button.getAttribute("data-countdown") || "0", 10);
    var label = button.textContent, template = button.getAttribute("data-countdown-text") || "{t}";
    if (!(left > 0)) return;
    function show() {
      if (left <= 0) { button.disabled = false; button.textContent = label; return; }
      button.disabled = true;
      button.textContent = template.replace("{t}", Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0"));
      left -= 1;
      setTimeout(show, 1000);
    }
    show();
  });

  // 4e) Panel del dueño: el QR para vincular el WhatsApp de Keizo cambia cada ~20 s (lo renueva WhatsApp).
  //     Se pide el nuevo cada 2 s y, al vincularse, la página se actualiza sola.
  var waLink = document.querySelector("[data-wa-link]");
  var waLinkState = waLink && waLink.getAttribute("data-wa-status");
  if (waLink && (waLinkState === "qr" || waLinkState === "starting" || waLinkState === "code")) {
    var qrImg = waLink.querySelector("[data-wa-qr]"), qrWait = waLink.querySelector("[data-wa-qr-wait]"), qrAt = null;
    var codeEl = waLink.querySelector("[data-wa-code]");
    var pollLink = function () {
      fetch(waLink.getAttribute("data-wa-link"), { credentials: "same-origin", cache: "no-store" })
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (state) {
          if (!state) return;
          var pairing = state.status === "qr" || state.status === "starting" || state.status === "code";
          if (!pairing) { location.reload(); return; }  // conectado, vencido o con error: refresca la tarjeta
          if (state.status === "code") {  // vinculación por número: mostrar el código cuando llegue
            if (state.pair_code) {
              if (codeEl) { if (codeEl.textContent !== state.pair_code) codeEl.textContent = state.pair_code; }
              else { location.reload(); return; }  // llegó el código y aún se mostraba «pidiendo…»
            }
            return;
          }
          if (state.qr && state.qr_at !== qrAt && qrImg) {
            qrAt = state.qr_at;
            qrImg.src = "/admin/whatsapp/qr.svg?t=" + encodeURIComponent(String(qrAt));
            qrImg.hidden = false;
            if (qrWait) qrWait.hidden = true;
          }
        })
        .catch(function () {})
        .then(function () { setTimeout(pollLink, 2000); });
    };
    pollLink();
  }

  // 4f) Centro en vivo: esperando el mensaje del QR. Cada 2 s se pregunta si ya llegó; al conectarse (o si el
  //     código venció) la página se actualiza sola.
  var waWait = document.querySelector("[data-wa-wait]");
  if (waWait) {
    var waWaitUntil = Date.now() + 11 * 60 * 1000;
    var pollWait = function () {
      fetch(waWait.getAttribute("data-wa-wait"), { credentials: "same-origin", cache: "no-store", headers: { "Accept": "application/json" } })
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (data) {
          // Conectado: la página muestra «¡WhatsApp conectado!» (4h) y la tarjeta ya no está.
          if (data && (data.state === "on" || data.state === "paused")) { location.assign(waWait.getAttribute("data-wa-done")); return; }
          if (data && data.state !== "scan") { location.reload(); return; }
          if (Date.now() < waWaitUntil) setTimeout(pollWait, 1000);
        })
        .catch(function () { if (Date.now() < waWaitUntil) setTimeout(pollWait, 3000); });
    };
    setTimeout(pollWait, 1000);
  }

  // 4g) En tu computadora: el QR para activar el WhatsApp de Keizo, dentro de la tarjeta. WhatsApp lo cambia
  //     cada ~20 s; al vincularlo, se envía solo el número que escribiste y sigue el paso siguiente.
  var waActivate = document.querySelector("[data-wa-activate]");
  if (waActivate) {
    var actImg = document.querySelector("[data-wa-activate-qr]"), actWait = document.querySelector("[data-wa-activate-wait]");
    var actForm = document.querySelector("form[data-wa-autosend]"), actAt = null, actDone = false;
    // Con el número que escribiste: si es el mismo que acabas de escanear, se sigue al instante (WhatsApp termina
    // de conectar por detrás y la bienvenida llega sola).
    var actNumber = actForm && actForm.elements.number ? actForm.elements.number.value.replace(/\D/g, "") : "";
    var actUrl = waActivate.getAttribute("data-wa-activate") + (actNumber ? "?n=" + encodeURIComponent(actNumber) : "");
    var pollActivate = function () {
      fetch(actUrl, { credentials: "same-origin", cache: "no-store", headers: { "Accept": "application/json" } })
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (state) {
          if (state && state.ready && actForm && !actDone) {
            actDone = true;
            waActivate.lastElementChild.textContent = "¡Vinculado! Seguimos con tu número…";
            actForm.submit();
            return;
          }
          if (state && state.qr_at && state.qr_at !== actAt && actImg) {
            actAt = state.qr_at;
            actImg.src = "/panel/whatsapp/activar.svg?t=" + encodeURIComponent(String(actAt));
            actImg.hidden = false;
            if (actWait) actWait.hidden = true;
          }
        })
        .catch(function () {})
        .then(function () { if (!actDone) setTimeout(pollActivate, 1000); });
    };
    pollActivate();
  }

  // 4h) Recién conectado: «¡WhatsApp conectado!» unos segundos y luego se va sola, cerrando su espacio.
  //     La dirección pierde el ?wa=conectado: al recargar no vuelve a aparecer.
  var waDone = document.querySelector("[data-wa-celebrate]");
  if (waDone) {
    if (window.history && history.replaceState) history.replaceState(null, "", location.pathname + location.hash);
    setTimeout(function () { waDone.classList.add("is-leaving"); }, 3400);
    setTimeout(function () {
      waDone.style.height = waDone.offsetHeight + "px";
      requestAnimationFrame(function () { waDone.classList.add("is-collapsing"); });
    }, 3900);
    setTimeout(function () { if (waDone.parentNode) waDone.parentNode.removeChild(waDone); }, 4500);
  }

  // 4i) Correo recién verificado: el «¡Listo!» se ve unos segundos y la tarjeta se cierra sola.
  var mailDone = document.querySelector("[data-mail-done]");
  if (mailDone) {
    if (window.history && history.replaceState) history.replaceState(null, "", location.pathname);
    setTimeout(function () {
      mailDone.style.height = mailDone.offsetHeight + "px";
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { mailDone.classList.add("is-closing"); });
      });
    }, 2500);
    setTimeout(function () { mailDone.remove(); }, 3100);
  }

  // 4j) Mis sitios: mantener presionada una web la elimina. Desaparece al momento, pero el borrado real
  //     espera unos segundos por si se toca «Deshacer» (o se hace al salir de la página).
  var undoBox = document.querySelector("[data-undo]");
  if (undoBox) {
    var HOLD_DELAY = 220, HOLD_MS = 1150, UNDO_MS = 6000;
    var undoText = undoBox.querySelector("[data-undo-text]"), undoBtn = undoBox.querySelector("[data-undo-btn]");
    var siteCount = document.querySelector("[data-site-count]"), siteHint = document.querySelector("[data-site-hint]");
    var pending = null, toastTimer = 0, grid = document.querySelector(".site-grid");

    // Las demás tarjetas se deslizan a su nuevo lugar en vez de saltar.
    var reflow = function (change) {
      var cards = Array.prototype.slice.call(document.querySelectorAll(".site-grid > *"));
      var before = cards.map(function (el) { return el.getBoundingClientRect(); });
      change();
      if (reducedMotion) return;
      cards.forEach(function (el, i) {
        var now = el.getBoundingClientRect(), dx = before[i].left - now.left, dy = before[i].top - now.top;
        if (!before[i].width || !now.width || (!dx && !dy) || !el.animate) return;
        el.animate([{ transform: "translate(" + dx + "px," + dy + "px)" }, { transform: "none" }], { duration: 560, easing: "cubic-bezier(.3,1.25,.4,1)" });
      });
    };
    var updateCount = function () {
      var left = document.querySelectorAll("[data-hold-delete]:not([hidden])").length;
      if (siteCount) siteCount.textContent = left;
      if (siteHint) siteHint.hidden = !left;
    };
    var restore = function (card) {
      reflow(function () {
        if (card.leaving) { card.leaving.cancel(); card.leaving = null; }
        card.hidden = false;
        card.classList.remove("is-gone");
      });
      if (!reducedMotion && card.animate) {
        card.animate([{ opacity: 0, transform: "scale(0.88)", filter: "blur(8px)" }, { opacity: 1, transform: "none", filter: "blur(0px)" }],
          { duration: 520, easing: "cubic-bezier(.3,1.35,.4,1)" });
      }
      updateCount();
    };
    var toast = function (text, canUndo, ms) {
      clearTimeout(toastTimer);
      undoText.textContent = text;
      undoBtn.hidden = !canUndo;
      undoBox.hidden = false;
      toastTimer = setTimeout(function () { undoBox.hidden = true; }, ms);
    };
    // Borra de verdad lo que estaba esperando. Si falla, la tarjeta vuelve y se avisa.
    var commit = function () {
      if (!pending) return Promise.resolve();
      var item = pending;
      pending = null;
      clearTimeout(item.timer);
      return fetch(item.url, { method: "POST", credentials: "same-origin", keepalive: true, headers: { Accept: "application/json" } })
        .then(function (r) { if (r.status === 404) return { ok: true }; if (!r.ok || r.redirected) throw new Error(); return r.json(); })
        .then(function (data) {
          if (!data.ok) throw new Error();
          if (item.card.parentNode) item.card.parentNode.removeChild(item.card);
        })
        .catch(function () { restore(item.card); toast("No se pudo eliminar " + item.name + ". Inténtalo de nuevo.", false, 5000); });
    };
    var removeCard = function (card) {
      commit();
      var item = { card: card, url: card.getAttribute("data-hold-delete"), name: card.getAttribute("data-name"), timer: 0 };
      pending = item;
      card.classList.add("is-gone");
      // Se suelta hacia ti un instante y se disuelve.
      if (!reducedMotion && card.animate) {
        card.leaving = card.animate([
          { transform: card.style.transform || "none", opacity: 1, filter: "blur(0px)" },
          { transform: "perspective(900px) translateY(0px) scale(0.985) rotateX(0deg) rotateY(0deg)", opacity: 1, filter: "blur(0px)", offset: 0.32 },
          { transform: "perspective(900px) translateY(6px) scale(0.84) rotateX(0deg) rotateY(0deg)", opacity: 0, filter: "blur(14px)" }
        ], { duration: 460, easing: "cubic-bezier(.4,0,.2,1)", fill: "forwards" });
      }
      setTimeout(function () {
        if (!card.classList.contains("is-gone")) return;  // se deshizo antes de terminar
        reflow(function () { card.hidden = true; });
        updateCount();
      }, reducedMotion ? 0 : 440);
      toast(item.name + " eliminada", true, UNDO_MS);
      item.timer = setTimeout(commit, UNDO_MS);
    };
    undoBtn.addEventListener("click", function () {
      if (!pending) return;
      clearTimeout(pending.timer);
      var card = pending.card;
      pending = null;
      undoBox.hidden = true;
      restore(card);
    });
    window.addEventListener("pagehide", commit);
    // Conectar otra web con un borrado en espera: primero se borra, para que el límite del plan ya cuente bien.
    document.addEventListener("submit", function (event) {
      if (!pending) return;
      var form = event.target;
      event.preventDefault();
      event.stopImmediatePropagation();
      undoBox.hidden = true;
      commit().then(function () { form.submit(); });
    }, true);

    document.querySelectorAll("[data-hold-delete]").forEach(function (card) {
      ["site-card-press", "site-card-hold"].forEach(function (name) {
        var layer = document.createElement("span");
        layer.className = name;
        card.appendChild(layer);
      });
      // Resortes: escala, inclinación hacia el dedo, altura y presión. Siguen la mano y rebotan al soltar.
      var spring = function (x) { return { x: x, v: 0, to: x }; };
      var scale = spring(1), tiltX = spring(0), tiltY = spring(0), lift = spring(0), press = spring(0);
      var all = [scale, tiltX, tiltY, lift, press];
      var x = 0, y = 0, held = false, touch = false, down = false, start = 0, last = 0, ring = 0, frame = 0;
      var aim = function (event) {
        var box = card.getBoundingClientRect();
        var fx = Math.max(0, Math.min(1, (event.clientX - box.left) / box.width)), fy = Math.max(0, Math.min(1, (event.clientY - box.top) / box.height));
        card.style.setProperty("--px", (fx * 100).toFixed(1) + "%");
        card.style.setProperty("--py", (fy * 100).toFixed(1) + "%");
        tiltY.to = (fx - 0.5) * 9;
        tiltX.to = (0.5 - fy) * 9;
      };
      var settle = function () {
        card.style.transform = card.style.transition = "";
        ["--press", "--ring", "--hold"].forEach(function (name) { card.style.removeProperty(name); });
        card.classList.remove("is-pressed");
        frame = 0;
      };
      var step = function (now) {
        var dt = Math.min(0.032, Math.max(0.001, (now - last) / 1000)), progress = 0, moving = false;
        last = now;
        if (down) {
          progress = Math.max(0, Math.min(1, (now - start - HOLD_DELAY) / (HOLD_MS - HOLD_DELAY)));
          scale.to = 0.978 - 0.05 * progress;
          press.to = 0.55 + 0.45 * progress;
          if (progress > 0 && !held) { held = true; grid.classList.add("is-focusing"); }
          ring = progress;
        }
        all.forEach(function (s) {
          for (var i = 0; i < 2; i++) { s.v += ((s.to - s.x) * 380 - s.v * 25) * dt / 2; s.x += s.v * dt / 2; }
          if (Math.abs(s.v) > 0.004 || Math.abs(s.to - s.x) > 0.0008) moving = true;
        });
        if (!reducedMotion) {
          card.style.transform = "perspective(900px) translateY(" + lift.x.toFixed(2) + "px) scale(" + scale.x.toFixed(4) + ") rotateX(" + tiltX.x.toFixed(2) + "deg) rotateY(" + tiltY.x.toFixed(2) + "deg)";
        }
        card.style.setProperty("--press", Math.max(0, press.x).toFixed(3));
        card.style.setProperty("--hold", ring.toFixed(4));
        card.style.setProperty("--ring", down ? Math.min(1, progress * 6).toFixed(3) : Math.max(0, press.x).toFixed(3));
        if (down && progress >= 1) {
          down = false;
          cancelAnimationFrame(frame);
          grid.classList.remove("is-focusing");
          if (touch && navigator.vibrate) navigator.vibrate(18);
          removeCard(card);
          all.forEach(function (s) { s.v = 0; });
          scale.x = 1; tiltX.x = tiltY.x = lift.x = press.x = 0;
          settle();
          return;
        }
        if (down || moving) frame = requestAnimationFrame(step); else settle();
      };
      var stop = function () {
        if (!down) return;
        down = false;
        held = performance.now() - start > HOLD_DELAY;  // fue una presión larga: el clic que sigue no abre la web
        grid.classList.remove("is-focusing");
        scale.to = 1; tiltX.to = tiltY.to = press.to = 0;
        lift.to = !touch && card.matches(":hover") ? -4 : 0;
      };
      card.addEventListener("pointerdown", function (event) {
        if (event.button !== 0 || !event.isPrimary || card.classList.contains("is-gone")) return;
        held = false;
        touch = event.pointerType !== "mouse";
        x = event.clientX; y = event.clientY;
        if (!frame) lift.x = !touch && card.matches(":hover") ? -4 : 0;
        aim(event);
        lift.to = 0;
        down = true;
        card.classList.remove("fade-up");
        card.classList.add("is-pressed");
        card.style.transition = "none";
        start = last = performance.now();
        if (!frame) frame = requestAnimationFrame(step);
      });
      card.addEventListener("pointermove", function (event) {
        if (!down) return;
        if (Math.abs(event.clientX - x) > 14 || Math.abs(event.clientY - y) > 14) stop(); else aim(event);
      });
      ["pointerup", "pointercancel", "pointerleave"].forEach(function (name) { card.addEventListener(name, stop); });
      // Soltar antes de tiempo cancela, y no abre la web.
      card.addEventListener("click", function (event) { if (held) { event.preventDefault(); held = false; } });
      card.addEventListener("contextmenu", function (event) { if (touch) event.preventDefault(); });
      card.addEventListener("keydown", function (event) {
        if (event.key === "Delete" && !event.repeat) { event.preventDefault(); card.classList.remove("fade-up"); removeCard(card); }
      });
    });
  }

  // 4k) Panel del dueño: las cifras se actualizan solas mientras la pestaña está a la vista.
  var metrics = document.querySelector("[data-live-metrics]");
  if (metrics) {
    var clock = document.querySelector("[data-live-clock]"), shown = "", busy = false;
    var refresh = function () {
      if (document.hidden || busy) return;
      busy = true;
      fetch(metrics.getAttribute("data-live-metrics"), { credentials: "same-origin", cache: "no-store" })
        .then(function (r) {
          if (r.status === 401) { location.reload(); throw new Error(); }  // la sesión venció: pide entrar otra vez
          if (!r.ok) throw new Error();
          return r.text();
        })
        .then(function (html) {
          if (html !== shown) {
            shown = html;
            metrics.innerHTML = html;
            metrics.querySelectorAll("[data-reveal]").forEach(function (el) { el.classList.add("is-visible"); });
            document.dispatchEvent(new Event("keizo:content"));  // las pestañas del teléfono se aplican a lo nuevo
          }
          if (clock) clock.textContent = "En vivo · " + new Date().toLocaleTimeString("es");
        })
        .catch(function () { if (clock) clock.textContent = "Reconectando…"; })
        .then(function () { busy = false; });
    };
    setInterval(refresh, 10000);
    document.addEventListener("visibilitychange", refresh);
  }

  // 4l) Pestañas en teléfonos: cada una muestra solo su parte de la página (en computadora se ve todo).
  var tabs = document.querySelector("[data-tabs]");
  if (tabs) {
    var links = Array.prototype.slice.call(tabs.querySelectorAll("[data-tab-to]")), current = "";
    var applyTab = function () {
      var first = null;
      document.querySelectorAll("[data-tab]").forEach(function (part) {
        var on = part.getAttribute("data-tab").split(" ").indexOf(current) > -1;
        part.classList.toggle("is-tab-off", !on);
        part.classList.toggle("is-tab-first", on && !first);
        if (on && !first) first = part;
      });
      links.forEach(function (link) {
        if (link.getAttribute("data-tab-to") === current) link.setAttribute("aria-current", "true");
        else link.removeAttribute("aria-current");
      });
      return first;
    };
    var tabOf = function (hash) {  // la pestaña donde vive un enlace como #conectar
      var target = hash.length > 1 && document.getElementById(hash.slice(1));
      var part = target && target.closest("[data-tab]");
      return part ? part.getAttribute("data-tab").split(" ")[0] : "";
    };
    current = tabOf(location.hash) || links[0].getAttribute("data-tab-to");
    applyTab();
    links.forEach(function (link) {
      link.addEventListener("click", function (event) {
        event.preventDefault();
        current = link.getAttribute("data-tab-to");
        var first = applyTab();
        var top = first.getBoundingClientRect().top + window.scrollY - (nav ? nav.offsetHeight : 0) - tabs.offsetHeight - 24;
        if (window.scrollY > top) window.scrollTo({ top: Math.max(0, top), behavior: "instant" });
      });
    });
    window.addEventListener("hashchange", function () {
      var next = tabOf(location.hash);
      if (!next) return;
      current = next; applyTab();
      document.getElementById(location.hash.slice(1)).scrollIntoView();
    });
    document.addEventListener("keizo:content", applyTab);
  }

  // 5) Botones de copiar.
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var target = document.getElementById(button.getAttribute("data-copy"));
      if (!target || !navigator.clipboard) return;
      navigator.clipboard.writeText(target.textContent.trim()).then(function () {
        var original = button.textContent;
        button.textContent = "Copiado ✓";
        setTimeout(function () { button.textContent = original; }, 1600);
      });
    });
  });

  // 5b) Menú de la cuenta: se cierra al tocar fuera o con Escape.
  var accountMenu = document.querySelector("[data-account-menu]");
  if (accountMenu) {
    document.addEventListener("click", function (event) {
      if (accountMenu.open && !accountMenu.contains(event.target)) accountMenu.open = false;
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && accountMenu.open) {
        accountMenu.open = false;
        accountMenu.querySelector("summary").focus();
      }
    });
  }

  // 6) Verificación automática del sitio: consulta cada 15 s y avanza sola cuando queda verificado.
  var verifyBox = document.querySelector("[data-verify-poll]");
  if (verifyBox && window.fetch) {
    var pollUrl = verifyBox.getAttribute("data-verify-poll");
    var statusLine = verifyBox.querySelector("[data-verify-status]");
    var attempts = 0;
    var poll = function () {
      if (document.hidden) { setTimeout(poll, 5000); return; }
      attempts += 1;
      fetch(pollUrl, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (response) { return response.json(); })
        .then(function (data) {
          if (data && data.verified) {
            if (statusLine) { statusLine.classList.add("is-done"); statusLine.textContent = "¡Verificado! Activando tu protección…"; }
            var next = verifyBox.getAttribute("data-verify-next");
            setTimeout(function () { if (next) { window.location.assign(next); } else { window.location.reload(); } }, 900);
          } else if (attempts < 60) {
            setTimeout(poll, 15000);
          } else if (statusLine) {
            statusLine.textContent = "Cuando termines, presiona “Verificar ahora”.";
          }
        })
        .catch(function () { if (attempts < 60) setTimeout(poll, 15000); });
    };
    setTimeout(poll, 8000);
  }

  // 7) Métrica de visitas reales: solo un navegador real ejecuta esto (los robots no).
  if (document.body.getAttribute("data-track") === "on") {
    var payload = JSON.stringify({ p: location.pathname });
    try {
      var sent = navigator.sendBeacon && navigator.sendBeacon("/t", new Blob([payload], { type: "application/json" }));
      if (!sent) {
        fetch("/t", { method: "POST", body: payload, headers: { "Content-Type": "application/json" }, keepalive: true, credentials: "same-origin" });
      }
    } catch (e) { /* las métricas nunca deben romper la página */ }
  }
})();
