/**
 * KeroGuard One-Page Interactive Simulator, Deploy Tabs & Copy Utilities (`app.js`)
 * Zero external dependencies · WCAG 2.2 AA keyboard-accessible.
 */
(function () {
  var lang = (document.documentElement.getAttribute('lang') || 'en').toLowerCase().startsWith('es') ? 'es' : 'en';

  var COPY = {
    en: {
      copied: 'Copied',
      copy: 'Copy',
      menuOpen: 'Open navigation menu',
      menuClose: 'Close navigation menu',
      scenarios: {
        human: {
          status: 'Verified securely (blake2b_k16 · 84 ms)',
          badge: 'HUMAN',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.8xK9...q2M",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.161,\n  "reasons": ["pow_ok"]\n}'
        },
        accessible: {
          status: 'Accessible cost path complete (no time limit)',
          badge: 'WCAG 2.2 AA',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.aC4z...9pL",\n  "exp": 1797562300\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.042,\n  "reasons": ["pow_ok", "step_up_accessible_pow_ok"]\n}'
        },
        stepup: {
          status: 'Gray zone: select button [3] or use accessible mode',
          badge: 'STEP-UP',
          indicator: 'warn',
          bar: 62,
          interactiveTarget: 2,
          doneStatus: 'Single-tap step-up verified (no dragging)',
          verifyJson: '{\n  "v": 1,\n  "status": "step_up",\n  "mode": "accessible_pow",\n  "challenge": { "cid": "new_chained_cid", "d": 12 }\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.194,\n  "reasons": ["pow_ok", "step_up_motor_ok"]\n}'
        },
        agent: {
          status: 'Signed agent verified (IETF Web Bot Auth Ed25519)',
          badge: 'SIGNED_AGENT',
          indicator: 'working',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.eD25...mN1",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "SIGNED_AGENT",\n  "riskScore": 0.05,\n  "reasons": ["web_bot_auth:trusted-crawler"]\n}'
        },
        bot: {
          status: 'Browser still sees opaque "ready" (ZERO ORACLES)',
          badge: 'NO ORACLE',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.9pQ1...zT8",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "honeypot",\n  "class": "AUTOMATION_HEADLESS",\n  "riskScore": 0.913,\n  "reasons": ["untrusted_events", "uniform_timer_cadence"]\n}'
        }
      }
    },
    es: {
      copied: 'Copiado',
      copy: 'Copiar',
      menuOpen: 'Abrir menú de navegación',
      menuClose: 'Cerrar menú de navegación',
      scenarios: {
        human: {
          status: 'Verificado de forma segura (blake2b_k16 · 84 ms)',
          badge: 'HUMAN',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.8xK9...q2M",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.161,\n  "reasons": ["pow_ok"]\n}'
        },
        accessible: {
          status: 'Camino de costo accesible completado (sin límite de tiempo)',
          badge: 'WCAG 2.2 AA',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.aC4z...9pL",\n  "exp": 1797562300\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.042,\n  "reasons": ["pow_ok", "step_up_accessible_pow_ok"]\n}'
        },
        stepup: {
          status: 'Zona gris: pulsa el botón [3] o usa el modo accesible',
          badge: 'STEP-UP',
          indicator: 'warn',
          bar: 62,
          interactiveTarget: 2,
          doneStatus: 'Step-up de un solo toque verificado (sin arrastre)',
          verifyJson: '{\n  "v": 1,\n  "status": "step_up",\n  "mode": "accessible_pow",\n  "challenge": { "cid": "nuevo_cid_encadenado", "d": 12 }\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "HUMAN",\n  "riskScore": 0.194,\n  "reasons": ["pow_ok", "step_up_motor_ok"]\n}'
        },
        agent: {
          status: 'Agente firmado verificado (IETF Web Bot Auth Ed25519)',
          badge: 'SIGNED_AGENT',
          indicator: 'working',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.eD25...mN1",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "allow",\n  "class": "SIGNED_AGENT",\n  "riskScore": 0.05,\n  "reasons": ["web_bot_auth:trusted-crawler"]\n}'
        },
        bot: {
          status: 'El navegador solo ve "ready" opaco (CERO ORÁCULOS)',
          badge: 'SIN ORÁCULO',
          indicator: 'ok',
          bar: 100,
          verifyJson: '{\n  "v": 1,\n  "status": "ready",\n  "token": "v4.local.9pQ1...zT8",\n  "exp": 1797562120\n}',
          siteverifyJson: '{\n  "valid": true,\n  "verdict": "honeypot",\n  "class": "AUTOMATION_HEADLESS",\n  "riskScore": 0.913,\n  "reasons": ["untrusted_events", "uniform_timer_cadence"]\n}'
        }
      }
    }
  }[lang];

  // 1. Language switcher click persistence
  document.querySelectorAll('[data-lang-pick]').forEach(function (el) {
    el.addEventListener('click', function () {
      var pick = el.getAttribute('data-lang-pick');
      if (window.KeroGuardLang && pick) {
        window.KeroGuardLang.select(pick);
      }
    });
  });

  // 2. Hero Interactive Simulator
  var statusEl = document.getElementById('sim-status');
  var badgeEl = document.getElementById('sim-badge');
  var indEl = document.getElementById('sim-indicator');
  var barEl = document.getElementById('sim-bar');
  var slotBox = document.getElementById('sim-slots');
  var verifyPre = document.getElementById('sim-verify-json');
  var siteverifyPre = document.getElementById('sim-siteverify-json');
  var modeBtns = Array.from(document.querySelectorAll('[data-sim-mode]'));

  function renderScenario(key) {
    var sc = COPY.scenarios[key] || COPY.scenarios.human;
    modeBtns.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-sim-mode') === key ? 'true' : 'false');
    });
    if (statusEl) statusEl.textContent = sc.status;
    if (badgeEl) badgeEl.textContent = sc.badge;
    if (indEl) {
      indEl.className = 'wp-indicator' + (sc.indicator === 'warn' ? ' warn' : sc.indicator === 'working' ? ' working' : '');
    }
    if (barEl) barEl.style.width = sc.bar + '%';
    if (verifyPre) verifyPre.textContent = sc.verifyJson;
    if (siteverifyPre) siteverifyPre.textContent = sc.siteverifyJson;

    if (slotBox) {
      slotBox.textContent = '';
      if (typeof sc.interactiveTarget === 'number') {
        for (var i = 0; i < 5; i++) {
          (function (idx) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = idx === sc.interactiveTarget ? 'wp-slot target' : 'wp-slot';
            btn.textContent = idx === sc.interactiveTarget ? '[' + (idx + 1) + ']' : String(idx + 1);
            btn.addEventListener('click', function () {
              if (idx === sc.interactiveTarget && statusEl && barEl && indEl) {
                statusEl.textContent = sc.doneStatus;
                barEl.style.width = '100%';
                indEl.className = 'wp-indicator';
                slotBox.textContent = '';
              }
            });
            slotBox.appendChild(btn);
          })(i);
        }
      }
    }
  }

  modeBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      renderScenario(btn.getAttribute('data-sim-mode') || 'human');
    });
  });
  if (modeBtns.length) renderScenario('human');

  // 3. Deploy Tabs (accessible ARIA tablist)
  var tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  var panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  function activateTab(targetTab) {
    var panelId = targetTab.getAttribute('aria-controls');
    tabs.forEach(function (t) {
      var active = t === targetTab;
      t.setAttribute('aria-selected', active ? 'true' : 'false');
      t.tabIndex = active ? 0 : -1;
    });
    panels.forEach(function (p) {
      p.hidden = p.id !== panelId;
    });
  }

  tabs.forEach(function (tab, idx) {
    tab.addEventListener('click', function () { activateTab(tab); });
    tab.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
        ev.preventDefault();
        var next = ev.key === 'ArrowRight' ? (idx + 1) % tabs.length : (idx - 1 + tabs.length) % tabs.length;
        tabs[next].focus();
        activateTab(tabs[next]);
      }
    });
  });

  // 4. Copy buttons
  document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-copy-target');
      var codeEl = id ? document.getElementById(id) : null;
      if (!codeEl) return;
      navigator.clipboard?.writeText(codeEl.textContent || '').then(function () {
        btn.textContent = COPY.copied;
        setTimeout(function () { btn.textContent = COPY.copy; }, 1600);
      }).catch(function () {});
    });
  });

  // 5. Accessible Mobile Navigation Drawer
  var menuBtn = document.getElementById('menu-toggle');
  var mobileNav = document.getElementById('mobile-nav');
  if (menuBtn && mobileNav) {
    function setMenuOpen(open) {
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      menuBtn.setAttribute('aria-label', open ? COPY.menuClose : COPY.menuOpen);
      mobileNav.hidden = !open;
      mobileNav.classList.toggle('is-open', open);
    }

    menuBtn.addEventListener('click', function () {
      var isOpen = menuBtn.getAttribute('aria-expanded') === 'true';
      setMenuOpen(!isOpen);
    });

    mobileNav.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () { setMenuOpen(false); });
    });

    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && menuBtn.getAttribute('aria-expanded') === 'true') {
        setMenuOpen(false);
        menuBtn.focus();
      }
    });

    window.addEventListener('resize', function () {
      if (window.innerWidth > 980 && menuBtn.getAttribute('aria-expanded') === 'true') {
        setMenuOpen(false);
      }
    });
  }
})();
