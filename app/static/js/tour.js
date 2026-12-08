/* tour.js — a real, cross-page guided tour for PortWatch.
 *
 * It walks the actual pages (Discover -> Devices -> Approved ports -> Scans ->
 * Findings) and, on each one, dims the screen, spotlights a real control and
 * moves a cursor to it while explaining what it is and why it works that way.
 *
 * It is deliberately a *demo*: it never clicks, submits or changes anything.
 * Moving between pages is a plain GET, and the overlay captures pointer input
 * so the underlying buttons cannot be pressed during the tour.
 *
 * No dependencies. State survives page loads in sessionStorage. If the user
 * wanders off on their own, the tour steps aside instead of yanking them back.
 */
(function () {
  'use strict';

  var STEP_KEY = 'pwTourStep';
  var NAV_KEY = 'pwTourNav';

  var STEPS = [
    {
      page: '/help', target: null, place: 'center',
      title: 'A real tour, not a mock-up',
      body: 'I will walk you through the five working pages in the sidebar. It is a demo: ' +
            '<b>nothing is clicked, scanned or changed</b> — I only point and explain.',
      hint: 'Press Next to start on Discover.'
    },
    {
      page: '/discover', target: '#network', place: 'bottom',
      title: '1 · Discover',
      body: 'First, find out who is actually on the network. PortWatch tries <b>ARP</b>, ' +
            'then <b>TCP</b>, then an <b>Nmap ping sweep</b>.',
      hint: 'Later, you type the subnet in this field.'
    },
    {
      page: '/discover', target: '#discover-btn', place: 'bottom',
      title: 'Find the devices',
      body: 'This is the button that runs discovery. <b>The tour will not press it.</b> ' +
            'When you do, it lists the live hosts and their open ports.',
      hint: 'Next moves on to Devices.'
    },
    {
      page: '/devices', target: '#ip_address', place: 'bottom',
      title: '2 · Register the device',
      body: 'A host must exist in the inventory before it can be scanned. Give it an ' +
            'address and a name, and authorize it in the same step.',
      hint: 'The address goes in this field.'
    },
    {
      page: '/devices', target: '.pw-table', place: 'top',
      title: 'The inventory',
      body: 'Every registered device is listed with its <b>authorization state</b>. ' +
            'Revoking an authorization blocks scanning immediately.',
      hint: 'Spotlight on the registered devices.'
    },
    {
      page: '/allowlist', target: '.pw-approve-form', place: 'bottom',
      title: '3 · Approve the ports',
      body: 'List the ports each device is <b>supposed</b> to expose. Pick the device ' +
            'first, then the ports a scan actually saw on it.',
      hint: 'This form writes the allowlist.'
    },
    {
      page: '/allowlist', target: '#allowlist', place: 'top',
      title: 'The allowlist',
      body: 'Approved ports and services, with a justification and optional expiry. ' +
            'Anything open that is <b>not here</b> becomes a finding.',
      hint: 'Spotlight on the approved rows.'
    },
    {
      page: '/scans', target: '#scan-form', place: 'bottom',
      title: '4 · Run a scan',
      body: 'Choose an authorized target, a port preset and an engine. <b>Nmap</b> adds ' +
            'version detection; the <b>built-in</b> scanner works offline.',
      hint: 'Only authorized targets are allowed.'
    },
    {
      page: '/scans', target: '#scan-btn', place: 'bottom',
      title: 'The gate goes first',
      body: 'Before a single packet, the gate checks: private, in scope, registered, ' +
            'authorized, not denylisted. Anything else is <b>refused and logged</b>.',
      hint: 'The tour will not run this scan.'
    },
    {
      page: '/findings', target: '.pw-filterbar', place: 'bottom',
      title: '5 · Findings',
      body: 'Anything open that is not approved becomes a finding, rated <b>High, Medium ' +
            'or Low</b> with a plain-language reason.',
      hint: 'Filter by severity, status or device.'
    },
    {
      page: '/findings', target: '.pw-table', place: 'top',
      title: 'Triage it',
      body: 'Acknowledge a finding (seen, still open) or close it with a note. Approving ' +
            'a port is <b>Administrator-only</b> and also closes the finding.',
      hint: 'Spotlight on the findings table.'
    },
    {
      page: '/help', target: null, place: 'center',
      title: 'That is the whole loop',
      body: 'Discover &rarr; register &rarr; approve &rarr; scan &rarr; triage. A saved ' +
            'scan repeats on its interval, and the next run shows what changed.',
      hint: 'Press Finish to leave the tour.'
    }
  ];

  var reduce = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  var root = null, dim = null, block = null, spot = null, cursor = null, tip = null;
  var titleEl, bodyEl, hintEl, dotsEl, prevBtn, nextBtn, skipBtn;
  var index = -1;

  function pageKey(path) {
    if (!path) return '/';
    path = path.replace(/\/+$/, '') || '/';
    if (path === '/help' || path === '/guide' || path === '/glossary') return '/help';
    return path;
  }

  function savedStep() {
    try {
      var v = sessionStorage.getItem(STEP_KEY);
      return v === null ? null : parseInt(v, 10);
    } catch (e) { return null; }
  }
  function saveStep(i) {
    try { sessionStorage.setItem(STEP_KEY, String(i)); } catch (e) {}
  }
  function clearStep() {
    try {
      sessionStorage.removeItem(STEP_KEY);
      sessionStorage.removeItem(NAV_KEY);
    } catch (e) {}
  }

  function cursorSvg() {
    return '<svg viewBox="0 0 24 24" aria-hidden="true">' +
      '<path d="M5 3l14 8-6 1.6L10.4 19 5 3z" fill="#0b2b3d" stroke="#fff" ' +
      'stroke-width="1.3" stroke-linejoin="round"/></svg>';
  }

  function build() {
    if (root) return;

    root = document.createElement('div');
    root.className = 'pwt-root';

    dim = document.createElement('div');
    dim.className = 'pwt-dim';

    block = document.createElement('div');
    block.className = 'pwt-block';

    spot = document.createElement('div');
    spot.className = 'pwt-spot';

    cursor = document.createElement('div');
    cursor.className = 'pwt-cursor';
    cursor.innerHTML = cursorSvg();

    tip = document.createElement('div');
    tip.className = 'pwt-tip';
    tip.setAttribute('role', 'dialog');
    tip.setAttribute('aria-modal', 'true');
    tip.setAttribute('aria-live', 'polite');
    tip.tabIndex = -1;
    tip.innerHTML =
      '<div class="pwt-kicker">Guided tour</div>' +
      '<h2 class="pwt-title"></h2>' +
      '<p class="pwt-body"></p>' +
      '<p class="pwt-hint"></p>' +
      '<div class="pwt-foot">' +
        '<span class="pwt-dots" aria-hidden="true"></span>' +
        '<button type="button" class="pwt-btn" data-pwt="prev">Back</button>' +
        '<button type="button" class="pwt-btn primary" data-pwt="next">Next</button>' +
      '</div>' +
      '<button type="button" class="pwt-skip" data-pwt="skip">Exit tour</button>';

    root.appendChild(dim);
    root.appendChild(block);
    root.appendChild(spot);
    root.appendChild(cursor);
    root.appendChild(tip);
    document.body.appendChild(root);

    titleEl = tip.querySelector('.pwt-title');
    bodyEl = tip.querySelector('.pwt-body');
    hintEl = tip.querySelector('.pwt-hint');
    dotsEl = tip.querySelector('.pwt-dots');
    prevBtn = tip.querySelector('[data-pwt="prev"]');
    nextBtn = tip.querySelector('[data-pwt="next"]');
    skipBtn = tip.querySelector('[data-pwt="skip"]');

    prevBtn.addEventListener('click', function () { go(index - 1); });
    nextBtn.addEventListener('click', function () { go(index + 1); });
    skipBtn.addEventListener('click', finish);

    // The page is frozen during the tour: a click on the dim area just pulses
    // the cursor, so nothing underneath can be pressed by accident.
    block.addEventListener('click', pulseCursor);

    window.addEventListener('resize', reposition, { passive: true });
    window.addEventListener('scroll', reposition, { passive: true });
    document.addEventListener('keydown', onKey);
  }

  function onKey(e) {
    if (!root) return;
    if (e.key === 'Escape') { e.preventDefault(); finish(); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); go(index + 1); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); go(index - 1); }
    else if (e.key === 'Enter') {
      // Let a focused Back / Next / Exit button handle Enter itself.
      var ae = document.activeElement;
      if (ae === prevBtn || ae === nextBtn || ae === skipBtn) return;
      e.preventDefault();
      go(index + 1);
    }
  }

  function destroy() {
    if (root && root.parentNode) root.parentNode.removeChild(root);
    root = null; dim = null; block = null; spot = null; cursor = null; tip = null;
    window.removeEventListener('resize', reposition);
    window.removeEventListener('scroll', reposition);
    document.removeEventListener('keydown', onKey);
    index = -1;
  }

  function finish() {
    clearStep();
    destroy();
    if (pageKey(location.pathname) !== '/help') location.href = '/help';
  }

  function go(i) {
    if (i < 0) i = 0;
    if (i >= STEPS.length) { finish(); return; }
    index = i;
    saveStep(i);
    var step = STEPS[i];
    if (pageKey(location.pathname) !== step.page) {
      try { sessionStorage.setItem(NAV_KEY, '1'); } catch (e) {}
      location.href = step.page;
      return;
    }
    if (!root) build();
    render();
  }

  function render() {
    var step = STEPS[index];
    titleEl.textContent = step.title;
    bodyEl.innerHTML = step.body;
    if (step.hint) { hintEl.textContent = step.hint; hintEl.style.display = ''; }
    else { hintEl.style.display = 'none'; }

    var dots = '';
    for (var i = 0; i < STEPS.length; i++) {
      dots += '<i class="' + (i === index ? 'on' : '') + '"></i>';
    }
    dotsEl.innerHTML = dots;
    nextBtn.textContent = index === STEPS.length - 1 ? 'Finish' : 'Next';
    prevBtn.disabled = index === 0;

    // Move focus onto the dialog so keyboard and screen-reader users land on
    // the instructions; preventScroll keeps the spotlight scroll intact.
    try { tip.focus({ preventScroll: true }); } catch (e) { tip.focus(); }

    tip.classList.remove('is-center');
    tip.style.visibility = 'hidden';
    spot.style.display = 'none';
    cursor.style.display = 'none';

    var el = step.target ? document.querySelector(step.target) : null;
    if (!el) { centreTip(); return; }

    dim.style.display = 'none';
    try {
      el.scrollIntoView({ block: 'center', inline: 'nearest',
        behavior: reduce ? 'auto' : 'smooth' });
    } catch (e) {
      el.scrollIntoView();
    }

    // Position once the smooth scroll has settled, and once more in case the
    // page rendered its table after this step began.
    if (reduce) reposition();
    else {
      window.setTimeout(reposition, 280);
      window.setTimeout(reposition, 650);
    }
  }

  function centreTip() {
    dim.style.display = 'block';
    spot.style.display = 'none';
    cursor.style.display = 'none';
    tip.classList.add('is-center');
    tip.style.left = '50%';
    tip.style.top = '50%';
    tip.style.visibility = 'visible';
  }

  function reposition() {
    if (!root) return;
    var step = STEPS[index];
    if (!step) return;
    if (!step.target) { centreTip(); return; }

    var el = document.querySelector(step.target);
    if (!el) { centreTip(); return; }

    var r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) { centreTip(); return; }

    var pad = 6;
    spot.style.display = 'block';
    spot.style.left = (r.left - pad) + 'px';
    spot.style.top = (r.top - pad) + 'px';
    spot.style.width = (r.width + pad * 2) + 'px';
    spot.style.height = (r.height + pad * 2) + 'px';

    cursor.style.display = '';
    moveCursor(r.left + r.width / 2, r.top + r.height / 2);
    placeTip(r);
    tip.style.visibility = 'visible';
  }

  function moveCursor(x, y) {
    cursor.style.left = (x - 3) + 'px';
    cursor.style.top = (y - 2) + 'px';
    if (reduce) return;
    cursor.classList.remove('is-click');
    void cursor.offsetWidth;
    cursor.classList.add('is-click');
    ripple(x, y);
  }

  function ripple(x, y) {
    var r = document.createElement('span');
    r.className = 'pwt-ripple';
    r.style.left = x + 'px';
    r.style.top = y + 'px';
    root.appendChild(r);
    window.setTimeout(function () {
      if (r.parentNode) r.parentNode.removeChild(r);
    }, 700);
  }

  function pulseCursor() {
    if (!cursor) return;
    cursor.classList.remove('is-click');
    void cursor.offsetWidth;
    cursor.classList.add('is-click');
  }

  function placeTip(r) {
    var tw = tip.offsetWidth, th = tip.offsetHeight;
    var gap = 16, m = 12;
    var vw = window.innerWidth, vh = window.innerHeight;
    var place = STEPS[index].place || 'bottom';
    var x, y;

    if (place === 'right' && r.right + gap + tw < vw - m) {
      x = r.right + gap;
      y = r.top + r.height / 2 - th / 2;
    } else if (place === 'left' && r.left - gap - tw > m) {
      x = r.left - gap - tw;
      y = r.top + r.height / 2 - th / 2;
    } else if (place === 'top' && r.top - gap - th > m) {
      x = r.left + r.width / 2 - tw / 2;
      y = r.top - gap - th;
    } else if (r.bottom + gap + th < vh - m) {
      x = r.left + r.width / 2 - tw / 2;
      y = r.bottom + gap;
    } else if (r.top - gap - th > m) {
      x = r.left + r.width / 2 - tw / 2;
      y = r.top - gap - th;
    } else {
      x = r.left + r.width / 2 - tw / 2;
      y = Math.max(m, r.bottom + gap);
    }

    x = Math.max(m, Math.min(x, vw - tw - m));
    y = Math.max(m, Math.min(y, vh - th - m));
    tip.style.left = x + 'px';
    tip.style.top = y + 'px';
  }

  function boot() {
    var start = document.querySelector('[data-tour-start]');
    if (start) {
      start.addEventListener('click', function (e) {
        e.preventDefault();
        go(0);
      });
    }

    var navigated = false;
    try {
      navigated = sessionStorage.getItem(NAV_KEY) === '1';
      sessionStorage.removeItem(NAV_KEY);
    } catch (e) {}

    var saved = savedStep();
    if (saved === null || isNaN(saved)) return;
    if (saved < 0 || saved >= STEPS.length) { clearStep(); return; }

    if (pageKey(location.pathname) === STEPS[saved].page) {
      index = saved;
      build();
      render();
    } else if (navigated) {
      location.href = STEPS[saved].page;
    } else {
      // The user went somewhere else on their own; do not hijack the session.
      clearStep();
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();