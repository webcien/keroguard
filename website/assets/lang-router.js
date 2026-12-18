/**
 * KeroGuard Client-Side Language Auto-Detection & Persistence (`lang-router.js`)
 *
 * Works seamlessly alongside Apache `.htaccess` Accept-Language auto-serving
 * and also powers static hosts (GitHub Pages / Cloudflare Pages / local preview).
 *
 * Rules:
 * - English (`/`) is canonical (`x-default`).
 * - Spanish (`/es/`) is auto-served when the visitor's device language prefers `es*`
 *   AND no explicit user override (`?lang=en|es`, cookie `kg_lang`, or localStorage) exists.
 * - Never fights manual selection via the EN | ES switcher.
 */
(function () {
  var COOKIE_KEY = 'kg_lang';
  var STORAGE_KEY = 'kg_lang';
  var docLang = (document.documentElement.getAttribute('lang') || 'en').toLowerCase().slice(0, 2);

  function setPreference(lang) {
    try {
      localStorage.setItem(STORAGE_KEY, lang);
    } catch (_) {}
    document.cookie = COOKIE_KEY + '=' + lang + '; path=/; max-age=31536000; SameSite=Lax';
  }

  function getCookie(name) {
    var m = document.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
    return m ? decodeURIComponent(m[1]) : null;
  }

  function getSavedPreference() {
    try {
      var ls = localStorage.getItem(STORAGE_KEY);
      if (ls === 'en' || ls === 'es') return ls;
    } catch (_) {}
    var ck = getCookie(COOKIE_KEY);
    return ck === 'en' || ck === 'es' ? ck : null;
  }

  function prefersSpanish() {
    var list = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : [navigator.language || 'en'];
    for (var i = 0; i < list.length; i++) {
      var code = String(list[i] || '').toLowerCase();
      if (code.startsWith('es')) return true;
      if (code.startsWith('en')) return false;
    }
    return false;
  }

  // Expose helper for manual EN | ES switcher links
  window.KeroGuardLang = {
    select: function (lang) {
      if (lang === 'en' || lang === 'es') {
        setPreference(lang);
      }
    }
  };

  // Query param override (?lang=en or ?lang=es)
  var params = new URLSearchParams(window.location.search);
  var queryLang = (params.get('lang') || '').toLowerCase();
  if (queryLang === 'en' || queryLang === 'es') {
    setPreference(queryLang);
    if (queryLang !== docLang) {
      window.location.replace(queryLang === 'es' ? './es/' : '../');
    }
    return;
  }

  // Only auto-redirect from canonical `/` when visitor has no saved preference
  var saved = getSavedPreference();
  if (saved) {
    return;
  }

  // Avoid redirecting search crawlers
  if (/bot|crawl|spider|slurp|google|bing|duckduck/i.test(navigator.userAgent || '')) {
    return;
  }

  if (docLang === 'en' && prefersSpanish()) {
    var path = window.location.pathname;
    if (!/\/es(\/|$)/i.test(path)) {
      var base = path.endsWith('/index.html') ? path.slice(0, -10) : (path.endsWith('/') ? path : path + '/');
      window.location.replace(base + 'es/' + window.location.hash);
    }
  }
})();
