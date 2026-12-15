/*
 * larry_ua — плагін джерел перегляду для Lampa, v0.4.13
 * Збірка: uas.crypto.js + uaserials.source.js + uaflix.source.js + zetvideo.extractor.js + ashdi.extractor.js + larry_ui.js (інтерфейс, реєстр джерел).
 * Джерела: UAserials, UAflix (плеєри: ZetVideo, Ashdi, Tortuga).
 * Підключення: Налаштування -> Розширення -> додати плагін за URL цього файлу (це єдиний файл, який потрібен Lampa).
 *   URL має віддавати файл як JavaScript (GitHub Pages, jsDelivr, локальний сервер) — див. tech.md.
 *   Проксі (лише якщо потрібен): …/larry_ua.plugin.js?proxy=https://<проєкт>.vercel.app&key=<ТОКЕН>
 * Документація: tech.md
 */

/* uas.crypto.js — SHA-512 / PBKDF2 / AES-256-CBC на чистому JS (запасний шлях без crypto.subtle) */
(function (root) {
  'use strict';
var K = [
    0x428a2f98|0, 0xd728ae22|0, 0x71374491|0, 0x23ef65cd|0, 0xb5c0fbcf|0, 0xec4d3b2f|0, 0xe9b5dba5|0, 0x8189dbbc|0,
    0x3956c25b|0, 0xf348b538|0, 0x59f111f1|0, 0xb605d019|0, 0x923f82a4|0, 0xaf194f9b|0, 0xab1c5ed5|0, 0xda6d8118|0,
    0xd807aa98|0, 0xa3030242|0, 0x12835b01|0, 0x45706fbe|0, 0x243185be|0, 0x4ee4b28c|0, 0x550c7dc3|0, 0xd5ffb4e2|0,
    0x72be5d74|0, 0xf27b896f|0, 0x80deb1fe|0, 0x3b1696b1|0, 0x9bdc06a7|0, 0x25c71235|0, 0xc19bf174|0, 0xcf692694|0,
    0xe49b69c1|0, 0x9ef14ad2|0, 0xefbe4786|0, 0x384f25e3|0, 0x0fc19dc6|0, 0x8b8cd5b5|0, 0x240ca1cc|0, 0x77ac9c65|0,
    0x2de92c6f|0, 0x592b0275|0, 0x4a7484aa|0, 0x6ea6e483|0, 0x5cb0a9dc|0, 0xbd41fbd4|0, 0x76f988da|0, 0x831153b5|0,
    0x983e5152|0, 0xee66dfab|0, 0xa831c66d|0, 0x2db43210|0, 0xb00327c8|0, 0x98fb213f|0, 0xbf597fc7|0, 0xbeef0ee4|0,
    0xc6e00bf3|0, 0x3da88fc2|0, 0xd5a79147|0, 0x930aa725|0, 0x06ca6351|0, 0xe003826f|0, 0x14292967|0, 0x0a0e6e70|0,
    0x27b70a85|0, 0x46d22ffc|0, 0x2e1b2138|0, 0x5c26c926|0, 0x4d2c6dfc|0, 0x5ac42aed|0, 0x53380d13|0, 0x9d95b3df|0,
    0x650a7354|0, 0x8baf63de|0, 0x766a0abb|0, 0x3c77b2a8|0, 0x81c2c92e|0, 0x47edaee6|0, 0x92722c85|0, 0x1482353b|0,
    0xa2bfe8a1|0, 0x4cf10364|0, 0xa81a664b|0, 0xbc423001|0, 0xc24b8b70|0, 0xd0f89791|0, 0xc76c51a3|0, 0x0654be30|0,
    0xd192e819|0, 0xd6ef5218|0, 0xd6990624|0, 0x5565a910|0, 0xf40e3585|0, 0x5771202a|0, 0x106aa070|0, 0x32bbd1b8|0,
    0x19a4c116|0, 0xb8d2d0c8|0, 0x1e376c08|0, 0x5141ab53|0, 0x2748774c|0, 0xdf8eeb99|0, 0x34b0bcb5|0, 0xe19b48a8|0,
    0x391c0cb3|0, 0xc5c95a63|0, 0x4ed8aa4a|0, 0xe3418acb|0, 0x5b9cca4f|0, 0x7763e373|0, 0x682e6ff3|0, 0xd6b2b8a3|0,
    0x748f82ee|0, 0x5defb2fc|0, 0x78a5636f|0, 0x43172f60|0, 0x84c87814|0, 0xa1f0ab72|0, 0x8cc70208|0, 0x1a6439ec|0,
    0x90befffa|0, 0x23631e28|0, 0xa4506ceb|0, 0xde82bde9|0, 0xbef9a3f7|0, 0xb2c67915|0, 0xc67178f2|0, 0xe372532b|0,
    0xca273ece|0, 0xea26619c|0, 0xd186b8c7|0, 0x21c0c207|0, 0xeada7dd6|0, 0xcde0eb1e|0, 0xf57d4f7f|0, 0xee6ed178|0,
    0x06f067aa|0, 0x72176fba|0, 0x0a637dc5|0, 0xa2c898a6|0, 0x113f9804|0, 0xbef90dae|0, 0x1b710b35|0, 0x131c471b|0,
    0x28db77f5|0, 0x23047d84|0, 0x32caab7b|0, 0x40c72493|0, 0x3c9ebe0a|0, 0x15c9bebc|0, 0x431d67c4|0, 0x9c100d4c|0,
    0x4cc5d4be|0, 0xcb3e42b6|0, 0x597f299c|0, 0xfc657e2a|0, 0x5fcb6fab|0, 0x3ad6faec|0, 0x6c44198c|0, 0x4a475817|0
];
var H0 = [
    0x6a09e667|0, 0xf3bcc908|0, 0xbb67ae85|0, 0x84caa73b|0, 0x3c6ef372|0, 0xfe94f82b|0, 0xa54ff53a|0, 0x5f1d36f1|0,
    0x510e527f|0, 0xade682d1|0, 0x9b05688c|0, 0x2b3e6c1f|0, 0x1f83d9ab|0, 0xfb41bd6b|0, 0x5be0cd19|0, 0x137e2179|0
];

  /* ---- SHA-512 (64-біт слова як пари 32-біт: [hi, lo]) ---- */
  function compress(st, w) {
    var W = new Int32Array(160), i, lo;
    for (i = 0; i < 32; i++) W[i] = w[i];
    for (i = 16; i < 80; i++) {
      var xh = W[2 * (i - 15)], xl = W[2 * (i - 15) + 1];
      var s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      var s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      var yh = W[2 * (i - 2)], yl = W[2 * (i - 2) + 1];
      var s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
      var s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
      lo = (W[2 * (i - 16) + 1] >>> 0) + (s0l >>> 0) + (W[2 * (i - 7) + 1] >>> 0) + (s1l >>> 0);
      W[2 * i] = (W[2 * (i - 16)] + s0h + W[2 * (i - 7)] + s1h + ((lo / 4294967296) | 0)) | 0;
      W[2 * i + 1] = lo | 0;
    }
    var ah = st[0], al = st[1], bh = st[2], bl = st[3], ch = st[4], cl = st[5], dh = st[6], dl = st[7],
      eh = st[8], el = st[9], fh = st[10], fl = st[11], gh = st[12], gl = st[13], hh = st[14], hl = st[15];
    for (i = 0; i < 80; i++) {
      var S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      var S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      var chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
      lo = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K[2 * i + 1] >>> 0) + (W[2 * i + 1] >>> 0);
      var t1h = (hh + S1h + chh + K[2 * i] + W[2 * i] + ((lo / 4294967296) | 0)) | 0, t1l = lo | 0;
      var S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      var S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      var mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
      lo = (S0l >>> 0) + (mjl >>> 0);
      var t2h = (S0h + mjh + ((lo / 4294967296) | 0)) | 0, t2l = lo | 0;
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      lo = (dl >>> 0) + (t1l >>> 0); eh = (dh + t1h + ((lo / 4294967296) | 0)) | 0; el = lo | 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      lo = (t1l >>> 0) + (t2l >>> 0); ah = (t1h + t2h + ((lo / 4294967296) | 0)) | 0; al = lo | 0;
    }
    var v = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
    for (i = 0; i < 16; i += 2) {
      lo = (st[i + 1] >>> 0) + (v[i + 1] >>> 0);
      st[i] = (st[i] + v[i] + ((lo / 4294967296) | 0)) | 0;
      st[i + 1] = lo | 0;
    }
  }
  function words(b, off) {
    var w = new Int32Array(32);
    for (var j = 0; j < 32; j++) {
      var p = off + 4 * j;
      w[j] = (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3];
    }
    return w;
  }
  // дописує повідомлення в стан; prefixLen — скільки байтів уже оброблено до цього (для HMAC)
  function absorb(st, bytes, prefixLen) {
    var n = bytes.length, off = 0;
    for (; off + 128 <= n; off += 128) compress(st, words(bytes, off));
    var tail = new Uint8Array(256), t = n - off, i;
    for (i = 0; i < t; i++) tail[i] = bytes[off + i];
    tail[t] = 0x80;
    var total = t < 112 ? 128 : 256, bits = (prefixLen + n) * 8;
    var bh = Math.floor(bits / 4294967296), bl = bits >>> 0; // довжина в бітах: 64 молодших біти з 128
    tail[total - 8] = bh >>> 24 & 255; tail[total - 7] = bh >>> 16 & 255; tail[total - 6] = bh >>> 8 & 255; tail[total - 5] = bh & 255;
    tail[total - 4] = bl >>> 24 & 255; tail[total - 3] = bl >>> 16 & 255; tail[total - 2] = bl >>> 8 & 255; tail[total - 1] = bl & 255;
    compress(st, words(tail, 0));
    if (total === 256) compress(st, words(tail, 128));
  }
  function digest(st) {
    var o = new Uint8Array(64);
    for (var i = 0; i < 16; i++) {
      o[4 * i] = st[i] >>> 24 & 255; o[4 * i + 1] = st[i] >>> 16 & 255; o[4 * i + 2] = st[i] >>> 8 & 255; o[4 * i + 3] = st[i] & 255;
    }
    return o;
  }
  function newState() { return new Int32Array(H0); }
  function sha512(bytes) { var st = newState(); absorb(st, bytes, 0); return digest(st); }

  /* ---- HMAC-SHA512 / PBKDF2 (із попередньо обчисленими станами ipad/opad) ---- */
  function hmacInit(key) {
    if (key.length > 128) key = sha512(key);
    var ip = new Uint8Array(128), op = new Uint8Array(128), i;
    for (i = 0; i < 128; i++) { var k = i < key.length ? key[i] : 0; ip[i] = k ^ 0x36; op[i] = k ^ 0x5c; }
    var is = newState(), os = newState();
    compress(is, words(ip, 0)); compress(os, words(op, 0));
    return { is: is, os: os };
  }
  function hmac(h, msg) {
    var inner = new Int32Array(h.is); absorb(inner, msg, 128);
    var outer = new Int32Array(h.os); absorb(outer, digest(inner), 128);
    return digest(outer);
  }
  function pbkdf2(pass, salt, iterations, dkLen) {
    var h = hmacInit(pass), s = new Uint8Array(salt.length + 4), i, j;
    s.set(salt); s[salt.length + 3] = 1;
    var u = hmac(h, s), t = new Uint8Array(u);
    for (i = 1; i < iterations; i++) {
      u = hmac(h, u);
      for (j = 0; j < 64; j++) t[j] ^= u[j];
    }
    return t.subarray(0, dkLen);
  }

  /* ---- AES (розшифровка, CBC) ---- */
  var SBOX = new Uint8Array(256), INV = new Uint8Array(256), M9 = new Uint8Array(256), M11 = new Uint8Array(256),
    M13 = new Uint8Array(256), M14 = new Uint8Array(256);
  (function () {
    var p = 1, q = 1, x, i;
    function rotl(v, s) { return ((v << s) | (v >> (8 - s))) & 255; }
    do {
      p = (p ^ (p << 1) ^ ((p & 0x80) ? 0x11b : 0)) & 255;
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255;
      if (q & 0x80) q ^= 0x09;
      x = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4);
      SBOX[p] = (x ^ 0x63) & 255; INV[SBOX[p]] = p;
    } while (p !== 1);
    SBOX[0] = 0x63; INV[0x63] = 0;
    function mul(a, b) {
      var r = 0;
      while (b) { if (b & 1) r ^= a; a = ((a << 1) ^ ((a & 0x80) ? 0x11b : 0)) & 255; b >>= 1; }
      return r;
    }
    for (i = 0; i < 256; i++) { M9[i] = mul(i, 9); M11[i] = mul(i, 11); M13[i] = mul(i, 13); M14[i] = mul(i, 14); }
  })();

  function expandKey(key) { // AES-256: 15 раундових ключів по 16 байт
    var w = new Uint8Array(240), i, r = 1, t = new Uint8Array(4), k;
    w.set(key);
    for (i = 8; i < 60; i++) {
      for (k = 0; k < 4; k++) t[k] = w[4 * (i - 1) + k];
      if (i % 8 === 0) {
        var a = t[0]; t[0] = SBOX[t[1]] ^ r; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[a];
        r = ((r << 1) ^ ((r & 0x80) ? 0x11b : 0)) & 255;
      } else if (i % 8 === 4) {
        for (k = 0; k < 4; k++) t[k] = SBOX[t[k]];
      }
      for (k = 0; k < 4; k++) w[4 * i + k] = w[4 * (i - 8) + k] ^ t[k];
    }
    return w;
  }
  function decryptBlock(rk, inp, out) {
    var s = new Uint8Array(16), n = new Uint8Array(16), r, i, c;
    for (i = 0; i < 16; i++) s[i] = inp[i] ^ rk[224 + i];
    for (r = 13; r >= 0; r--) {
      for (c = 0; c < 4; c++) for (i = 0; i < 4; i++) n[4 * ((c + i) % 4) + i] = s[4 * c + i]; // InvShiftRows
      for (i = 0; i < 16; i++) s[i] = INV[n[i]] ^ rk[16 * r + i];                               // InvSubBytes + AddRoundKey
      if (r > 0) {
        for (c = 0; c < 4; c++) {                                                                 // InvMixColumns
          var a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          s[4 * c] = M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3];
          s[4 * c + 1] = M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3];
          s[4 * c + 2] = M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3];
          s[4 * c + 3] = M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3];
        }
      }
    }
    for (i = 0; i < 16; i++) out[i] = s[i];
  }
  function aesCbcDecrypt(key, iv, ct) {
    if (ct.length % 16) throw new Error('BAD_LENGTH');
    var rk = expandKey(key), out = new Uint8Array(ct.length), blk = new Uint8Array(16), prev = iv, i, j;
    for (i = 0; i < ct.length; i += 16) {
      decryptBlock(rk, ct.subarray(i, i + 16), blk);
      for (j = 0; j < 16; j++) out[i + j] = blk[j] ^ prev[j];
      prev = ct.subarray(i, i + 16);
    }
    var pad = out[out.length - 1];
    if (pad < 1 || pad > 16) throw new Error('BAD_PADDING');
    return out.subarray(0, out.length - pad);
  }

  /* ---- обгортка під формат {ciphertext(b64), iv(hex), salt(hex)} ---- */
  function hex(h) { var a = new Uint8Array(h.length / 2); for (var i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; }
  function b64(s) { var r = atob(s), a = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) a[i] = r.charCodeAt(i); return a; }
  function ascii(s) { var a = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i) & 255; return a; }
  function decryptTag(pass, d) {
    var key = pbkdf2(ascii(pass), hex(d.salt), 999, 32);
    return aesCbcDecrypt(key, hex(d.iv), b64(d.ciphertext));
  }

  root.UASCrypto = { sha512: sha512, pbkdf2: pbkdf2, aesCbcDecrypt: aesCbcDecrypt, decryptTag: decryptTag };
})(typeof window !== 'undefined' ? window : globalThis);

/*
 * uaserials.source.js — джерело UASerials для Lampa-плагіну.
 * Лише чисті функції: приймають HTML-рядки, повертають дані. Мережі та DOM немає,
 * тому модуль однаково працює в Lampa (window.UASerials) і в Node (для тестів).
 *
 * Ланцюжок:
 *   searchUrl -> parseSearch -> [картка] -> (завантажити сторінку) -> getTabs
 *   -> [url Tortuga] -> (завантажити сторінку Tortuga) -> resolveTortuga -> потоки
 */
(function (root) {
  'use strict';

  var DEFAULT_HOST = 'https://uaserials.com';
  var DEFAULT_PASS = '297796CCB81D255125'; // фраза `dd` зі скрипта сайту (05d19326.min.js); може змінитись при оновленні
  var PASS = DEFAULT_PASS;
  var TORTUGA_REFERER = 'https://uaserials.com/'; // CDN Tortuga очікує цей Referer/Origin
  function setPass(p) { PASS = p ? String(p).trim() : DEFAULT_PASS; }
  function isTortuga(u) { return /^https?:\/\/([\w.-]+\.)?tortuga\.(tw|wtf)\//i.test(u || ''); }

  /* ---------- допоміжне ---------- */
  function decodeEntities(s) {
    return s.replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  }
  function stripTags(s) {
    return decodeEntities(String(s || '').replace(/<[^>]*>/g, '')).replace(/\s+/g, ' ').trim();
  }
  function abs(host, u) {
    if (!u) return '';
    if (/^https?:/i.test(u)) return u;
    return host.replace(/\/+$/, '') + (u.charAt(0) === '/' ? '' : '/') + u;
  }
  function pick(html, cls) {
    var m = new RegExp('class="' + cls + '"[^>]*>([\\s\\S]*?)</span>').exec(html);
    return m ? stripTags(m[1]) : '';
  }

  /* ---------- пошук ---------- */
  function searchUrl(query, host) {
    return (host || DEFAULT_HOST) + '/index.php?do=search&subaction=search&story=' + encodeURIComponent(query);
  }

  function parseSearch(html, host) {
    host = host || DEFAULT_HOST;
    var out = [], re = /<a class="uas-card"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g, m;
    while ((m = re.exec(html))) {
      var body = m[2];
      out.push({
        id: (/data-uas-id="(\d+)"/.exec(m[0]) || /\/(\d+)-/.exec(m[1]) || [])[1] || '',
        url: abs(host, m[1]),
        title: pick(body, 'uas-card__title'),
        orig: pick(body, 'uas-card__orig'),
        year: parseInt(pick(body, 'uas-card__year'), 10) || 0,
        rating: parseFloat(pick(body, 'uas-card__rating')) || 0,
        poster: abs(host, (/data-src="([^"]+)"/.exec(body) || [])[1])
      });
    }
    return out;
  }

  /* ---------- сторінка фільму/серіалу ---------- */
  function parsePage(html) {
    var tag = /data-tag1='([^']*)'/.exec(html);
    return {
      title: stripTags((/<span class="oname_ua">([\s\S]*?)<\/span>/.exec(html) ||
        /property="og:title" content="([^"]*)"/.exec(html) || [])[1] || ''),
      year: parseInt((/Рік:<\/span>[\s\S]*?>(\d{4})</.exec(html) || [])[1], 10) || 0,
      imdb: (/imdb\.com\/title\/(tt\d+)/.exec(html) || [])[1] || '',
      tag1: tag ? tag[1] : null
    };
  }

  /* ---------- шар 1: data-tag1 (PBKDF2-SHA512/999 + AES-256-CBC) ---------- */
  function hex2buf(h) {
    var a = new Uint8Array(h.length / 2);
    for (var i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
    return a;
  }
  function b64buf(b) {
    var s = atob(b), a = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
    return a;
  }
  function utf8(buf) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(buf);
    var s = '';
    for (var i = 0; i < buf.length; i++) s += String.fromCharCode(buf[i]);
    return decodeURIComponent(escape(s));
  }

  function decryptTag(json) {
    var d = typeof json === 'string' ? JSON.parse(json) : json;
    // запасний шлях: чистий JS (потрібен на http-сторінках, де crypto.subtle недоступний, і в старих WebView)
    function fallback() {
      return new Promise(function (resolve, reject) {
        if (!root.UASCrypto) return reject(new Error('NO_CRYPTO'));
        setTimeout(function () { // даємо UI «подихати» перед важким PBKDF2
          try { resolve(utf8(root.UASCrypto.decryptTag(PASS, d))); } catch (e) { reject(e); }
        }, 0);
      });
    }
    var subtle = root.crypto && root.crypto.subtle;
    if (!subtle) return fallback();
    return subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveBits'])
      .then(function (k) {
        return subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt: hex2buf(d.salt), iterations: 999 }, k, 256);
      })
      .then(function (bits) { return subtle.importKey('raw', bits, { name: 'AES-CBC' }, false, ['decrypt']); })
      .then(function (key) { return subtle.decrypt({ name: 'AES-CBC', iv: hex2buf(d.iv) }, key, b64buf(d.ciphertext)); })
      .then(function (buf) { return utf8(new Uint8Array(buf)); })
      .catch(fallback);
  }

  function parseTabs(txt) {
    var arr;
    try { arr = JSON.parse(txt); } catch (e) { arr = JSON.parse(txt.replace(/\\\\/g, '')); }
    var out = [];

    (Array.isArray(arr) ? arr : []).forEach(function (t) {
      if (/трейлер|trailer/i.test(t.tabName || '')) return;

      function add(name, url) {
        url = String(url || '').trim().replace('/usp/', '/vod/');
        if (url) out.push({ name: name || t.tabName || 'Плеєр', url: url });
      }

      add(t.tabName, t.url);
      (Array.isArray(t.episodes) ? t.episodes : []).forEach(function (episode) {
        if (episode) add(episode.title || t.tabName, episode.url);
      });
    });

    var seen = {};
    return out.filter(function (tab) {
      if (seen[tab.url]) return false;
      seen[tab.url] = 1;
      return true;
    });
  }

   // Повертає [{name, url}], пропускає трейлери.
  // Підтримує data-tag1, data-tag2 тощо, одинарні та подвійні лапки.
  function getTabs(pageHtml) {
    var tags = [], re = /data-tag\d+\s*=\s*(["'])([\s\S]*?)\1/gi, m;

    function decodeAttr(s) {
      return String(s)
        .replace(/&quot;|&#34;|&#x22;/gi, '"')
        .replace(/&#39;|&#x27;/gi, "'")
        .replace(/&amp;/gi, '&');
    }

    while ((m = re.exec(pageHtml))) {
      var tag = decodeAttr(m[2]).trim();
      if (tag.charAt(0) === '{') tags.push(tag);
    }

    if (!tags.length) {
      return Promise.reject(new Error('NO_PLAYER'));
    }

    return Promise.all(tags.map(function (tag) {
      return decryptTag(tag).then(parseTabs);
    })).then(function (lists) {
      var out = [], seen = {};

      lists.forEach(function (list) {
        list.forEach(function (tab) {
          if (!seen[tab.url]) {
            seen[tab.url] = 1;
            out.push(tab);
          }
        });
      });

      return out;
    });
  }
  
  /* ---------- шар 2: поля TortugaCore ---------- */
  // значення з суфіксом «==»: base64, перший байт = ключ, XOR із (k + 7*j + 13) mod 256
  function tdec(s, force) {
    s = String(s || '').trim();
    if (!s || /^https?:\/\//i.test(s) || /^[\[{]/.test(s)) return s;
    if (!force && !/==$/.test(s)) return s;
    if (!/^[A-Za-z0-9+/_=-]+$/.test(s)) return s;

    // Актуальний Tortuga спочатку декодує повний Base64,
    // а якщо не вийшло — повторює без службового суфікса "==".
    var candidates = [s];
    if (/==$/.test(s)) candidates.push(s.slice(0, -2));

    for (var c = 0; c < candidates.length; c++) {
      var raw;
      try {
        raw = atob(candidates[c].replace(/-/g, '+').replace(/_/g, '/'));
      } catch (e) {
        continue;
      }
      if (!raw || raw.length < 2) continue;

      var k = raw.charCodeAt(0), o = '';
      for (var i = 1; i < raw.length; i++) {
        o += String.fromCharCode(raw.charCodeAt(i) ^ ((k + 7 * (i - 1) + 13) % 256));
      }

      try {
        var decoded = decodeURIComponent(escape(o));
        if (decoded) return decoded;
      } catch (e) {
        if (o) return o;
      }
    }

    return s;
  }

  // Підписані `/t/<token>/<hash>/…` CDN звіряє з IP і часом. Поле `fbu` мапить hash -> канонічний `/hls/…` (відкритий).
  var SIGNED_G = /https?:\/\/[^\/\s"'()]+\/t\/[A-Za-z0-9_-]+\/([A-Za-z0-9_-]+)\/[A-Za-z0-9._~%+-]+/g;
  var SIGNED = /\/t\/[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+\//;
  function parseFbu(raw) {
    var map = {};
    try {
      var o = JSON.parse(raw);
      Object.keys(o).forEach(function (h) { if (typeof o[h] === 'string' && /^https?:\/\//.test(o[h])) map[h] = o[h]; });
    } catch (e) {}
    return map;
  }
  function applyFbu(text, fbu) {
    return text ? String(text).replace(SIGNED_G, function (m, h) { return fbu[h] || m; }) : text;
  }


  function parseTortugaConfig(html) {
    html = String(html || '');

    function readField(name, minLength) {
      var re = new RegExp("\\b" + name + "\\s*:\\s*([\"'])([A-Za-z0-9+/=_-]{" + (minLength || 1) + ",})\\1", 'i');
      var m = re.exec(html);
      return m ? m[2] : '';
    }

    // Спершу шукаємо довге file-поле (формат серіалів /embed/),
    // потім — коротке (фільми /vod/), як у поточному екстракторі Tortuga.
    var rawFile = readField('file', 20) || readField('file', 1);
    if (!rawFile) return null;

    var rawFbu = readField('fbu', 1);
    var rawSubtitle = readField('subtitle', 1);
    var rawPoster = readField('poster', 1);
    var rawSt = readField('st', 1);

    return {
      file: tdec(rawFile, true),
      fbu: rawFbu ? tdec(rawFbu, true) : '',
      subtitle: rawSubtitle ? tdec(rawSubtitle, true) : '',
      poster: rawPoster ? tdec(rawPoster, true) : '',
      st: rawSt ? tdec(rawSt, true) : ''
    };
  }

  // "[Українські]https://…vtt,[English]https://…" -> [{label,url}]
  function parseSubs(str) {
    var out = [];
    String(str || '').split(',').forEach(function (x) {
      var q = /^\s*\[([^\]]*)\](.+?)\s*$/.exec(x);
      if (q) out.push({ label: q[1], url: q[2] });
    });
    return out;
  }

  // "{Озвучка}URL(subtitle:[Мова]URL),{Інша}URL" або просто "URL"
  function parseStreams(file) {
    if (!file) return [];
    return String(file).split(/,(?=\{)/).map(function (part) {
      var v = /^\{([^}]*)\}/.exec(part), rest = v ? part.slice(v[0].length) : part, subs = [];
      var sm = /\(subtitle:([\s\S]*)\)\s*$/.exec(rest);
      if (sm) { rest = rest.slice(0, sm.index); subs = parseSubs(sm[1]); }
      return { voice: v ? v[1] : '', url: rest.trim(), subtitles: subs };
    }).filter(function (s) { return /^https?:/i.test(s.url); });
  }

  // фільм (/vod/) -> {type:'movie', streams}; серіал (/embed/) -> {type:'serial', seasons}
  function resolveTortuga(url, html) {
    var c = parseTortugaConfig(html);
    if (!c || !c.file) throw new Error('NO_TORTUGA_CONFIG');
    var fbu = parseFbu(c.fbu);
    c.file = applyFbu(c.file, fbu);
    c.subtitle = applyFbu(c.subtitle, fbu);
    var expires = parseInt((c.st || '').split('~')[2], 10) * 1000 || 0; // коли токени протухнуть
    var signed = false;
    function track(streams) { // чи лишились підписані (IP-прив'язані) посилання без відповідника в fbu
      streams.forEach(function (x) { if (SIGNED.test(x.url)) signed = true; });
      return streams;
    }
    if (/^\s*\[/.test(c.file)) {
      var serial = {
        type: 'serial', expires: expires,
        seasons: JSON.parse(c.file).map(function (s) {
          return {
            number: parseInt(s.season || s.number, 10) || 0, title: s.title,
            episodes: (s.folder || []).map(function (e) {
              return { number: parseInt(e.number, 10) || 0, title: e.title, streams: track(parseStreams(e.file)) };
            })
          };
        })
      };
      serial.signed = signed;
      return serial;
    }
    var subs = parseSubs(c.subtitle);
    var streams = track(parseStreams(c.file)).map(function (s) {
      if (!s.subtitles.length) s.subtitles = subs;
      return s;
    });
    return { type: 'movie', expires: expires, signed: signed, streams: streams };
  }

  var api = {
    DEFAULT_HOST: DEFAULT_HOST, TORTUGA_REFERER: TORTUGA_REFERER, setPass: setPass, isTortuga: isTortuga,
    searchUrl: searchUrl, parseSearch: parseSearch, parsePage: parsePage,
    decryptTag: decryptTag, getTabs: getTabs,
    tdec: tdec, parseTortugaConfig: parseTortugaConfig, parseStreams: parseStreams, resolveTortuga: resolveTortuga
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.UASerials = api;
})(typeof window !== 'undefined' ? window : globalThis);

/*
 * uaflix.source.js — джерело UAFlix (uafix.net): парсери HTML та оцінка збігу.
 * Лише чисті функції (рядок HTML → дані): без мережі й DOM, тож працює і в Lampa (window.UAFlix), і в Node (тести).
 *
 * Ланцюжок:
 *   searchUrl → parseSearch → scoreCard → [картка] → (сторінка) → parsePage
 *     фільм:  parsePage().iframes → плеєр CDN (ZetVideo/Ashdi) → потік
 *     серіал: parseEpisodes() → (сторінка серії) parseEpisodePage().iframe → плеєр CDN → потік
 */
(function (root) {
  'use strict';

  var DEFAULT_HOST = 'https://uafix.net';

  /* ---------- допоміжне ---------- */
  function decodeEntities(s) {
    return String(s || '').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  }
  function stripTags(s) { return decodeEntities(String(s || '').replace(/<[^>]*>/g, '')).replace(/\s+/g, ' ').trim(); }
  function abs(host, u) {
    if (!u) return '';
    if (/^https?:/i.test(u)) return u;
    if (u.indexOf('//') === 0) return 'https:' + u;
    return host.replace(/\/+$/, '') + (u.charAt(0) === '/' ? '' : '/') + u;
  }
  function norm(s) { return String(s || '').toLowerCase().replace(/[^a-zа-яіїєґ0-9]+/g, ''); }

  // за шляхом: /films/ — фільм, /serials/ — серіал; /cartoons/ та /anime/ можуть бути і тим, і тим
  function kindOf(url) {
    var m = /^https?:\/\/[^\/]+\/(films|serials|cartoons|anime)\//i.exec(url || '');
    return m ? ({ films: 'film', serials: 'serial', cartoons: 'cartoon', anime: 'anime' })[m[1].toLowerCase()] : 'other';
  }
  /* ---------- пошук ---------- */
  function searchUrl(query, host) {
    return (host || DEFAULT_HOST) + '/search.html?do=search&subaction=search&story=' + encodeURIComponent(query);
  }

  // «Укр / Оригінал / …» -> {title, orig, names[]}
  function parseSearch(html, host) {
    host = host || DEFAULT_HOST;
    var out = [], re = /<a class="sres-wrap[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g, m;
    while ((m = re.exec(html))) {
      var h2 = /<h2[^>]*>([\s\S]*?)<\/h2>/.exec(m[2]);
      var names = stripTags(h2 ? h2[1] : '').split(/\s+\/\s+/).map(function (x) { return x.trim(); }).filter(Boolean);
      var img = /<img[^>]*src="([^"]+)"/.exec(m[2]);
      out.push({
        url: abs(host, m[1]), kind: kindOf(abs(host, m[1])),
        title: names[0] || '', orig: names.slice(1).join(' / '), names: names,
        poster: img ? abs(host, img[1]) : '', year: 0 // року в картці видачі немає — уточнюється зі сторінки
      });
    }
    return out;
  }

  /* ---------- оцінка збігу ----------
   * Назви: точний збіг будь-якого сегмента +60, часткове +25. Тип: збігається +20, не збігається −30
   * (cartoons/anime — нейтрально). Рік (після завантаження сторінки): +40 / ±1 → +20. Поріг відбору — 45.
   */
  function movieTitles(movie) {
    return [movie.title, movie.name, movie.original_title, movie.original_name].filter(Boolean).map(norm);
  }
  function scoreCard(card, movie, isTv) {
    var t = movieTitles(movie), c = (card.names || []).map(norm).filter(Boolean), s = 0;
    var eq = c.some(function (x) { return t.indexOf(x) > -1; });
    var inc = c.some(function (x) { return t.some(function (y) { return y && (x.indexOf(y) > -1 || y.indexOf(x) > -1); }); });
    s += eq ? 60 : inc ? 25 : 0;
    if (card.kind === 'film' || card.kind === 'serial') s += (card.kind === 'serial') === !!isTv ? 20 : -30;
    if (card.year) s += yearBonus(card.year, movie);
    return s;
  }
  function yearBonus(year, movie) {
    var y = parseInt(String(movie.release_date || movie.first_air_date || '').slice(0, 4), 10);
    if (!y || !year) return 0;
    var d = Math.abs(y - year);
    return d === 0 ? 40 : d === 1 ? 20 : 0;
  }

  /* ---------- сторінка тайтла (фільм або серіал) ---------- */
  function parsePage(html, host) {
    host = host || DEFAULT_HOST;
    var h1 = /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(html);
    var name = /<span itemprop="name">([\s\S]*?)<\/span>/.exec(h1 ? h1[1] : '');
    var title = stripTags(name ? name[1] : (h1 ? h1[1] : '')).replace(/\s+дивитись онлайн.*$/i, '');
    // оригінальна назва: у фільмів — <meta itemprop="alternativeHeadline">, у серіалів — текст після «Ориг. назва:» (з віком «/ 16+»)
    var meta = /<meta itemprop="alternativeHeadline" content="([^"]*)"/.exec(html);
    var li = /<span>Ориг\. назва:<\/span>\s*([^<]*)/.exec(html);
    var orig = meta ? decodeEntities(meta[1]).trim() : li ? stripTags(li[1]).replace(/\s*\/\s*\d+\+\s*$/, '') : '';
    var year = /<span[^>]*class="year"[^>]*>\s*(\d{4})/.exec(html);
    var dur = /property="og:video:duration" content="(\d+)"/.exec(html);
    var mins = /\/\s*(\d+)\s*хв/.exec(stripTags((/<li class="vis">([\s\S]*?)<\/li>/.exec(html) || [])[1] || ''));
    // плеєри: усі iframe всередині блоків відео (YouTube-трейлер ігноруємо)
    var iframes = [], box = /<div class="tabs-b video-box"[^>]*>([\s\S]*?)<\/div>/g, bm;
    while ((bm = box.exec(html))) {
      var f = /<iframe[^>]*\ssrc=["']([^"']+)["']/.exec(bm[1]);
      if (f && !/youtube\.com|youtu\.be/i.test(f[1])) iframes.push(abs(host, f[1]));
    }
    return {
      title: title, orig: orig,
      year: year ? parseInt(year[1], 10) : 0,
      runtime: mins ? parseInt(mins[1], 10) : (dur ? Math.round(parseInt(dur[1], 10) / 60) : 0),
      iframes: iframes
    };
  }

  /* ---------- список серій (на сторінці серіалу) ---------- */
  // усі посилання /season-NN-episode-NN/ (серія 1 сезону 1 лежить окремо від карток — тому шукаємо на всій сторінці)
  function parseEpisodes(html, host) {
    host = host || DEFAULT_HOST;
    var map = {}, re = /href="((?:https?:\/\/[^\/"]+)?\/serials\/[^"\/]+\/season-(\d+)-episode-(\d+)\/)"/g, m;
    while ((m = re.exec(html))) {
      var key = parseInt(m[2], 10) + ':' + parseInt(m[3], 10);
      if (!map[key]) map[key] = { season: parseInt(m[2], 10), episode: parseInt(m[3], 10), url: abs(host, m[1]), title: '', premiere: '' };
    }
    // назви та мітки прем'єр беремо з карток
    html.split('<div class="video-item').slice(1).forEach(function (block) {
      var k = /season-(\d+)-episode-(\d+)\//.exec(block);
      if (!k) return;
      var e = map[parseInt(k[1], 10) + ':' + parseInt(k[2], 10)];
      if (!e) return;
      var rate = /<div class="vi-rate">([\s\S]*?)<\/div>/.exec(block), prem = /Прем.єра\.\s*(\d{2}\.\d{2}\.\d{4})/.exec(block);
      if (rate) e.title = stripTags(rate[1]);
      if (prem) e.premiere = prem[1];
    });
    return Object.keys(map).map(function (k) { return map[k]; }).sort(function (a, b) {
      return a.season - b.season || a.episode - b.episode;
    });
  }

  // посилання на сторінки сезонів: /serials/<slug>/sezon-N/
  function parseSeasonLinks(html, host) {
    host = host || DEFAULT_HOST;
    var seen = {}, out = [], re = /href="((?:https?:\/\/[^\/"]+)?\/serials\/[^"\/]+\/sezon-(\d+)\/)"/g, m;
    while ((m = re.exec(html))) {
      var n = parseInt(m[2], 10);
      if (!seen[n]) { seen[n] = 1; out.push({ number: n, url: abs(host, m[1]) }); }
    }
    return out.sort(function (a, b) { return a.number - b.number; });
  }

  // зливає кілька списків серій (головна сторінка + сторінки сезонів); порожні поля доповнюються з інших списків
  function mergeEpisodes(lists) {
    var map = {};
    lists.forEach(function (list) {
      (list || []).forEach(function (e) {
        var k = e.season + ':' + e.episode, cur = map[k];
        if (!cur) map[k] = { season: e.season, episode: e.episode, url: e.url, title: e.title || '', premiere: e.premiere || '' };
        else { if (!cur.title && e.title) cur.title = e.title; if (!cur.premiere && e.premiere) cur.premiere = e.premiere; }
      });
    });
    return Object.keys(map).map(function (k) { return map[k]; }).sort(function (a, b) { return a.season - b.season || a.episode - b.episode; });
  }

  /* ---------- сторінка серії ---------- */
  function parseEpisodePage(html, host) {
    host = host || DEFAULT_HOST;
    var page = parsePage(html, host);
    var se = /season-(\d+)-episode-(\d+)/.exec((/rel="canonical" href="([^"]+)"/.exec(html) || /property="og:video" content="([^"]+)"/.exec(html) || [])[1] || '');
    var prev = /<div class="pleft">\s*<a href="([^"]+)"/.exec(html), next = /<div class="pright">\s*<a href="([^"]+)"/.exec(html);
    return {
      season: se ? parseInt(se[1], 10) : 0, episode: se ? parseInt(se[2], 10) : 0,
      title: page.title, iframe: page.iframes[0] || '', iframes: page.iframes,
      prev: prev ? abs(host, prev[1]) : '', next: next ? abs(host, next[1]) : ''
    };
  }

  var api = {
    DEFAULT_HOST: DEFAULT_HOST, kindOf: kindOf, searchUrl: searchUrl, parseSearch: parseSearch,
    scoreCard: scoreCard, yearBonus: yearBonus, parsePage: parsePage,
    parseEpisodes: parseEpisodes, parseSeasonLinks: parseSeasonLinks, mergeEpisodes: mergeEpisodes, parseEpisodePage: parseEpisodePage
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.UAFlix = api;
})(typeof window !== 'undefined' ? window : globalThis);

/*
 * zetvideo.extractor.js — екстрактор плеєра ZetVideo (zetvideo.net).
 * Сторінка плеєра — Playerjs без шифрування:
 *   new Playerjs({ id:"…", file:"https:\/\/video.zetvideo.net\/vod\/…\/hls\/index.m3u8", poster:"…", subtitle:"[Українські]https:\/\/…vtt" })
 * Сторінку віддають лише з Referer сайту-власника (напр. https://uafix.net/): без нього — 404.
 *
 * `file` може бути: прямим URL; "{Озвучка}URL,{Інша}URL"; "[1080p]URL,[720p]URL"; JSON-списком озвучок [{title,file}];
 * JSON-деревом із папками [{title, folder:[…]}] (озвучка → сезон → серія і навпаки; маркери сезону/серії — у назвах).
 * Лише чисті функції (рядок HTML → дані); працює в Lampa (window.ZetVideo) і в Node (тести).
 * Це загальний Playerjs-екстрактор: extract(html, {normalizeUrl}) використовує й модуль Ashdi.
 */
(function (root) {
  'use strict';

  // адреси можуть бути без протоколу (//host/path) — доповнюємо до https:
  var URL_RE = /^(?:https?:)?\/\//i;
  function fixProto(u) { return String(u || '').indexOf('//') === 0 ? 'https:' + u : String(u || ''); }

  function isZetvideo(url) { return /^https?:\/\/([\w.-]+\.)?zetvideo\.net\//i.test(url || ''); }

  // розекранування рядкового літералу JS: \/  \"  \'  \\  \uXXXX
  function unescapeJs(s) {
    return String(s).replace(/\\(u[0-9a-fA-F]{4}|.)/g, function (m, c) {
      if (c.charAt(0) === 'u' && c.length === 5) return String.fromCharCode(parseInt(c.slice(1), 16));
      return c === 'n' || c === 't' || c === 'r' ? '' : c;
    });
  }

  // УСІ значення ключа з лапками (key:"…" / "key":'…'), непорожні, у порядку появи.
  // skip — діапазони [початок, кінець), усередині яких збіги ігноруються (напр. JSON усередині рядка file)
  function allQuoted(html, key, skip, withRanges) {
    var out = [], re = new RegExp('(?:["\']|\\b)' + key + '["\']?\\s*:\\s*([\'"])((?:\\\\.|(?!\\1)[\\s\\S])*)\\1', 'g'), m;
    while ((m = re.exec(html))) {
      var from = m.index, to = m.index + m[0].length;
      if (skip && skip.some(function (r) { return from >= r[0] && from < r[1]; })) continue;
      if (m[2]) out.push(withRanges ? { value: unescapeJs(m[2]), range: [from, to] } : unescapeJs(m[2]));
    }
    return out;
  }

  // "[Українські]https://…vtt,[English]https://…" -> [{label,url}]
  function parseSubtitles(str) {
    var out = [], re = /(?:\[([^\]]*)\])?((?:https?:)?\/\/[^,\s]+)/g, m;
    while ((m = re.exec(String(str || '')))) out.push({ label: (m[1] || '').trim() || 'Default', url: fixProto(m[2]) });
    return out;
  }

  /* ---------- дерево Playerjs ---------- */
  var SE_RE = /s\s*0*(\d+)\s*[-._ ]?\s*e\s*0*(\d+)/i;                                         // S01E02
  var SEASON_RE = /(?:season|сезон|сезона)\s*0*(\d+)|(\d+)\s*[-\s]*(?:й|ий|ій)?\s*(?:season|сезон)/i;
  var EPISODE_RE = /(?:episode|серія|серия|епізод|ep\.?)\s*0*(\d+)|(\d+)\s*[-\s]*(?:а|я|ша)?\s*(?:episode|серія|серия|епізод)/i;

  // повертає плоский список {dub, season, episode, url, subtitle} і ознаку «є маркери сезону/серії»
  function walkTree(data) {
    var out = [], marks = false;
    function walk(node, ctx) {
      if (!node || typeof node !== 'object') return;
      var c = { dub: ctx.dub, season: ctx.season, episode: ctx.episode };
      var title = String(node.title || '').trim(), rest = title, m;
      if ((m = SE_RE.exec(title))) { c.season = parseInt(m[1], 10); c.episode = parseInt(m[2], 10); marks = true; rest = rest.replace(m[0], ''); }
      else {
        if ((m = SEASON_RE.exec(title))) { c.season = parseInt(m[1] || m[2], 10); marks = true; rest = rest.replace(m[0], ''); }
        if ((m = EPISODE_RE.exec(title))) { c.episode = parseInt(m[1] || m[2], 10); marks = true; rest = rest.replace(m[0], ''); }
      }
      rest = rest.replace(/[()\[\]]/g, '').replace(/^[\s\-.:]+|[\s\-.:]+$/g, '').trim();
      if (rest && !/^\d+$/.test(rest)) c.dub = rest;
      if (typeof node.file === 'string' && URL_RE.test(node.file)) {
        out.push({ dub: c.dub || '', season: c.season || 0, episode: c.episode || 0, url: fixProto(node.file), subtitle: node.subtitle || '' });
      }
      if (Array.isArray(node.folder)) node.folder.forEach(function (ch) { walk(ch, c); });
    }
    (Array.isArray(data) ? data : [data]).forEach(function (n) { walk(n, {}); });
    return { items: out, marks: marks };
  }

  /* ---------- розбір значення file ---------- */
  // -> {type:'movie', streams:[{voice,url,subtitle}]} | {type:'serial', seasons:[{number,episodes:[{number,streams}]}]} | null
  function parseFile(file) {
    file = String(file || '').trim();
    if (!file) return null;
    var movie = function (list) { return list.length ? { type: 'movie', streams: list } : null; };
    if (URL_RE.test(file)) return movie([{ voice: '', url: fixProto(file), subtitle: '' }]);
    if (/^\{[^}"]*\}\s*https?:\/\//.test(file)) { // синтаксис озвучок Playerjs
      return movie(file.split(/,(?=\{)/).map(function (part) {
        var v = /^\{([^}]*)\}\s*(\S+)/.exec(part.trim());
        return v ? { voice: v[1].trim(), url: v[2].replace(/,+$/, ''), subtitle: '' } : null;
      }).filter(function (s) { return s && /^https?:\/\//i.test(s.url); }));
    }
    if (/^\[[^\]"]*\]\s*https?:\/\//.test(file)) { // список якостей: беремо перший (найвищий)
      var q = /^\[[^\]]*\]\s*([^,\s]+)/.exec(file);
      return q ? movie([{ voice: '', url: q[1], subtitle: '' }]) : null;
    }
    if (file.charAt(0) === '[' || file.charAt(0) === '{') { // JSON
      var data;
      try { data = JSON.parse(file); } catch (e) { return null; }
      var t = walkTree(data);
      if (!t.items.length) return null;
      if (!t.marks) { // фільм: озвучки/якості (папки без сезонів і серій)
        return movie(t.items.map(function (i) { return { voice: i.dub, url: i.url, subtitle: i.subtitle }; }));
      }
      var seasons = {};
      t.items.forEach(function (i) {
        var s = i.season || 1, e = i.episode || 1;
        seasons[s] = seasons[s] || {};
        (seasons[s][e] = seasons[s][e] || []).push({ voice: i.dub, url: i.url, subtitle: i.subtitle });
      });
      return {
        type: 'serial',
        seasons: Object.keys(seasons).map(Number).sort(function (a, b) { return a - b; }).map(function (s) {
          return {
            number: s,
            episodes: Object.keys(seasons[s]).map(Number).sort(function (a, b) { return a - b; }).map(function (e) {
              return { number: e, streams: seasons[s][e] };
            })
          };
        })
      };
    }
    return null;
  }

  // -> {type, poster, streams|seasons} або null; перебирає ВСІ згадки file (перша може бути порожньою/чужою)
  function extract(html, opts) {
    html = String(html || '');
    var norm = (opts && opts.normalizeUrl) || function (u) { return u; };
    var fileHits = allQuoted(html, 'file', null, true), cands = fileHits.map(function (h) { return h.value; });
    var inFile = fileHits.map(function (h) { return h.range; });
    var p = /new\s+Playerjs\s*\(\s*(\{[\s\S]*?\})\s*\)/.exec(html); // запасний шлях: конфіг як чистий JSON
    if (p) { try { var c = JSON.parse(p[1]); if (c.file) cands.push(typeof c.file === 'string' ? c.file : JSON.stringify(c.file)); } catch (e) {} }
    var parsed = null;
    for (var i = 0; i < cands.length && !parsed; i++) parsed = parseFile(cands[i]);
    if (!parsed) return null;
    var subs = parseSubtitles(allQuoted(html, 'subtitle', inFile)[0]);
    function withSubs(s) {
      var list = s.subtitle ? parseSubtitles(s.subtitle) : subs;
      return { voice: s.voice, url: norm(s.url), subtitles: list.map(function (x) { return { label: x.label, url: norm(x.url) }; }) };
    }
    var poster = norm(fixProto(allQuoted(html, 'poster', inFile)[0] || ''));
    if (parsed.type === 'movie') return { type: 'movie', poster: poster, streams: parsed.streams.map(withSubs) };
    parsed.seasons.forEach(function (s) { s.episodes.forEach(function (e) { e.streams = e.streams.map(withSubs); }); });
    return { type: 'serial', poster: poster, seasons: parsed.seasons };
  }

  var api = { isZetvideo: isZetvideo, extract: extract, parseFile: parseFile, parseSubtitles: parseSubtitles };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.ZetVideo = api;
})(typeof window !== 'undefined' ? window : globalThis);

/*
 * ashdi.extractor.js — плеєр Ashdi (ashdi.vip): адреса сторінки, нормалізація посилань, розбір.
 * Сторінка — Playerjs (як ZetVideo), тому розбір делегується загальному екстрактору (window.ZetVideo.extract).
 * Особливості (за описом поведінки сайту з довідника `core`):
 *   - для /serial/<id> до адреси додається ?multivoice, а параметри season/episode прибираються — тоді плеєр віддає всі озвучки й серії;
 *   - з усіх адрес прибирається параметр geoblock;
 *   - у посиланнях зустрічається хибний ключ CDN «0yql3tj» (нуль) — правильний «oyql3tj» (літера o).
 * Лише чисті функції (рядок → рядок/дані); працює в Lampa (window.Ashdi) і в Node (тести).
 */
(function (root) {
  'use strict';

  function isAshdi(url) { return /^https?:\/\/([\w.-]+\.)?ashdi\.vip\//i.test(url || ''); }

  function stripParams(query, names) {
    return query.filter(function (p) { return !names.test(p); });
  }

  // адреса, з якої брати сторінку плеєра
  function pageUrl(url) {
    var m = /^([^?#]*)(?:\?([^#]*))?(#.*)?$/.exec(String(url || ''));
    var path = m[1], q = (m[2] || '').split('&').filter(Boolean), hash = m[3] || '';
    q = stripParams(q, /^geoblock(=|$)/i);
    if (/\/serial\/\d+/i.test(path)) {
      q = stripParams(q, /^(season|episode)(=|$)/i);
      if (!q.some(function (p) { return /^multivoice(=|$)/i.test(p); })) q.push('multivoice');
    }
    return path + (q.length ? '?' + q.join('&') : '') + hash;
  }

  // нормалізація посилання на відео/субтитри/постер з відповіді
  function normalizeUrl(url) {
    var u = String(url || '').trim().replace(/0yql3tj/g, 'oyql3tj');
    if (u.indexOf('//') === 0) u = 'https:' + u;
    if (/geoblock=/i.test(u)) {
      var m = /^([^?#]*)(?:\?([^#]*))?(#.*)?$/.exec(u), q = stripParams((m[2] || '').split('&').filter(Boolean), /^geoblock(=|$)/i);
      u = m[1] + (q.length ? '?' + q.join('&') : '') + (m[3] || '');
    }
    return u;
  }

  function extract(html) {
    var Z = root.ZetVideo;
    return Z ? Z.extract(html, { normalizeUrl: normalizeUrl }) : null;
  }

  var api = { isAshdi: isAshdi, pageUrl: pageUrl, normalizeUrl: normalizeUrl, extract: extract };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.Ashdi = api;
})(typeof window !== 'undefined' ? window : globalThis);


/* ====================== larry_ua: мережа, джерела, інтерфейс ====================== */
(function () {
  'use strict';
  var PLUGIN = 'larry_ua', VERSION = '0.4.13';
  if (window.larry_ua_plugin_loaded) return;
  window.larry_ua_plugin_loaded = true;
  console.log('[' + PLUGIN + '] v' + VERSION + ' завантажено');

  var U = window.UASerials, UF = window.UAFlix, ZV = window.ZetVideo, AS = window.Ashdi;
  var SCRIPT_SRC = ''; // currentScript доступний лише під час виконання скрипта
  try { SCRIPT_SRC = (document.currentScript && document.currentScript.src) || ''; } catch (e) {}
  function scriptParam(name) {
    var m = new RegExp('[?&]' + name + '=([^&#]*)').exec(SCRIPT_SRC);
    try { return m ? decodeURIComponent(m[1]) : ''; } catch (e) { return ''; }
  }

  var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
  var BROWSER_UA = 'Mozilla/5.0 (Linux; Android 11; Pixel 5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36';
  var ICON = '<svg viewBox="0 0 24 24" width="24" height="24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>';

  /* ---------- сховище (з переносом ключів зі старої назви uaserials_*) ---------- */
  function store(k, d) { try { return Lampa.Storage.get(PLUGIN + '_' + k, d); } catch (e) { return d; } }
  function save(k, v) { try { Lampa.Storage.set(PLUGIN + '_' + k, v); } catch (e) {} }
  function migrate() {
    ['host', 'proxy', 'key', 'voice'].forEach(function (k) {
      try {
        var old = Lampa.Storage.get('uaserials_' + k, '');
        if (old && !Lampa.Storage.get(PLUGIN + '_' + k, '')) Lampa.Storage.set(PLUGIN + '_' + k, old);
      } catch (e) {}
    });
  }

  /* ---------- мережа: native (Android) -> silent (XHR) -> проксі (за бажанням) ---------- */
  var HOST_KEY = { uaserials: 'host', uaflix: 'uaflix_host' }; // ключ uaserials лишився `host` для сумісності з попередніми версіями
  function defaultHost(id) { return id === 'uaflix' ? UF.DEFAULT_HOST : U.DEFAULT_HOST; }
  function hostFor(id) {
    var h = String(store(HOST_KEY[id] || 'host', '') || '').trim().replace(/\/+$/, '');
    return /^https?:\/\//i.test(h) ? h : defaultHost(id);
  }
  function originOf(u) { return String(u).replace(/^(https?:\/\/[^\/]+).*/, '$1'); }
  // Пріоритет: поле в налаштуваннях -> параметри URL плагіну -> Cloudflare Worker за замовчуванням.
  function proxify(url) {
    if (/^https?:\/\/([\w.-]+\.)?(uaserials\.com|uafix\.net)\//i.test(url)) return 'https://lampa-proxy.vercel.app/api/proxy?url=' + encodeURIComponent(url);
    if (/^https?:\/\/([\w.-]+\.)?tortuga\.(tw|wtf)\//i.test(url)) return 'https://lampa-proxy.trashslashtrash.workers.dev/?url=' + encodeURIComponent(url);
    var p = String(store('proxy', '') || '').trim();
    var base = p || scriptParam('proxy') || 'https://lampa-proxy.trashslashtrash.workers.dev';
    if (!base) return null;

    var key = scriptParam('key');
    var encodedUrl = encodeURIComponent(url);

    // Якщо вказаний шаблон із {url}, підставляємо адресу замість маркера.
    if (base.indexOf('{url}') > -1) {
      base = base.replace('{url}', encodedUrl);
      if (key) {
        var hashPos = base.indexOf('#');
        var tail = hashPos > -1 ? base.slice(hashPos) : '';
        var head = hashPos > -1 ? base.slice(0, hashPos) : base;
        head += (head.indexOf('?') > -1 ? '&' : '?') + 'key=' + encodeURIComponent(key);
        return head + tail;
      }
      return base;
    }

    // Якщо передано лише адресу проксі, формуємо ?url= самостійно.
    var b = base.replace(/\/+$/, '');
    var sep = /^https?:\/\/[^\/]+$/i.test(b) ? '/?' : (b.indexOf('?') > -1 ? '&' : '?');
    return b + sep + (key ? 'key=' + encodeURIComponent(key) + '&' : '') + 'url=' + encodedUrl;
  }
  function androidApp() {
    try { return typeof window.AndroidJS !== 'undefined' || !!(Lampa.Platform && Lampa.Platform.is && Lampa.Platform.is('android')); }
    catch (e) { return false; }
  }
  var blocked = {}; // хости, до яких прямий запит із WebView вже зазнав невдачі (CORS)
  function hostOf(u) { return String(u).replace(/^https?:\/\/([^\/]+).*/, '$1'); }

  // заголовки native-запиту; opts: {referer|false, ua, origin:false|рядок, minimal:true, headers:{…}, via:'proxy'|'webview'}
  function nativeHeaders(url, o) {
    var h = o.minimal ? { 'User-Agent': o.ua || BROWSER_UA } : { 'User-Agent': o.ua || BROWSER_UA, 'Accept-Language': 'uk-UA,uk;q=0.9' };
    if (o.referer !== false) {
      var ref = o.referer || originOf(url) + '/';
      h.Referer = ref;
      if (o.origin !== false) h.Origin = typeof o.origin === 'string' ? o.origin : originOf(ref);
    }
    if (o.headers) Object.keys(o.headers).forEach(function (k) { h[k] = o.headers[k]; });
    return h;
  }

  function request(url, opts) {
    var o = typeof opts === 'string' ? { referer: opts } : (opts || {});
    var methods = [], hk = hostOf(url);
    if (o.via === 'proxy') { if (proxify(url)) methods.push('proxy'); }
    else if (o.via === 'webview') methods.push('silent');
    else {
      if (androidApp() && typeof new Lampa.Reguest()['native'] === 'function') methods.push('native');
      if (!(proxify(url) && blocked[hk])) methods.push('silent');
      if (proxify(url)) methods.push('proxy');
    }
    if (!methods.length) return Promise.reject(new Error('проксі не налаштовано'));
    var names = { native: 'застосунок', silent: 'WebView', proxy: 'проксі' }, errors = [];
    return new Promise(function (resolve, reject) {
      (function attempt(i) {
        var m = methods[i], net = new Lampa.Reguest();
        net.timeout(20000);
        var ok = function (t) { resolve(typeof t === 'string' ? t : JSON.stringify(t)); };
        var fail = function (a) {
          if (m === 'silent' && !(a && a.status)) blocked[hk] = true;
          var errorText = names[m] + ' [' + hostOf(url) + ']: ' + (a && a.status ? 'HTTP ' + a.status : 'немає відповіді (CORS або мережа)');
          if (m === 'proxy' && a && typeof a.responseText === 'string' && a.responseText) {
            errorText += ' — ' + a.responseText.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 140);
          }
          errors.push(errorText);
          if (i + 1 < methods.length) attempt(i + 1);
          else reject(new Error(errors.join('; ') + (methods.indexOf('proxy') < 0 && methods.indexOf('native') < 0
            ? '. Браузер блокує запит до сайту: вкажіть проксі (Налаштування → ' + PLUGIN + ' або ?proxy= в URL плагіну)' : '')));
        };
        if (m === 'proxy') return net.silent(proxify(url), ok, fail, false, { dataType: 'text' });
        net[m](url, ok, fail, false, { dataType: 'text', headers: m === 'native' ? nativeHeaders(url, o) : {} });
      })(0);
    });
  }

  /* ---------- реєстр джерел ----------
   * Контракт джерела:
   *   id, name
   *   search(movie, query) -> Promise<[{card:{title,orig,year,url…}, score}]>   (query — ручне уточнення; тоді без порогу)
   *   load(card, movie)    -> Promise<{type:'movie', streams:[{voice,url,subtitles}]}
   *                                  | {type:'serial', seasons:[{number,title,episodes:[{number,title,streams}]}]}>
   *   Серія може не мати streams одразу: тоді voices:[…] (підказка для фільтра) і resolve() -> Promise<streams>
   *   (потік визначається при натисканні), або premiere:'ДД.ММ.РРРР' (ще не вийшла, неактивна).
   *   search/load отримують ctx = {tv:boolean}.
   */
  var SOURCES = [];
  function registerSource(s) { SOURCES.push(s); }
  function sourceById(id) {
    for (var i = 0; i < SOURCES.length; i++) if (SOURCES[i].id === id) return SOURCES[i];
    return SOURCES[0];
  }

  function norm(s) { return String(s || '').toLowerCase().replace(/[^a-zа-яіїєґ0-9]+/g, ''); }
  function score(card, movie) {
    var t = [movie.title, movie.name, movie.original_title, movie.original_name].filter(Boolean).map(norm);
    var c = [card.title, card.orig].map(norm).filter(Boolean), s = 0;
    var eq = c.some(function (x) { return t.indexOf(x) > -1; });
    var inc = c.some(function (x) { return t.some(function (y) { return y && (x.indexOf(y) > -1 || y.indexOf(x) > -1); }); });
    s += eq ? 60 : inc ? 25 : 0;
    var y = parseInt(String(movie.release_date || movie.first_air_date || '').slice(0, 4), 10);
    if (y && card.year) { var d = Math.abs(y - card.year); s += d === 0 ? 40 : d === 1 ? 20 : 0; }
    return s;
  }

  registerSource({
    id: 'uaserials',
    name: 'UAserials',
    search: function (movie, query, ctx) {
      var qs = [], seen = {}, all = {}, base = hostFor('uaserials');
      (query ? [query] : [movie.title || movie.name, movie.original_title || movie.original_name]).forEach(function (q) {
        if (q && !seen[q]) { seen[q] = 1; qs.push(q); }
      });
      function rank() {
        var list = Object.keys(all).map(function (k) { return { card: all[k], score: score(all[k], movie) }; });
        if (!query) list = list.filter(function (x) { return x.score >= 45; });
        return list.sort(function (a, b) { return b.score - a.score; });
      }
      function run(i) {
        if (i >= qs.length) return Promise.resolve();
        return request(U.searchUrl(qs[i], base)).then(function (html) {
          U.parseSearch(html, base).forEach(function (c) { all[c.url] = c; });
          var r = rank();
          if (!(r.length && r[0].score >= 60)) return run(i + 1);
        });
      }
      return run(0).then(rank);
    },
    load: function (card, movie, ctx) {
      return request(card.url).then(function (html) {
        var page = U.parsePage(html);
        if (movie.imdb_id && page.imdb && movie.imdb_id !== page.imdb) {
          try { Lampa.Noty.show(PLUGIN + ': IMDb не збігається, перевірте вибраний фільм'); } catch (e) {}
        }
        return U.getTabs(html);
      }).then(function (tabs) {
        if (!tabs.length) throw new Error('на сторінці немає плеєра');
        var usableTabs = tabs.filter(function (tab) { return U.isTortuga(tab.url); });
        if (!usableTabs.length) throw new Error('не знайдено підтримуваного плеєра Tortuga');

        var expectSerial = !!(ctx && ctx.tv) || usableTabs.some(function (tab) { return /\/embed\//i.test(tab.url); });
        var candidates = [], candidateSeen = {};
        function addCandidate(url) {
          if (url && !candidateSeen[url]) { candidateSeen[url] = 1; candidates.push(url); }
        }

        usableTabs.forEach(function (tab) {
          addCandidate(tab.url);

          // Старі посилання серіалів /embed/{id} інколи повертають 404.
          // Перевіряємо актуальні маршрути Tortuga на обох підтримуваних доменах.
          var m = /^(https?:\/\/)([^/]+)\/embed\/([A-Za-z0-9_-]+)\/?$/i.exec(tab.url);
          if (m) {
            var otherHost = /tortuga\.tw$/i.test(m[2]) ? 'tortuga.wtf' : 'tortuga.tw';
            [m[2], otherHost].forEach(function (host) {
              addCandidate(m[1] + host + '/usp/' + m[3]);
              addCandidate(m[1] + host + '/vod/' + m[3]);
              addCandidate(m[1] + host + '/embed/' + m[3]);
            });
          }
        });

        var attempts = [];
        function attemptPlayer(index) {
          if (index >= candidates.length) {
            debug.tortuga = {
              requestedUrl: usableTabs[0].url,
              expectedType: expectSerial ? 'serial' : 'movie',
              attempts: attempts
            };
            return Promise.reject(new Error('NO_TORTUGA_CONFIG'));
          }

          var playerUrl = candidates[index];
          var cached = cache[playerUrl];
          if (cached && cached.exp > Date.now() + 60000) {
            if (!expectSerial || cached.data.type === 'serial') return Promise.resolve(cached.data);
          }

          function recordTortugaFailure(html, error, via) {
            var playerHtml = String(html || '');
            var titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(playerHtml);
            attempts.push({
              url: playerUrl,
              via: via,
              htmlLength: playerHtml.length,
              pageTitle: titleMatch ? titleMatch[1].replace(/<[^>]*>/g, '').trim().slice(0, 100) : '',
              hasFileField: /\bfile\s*:/i.test(playerHtml),
              hasEncodedFile: /\bfile\s*:\s*["'][A-Za-z0-9+/=]{20,}["']/i.test(playerHtml),
              serverHint: /nginx|403 Forbidden|Access denied|Cloudflare|Just a moment/i.test(playerHtml)
                ? (/(nginx|403 Forbidden|Access denied|Cloudflare|Just a moment)/i.exec(playerHtml) || [])[0] : '',
              error: error && error.message ? error.message : String(error)
            });
          }

          function parseTortugaResponse(html, via) {
            var playerHtml = String(html || '');
            var data;
            try {
              data = U.resolveTortuga(playerUrl, playerHtml);
              if (expectSerial && data.type !== 'serial') throw new Error('TORTUGA_RESPONSE_IS_NOT_SERIAL');
            } catch (e) {
              recordTortugaFailure(playerHtml, e, via);
              return null;
            }

            var entry = {
              exp: data.signed && data.expires ? data.expires : Date.now() + 6 * 3600 * 1000,
              data: data
            };
            cache[playerUrl] = entry;
            cache[usableTabs[0].url] = entry;
            debug.tortuga = {
              requestedUrl: usableTabs[0].url,
              resolvedUrl: playerUrl,
              resolvedVia: via,
              expectedType: expectSerial ? 'serial' : 'movie',
              actualType: data.type,
              attempts: attempts
            };
            return data;
          }

          function tryTortugaProxy() {
            if (!proxify(playerUrl)) return attemptPlayer(index + 1);
            return request(playerUrl, { referer: U.TORTUGA_REFERER, via: 'proxy' }).then(function (h) {
              return parseTortugaResponse(h, 'proxy') || attemptPlayer(index + 1);
            }, function (e) {
              attempts.push({
                url: playerUrl,
                via: 'proxy',
                error: e && e.message ? e.message : String(e)
              });
              return attemptPlayer(index + 1);
            });
          }

          // Важливо: HTTP 200 ще не означає, що прийшла сторінка плеєра.
          // Якщо прямий запит повернув HTML-заглушку/404, повторюємо через проксі.
          return request(playerUrl, U.TORTUGA_REFERER).then(function (h) {
            return parseTortugaResponse(h, 'direct') || tryTortugaProxy();
          }, function (e) {
            attempts.push({
              url: playerUrl,
              via: 'direct',
              error: e && e.message ? e.message : String(e)
            });
            return tryTortugaProxy();
          });
        }

        var firstCached = cache[usableTabs[0].url];
        if (firstCached && firstCached.exp > Date.now() + 60000 &&
            (!expectSerial || firstCached.data.type === 'serial')) {
          return Promise.resolve(firstCached.data);
        }
        return attemptPlayer(0);
      });
    }
  });
  var cache = {}; // розібрані сторінки плеєра до закінчення токенів

  /* ---------- UAFlix (uafix.net) ---------- */
  var pageCache = {}, pageCacheSize = 0; // HTML сторінок на час сесії (щоб не качати двічі)
  function cachedRequest(url, referer) {
    if (pageCache[url]) return Promise.resolve(pageCache[url]);
    return request(url, referer).then(function (html) {
      if (pageCacheSize++ > 40) { pageCache = {}; pageCacheSize = 0; }
      pageCache[url] = html;
      return html;
    });
  }
  var debug = {}; // технічні дані останніх запитів — для діагностики (window.LarryUA.debug, кнопка «Діагностика»)

  // скорочений «знімок» відповіді плеєра для діагностики: початок, фрагменти навколо file/m3u8, кінець
  function playerDebug(url, html) {
    var t = String(html), snips = [], re = /file|m3u8|source|playlist|folder/gi, m, last = -999;
    while ((m = re.exec(t)) && snips.length < 5) {
      if (m.index - last < 300) continue;
      last = m.index;
      snips.push(t.substr(Math.max(0, m.index - 60), 240).replace(/\s+/g, ' '));
    }
    return { url: url, length: t.length, head: t.slice(0, 800).replace(/\s+/g, ' '), snippets: snips, tail: t.slice(-300).replace(/\s+/g, ' ') };
  }

  // Висновок діагностики (ехо заголовків, 0.4.3): native-шар Lampa на Android НЕ застосовує наші заголовки
  // (User-Agent підміняється на власний `…lampa_client`, Referer відсутній, Origin порожній). Тому варіанти заголовків
  // марні — робимо один прямий запит, а якщо плеєр відхилив його (404-сторінка) і проксі налаштовано — повторюємо через проксі.
  var badPlayers = {}; // хост плеєра -> коли він відхилив запит (у цій сесії)
  function playerBad(url) { var t = badPlayers[hostOf(url)]; return !!t && Date.now() - t < 10 * 60 * 1000; }

  function fetchPlayer(url, refs, extractFn) {
    var variants = [{ name: 'прямий запит (Referer ' + refs[0] + ', UA десктоп)', o: { referer: refs[0], ua: DESKTOP_UA, origin: false } }];
    if (proxify(url)) variants.push({ name: 'проксі', o: { referer: refs[0], via: 'proxy' } });
    var attempts = [], lastHtml = '';
    function next(i) {
      if (i >= variants.length) return Promise.resolve({ parsed: null, html: lastHtml, attempts: attempts });
      return request(url, variants[i].o).then(function (html) {
        lastHtml = html;
        var parsed = extractFn(html);
        attempts.push({ variant: variants[i].name, length: String(html).length, ok: !!parsed });
        return parsed ? { parsed: parsed, html: html, attempts: attempts } : next(i + 1);
      }).catch(function (e) {
        attempts.push({ variant: variants[i].name, error: e && e.message ? e.message : String(e) });
        return next(i + 1);
      });
    }
    return next(0);
  }

  // сторінка плеєра -> {type:'movie', streams} | {type:'serial', seasons}; за хостом: ZetVideo, Ashdi, Tortuga (інші — «не підтримується»)
  function resolveAny(url, referer, defaultVoice, pageUrl) {
    var fix = function (streams) { return streams.map(function (x) { return { voice: x.voice || defaultVoice, url: x.url, subtitles: x.subtitles || [] }; }); };
    var isAshdi = AS.isAshdi(url);
    if (ZV.isZetvideo(url) || isAshdi) {
      var name = isAshdi ? 'Ashdi' : 'ZetVideo', target = isAshdi ? AS.pageUrl(url) : url, refs = [];
      (isAshdi ? ['https://ashdi.vip/', referer, pageUrl] : [referer, pageUrl]).forEach(function (x) { if (x && refs.indexOf(x) < 0) refs.push(x); });
      return fetchPlayer(target, refs, isAshdi ? AS.extract : ZV.extract).then(function (res) {
        debug.player = playerDebug(target, res.html);
        debug.player.attempts = res.attempts;
        var r = res.parsed;
        if (!r) {
          console.log('[' + PLUGIN + '] ' + name + ': у відповіді немає відео. Спроби:', JSON.stringify(res.attempts));
          if (!proxify(target)) badPlayers[hostOf(url)] = Date.now(); // з проксі повторюємо щоразу; без нього не витрачаємо час даремно
          throw new Error(name + ' не віддав сторінку з відео (спроб: ' + res.attempts.length + '). ' + (proxify(target)
            ? 'Перевірте проксі.'
            : (androidApp() ? 'Застосунок Lampa на Android не дозволяє змінити заголовки запиту, а ' + name + ' відхиляє такий запит — потрібен проксі (Налаштування → ' + PLUGIN + ').'
                            : 'Спробуйте проксі (Налаштування → ' + PLUGIN + ').')) + ' Натисніть «Діагностика»');
        }
        delete badPlayers[hostOf(url)];
        if (r.type === 'serial') {
          return { type: 'serial', seasons: r.seasons.map(function (sn) {
            return { number: sn.number, title: 'Сезон ' + sn.number, episodes: sn.episodes.map(function (e) { return { number: e.number, title: '', streams: fix(e.streams) }; }) };
          }) };
        }
        return { type: 'movie', streams: fix(r.streams) };
      });
    }
    if (U.isTortuga(url)) {
      return request(url, U.TORTUGA_REFERER).then(function (html) {
        var d = U.resolveTortuga(url, html);
        return d.type === 'movie' ? { type: 'movie', streams: fix(d.streams) } : { type: 'serial', seasons: d.seasons };
      });
    }
    return Promise.reject(new Error('плеєр ' + hostOf(url) + ' ще не підтримується'));
  }

  // пробує плеєри зі сторінки по черзі (збій одного не блокує інші); accept — потрібний тип відповіді
  function resolveChain(urls, referer, voice, pageUrl, accept) {
    var errors = [];
    // плеєри, які в цій сесії вже відхилили запит (і проксі немає), пробуємо останніми: не втрачаємо час на явно марні запити
    urls = urls.filter(function (u) { return !playerBad(u) || proxify(u); }).concat(urls.filter(function (u) { return playerBad(u) && !proxify(u); }));
    function next(i) {
      if (i >= urls.length) return Promise.reject(new Error(errors.length ? errors.join(' · ') : 'на сторінці немає плеєра'));
      return resolveAny(urls[i], referer, voice, pageUrl).then(function (r) {
        if (accept && !accept(r)) throw new Error('плеєр віддав ' + (r.type === 'serial' ? 'список серій' : 'одне відео') + ', а очікувалося інше');
        return r;
      }).catch(function (e) {
        errors.push(hostOf(urls[i]) + ': ' + (e && e.message ? e.message : e));
        return next(i + 1);
      });
    }
    return next(0);
  }

  function groupSeasons(eps, referer, base) {
    var by = {}, order = [];
    eps.forEach(function (e) {
      if (!by[e.season]) { by[e.season] = { number: e.season, title: 'Сезон ' + e.season, episodes: [] }; order.push(e.season); }
      var item = {
        number: e.episode, title: /^Епізод\s*\d+$/i.test(e.title) ? '' : e.title,
        premiere: e.premiere, voices: ['UAflix'], streams: null
      };
      if (!e.premiere) {
        // потік визначаємо лише при натисканні: сторінка серії -> iframe -> сторінка плеєра
        item.resolve = function () {
          if (item._p) return item._p;
          item._p = cachedRequest(e.url, referer).then(function (html) {
            var pg = UF.parseEpisodePage(html, base);
            if (!pg.iframes.length) throw new Error('на сторінці серії немає плеєра');
            return resolveChain(pg.iframes, referer, 'UAflix', e.url, function (r) { return r.type === 'movie'; });
          }).then(function (r) { return r.streams; }).catch(function (err) { item._p = null; throw err; });
          return item._p;
        };
      }
      by[e.season].episodes.push(item);
    });
    return order.map(function (n) { return by[n]; });
  }

  registerSource({
    id: 'uaflix',
    name: 'UAflix',
    search: function (movie, query, ctx) {
      var base = hostFor('uaflix'), tv = !!(ctx && ctx.tv), qs = [], seen = {}, all = {};
      (query ? [query] : [movie.title || movie.name, movie.original_title || movie.original_name]).forEach(function (q) {
        if (q && !seen[q]) { seen[q] = 1; qs.push(q); }
      });
      function rank() {
        var list = Object.keys(all).map(function (k) { return { card: all[k], score: UF.scoreCard(all[k], movie, tv) }; });
        if (!query) list = list.filter(function (x) { return x.score >= 45; });
        return list.sort(function (a, b) { return b.score - a.score; });
      }
      function run(i) {
        if (i >= qs.length) return Promise.resolve();
        return request(UF.searchUrl(qs[i], base)).then(function (html) {
          UF.parseSearch(html, base).forEach(function (c) { all[c.url] = c; });
          var r = rank();
          if (!(r.length && r[0].score >= 80)) return run(i + 1);
        });
      }
      // у картці видачі немає року: для кількох схожих кандидатів дізнаємось рік зі сторінки
      function verifyYears(list) {
        if (query || list.length < 2) return list;
        return Promise.all(list.slice(0, 3).map(function (x) {
          return cachedRequest(x.card.url).then(function (html) {
            x.card.year = UF.parsePage(html, base).year;
            x.score = UF.scoreCard(x.card, movie, tv);
          }).catch(function () {});
        })).then(function () { return list.sort(function (a, b) { return b.score - a.score; }); });
      }
      return run(0).then(rank).then(verifyYears).then(function (list) {
        debug.search = { source: 'uaflix', queries: qs, top: list.slice(0, 5).map(function (x) { return { url: x.card.url, kind: x.card.kind, year: x.card.year, score: x.score }; }) };
        return list;
      });
    },
    load: function (card, movie, ctx) {
      var base = hostFor('uaflix'), referer = base + '/';
      return cachedRequest(card.url).then(function (html) {
        var page = UF.parsePage(html, base), mainEps = UF.parseEpisodes(html, base), links = UF.parseSeasonLinks(html, base);
        debug.title = { url: card.url, mainEpisodes: mainEps.length, iframes: page.iframes, seasonLinks: links.length, seasonPages: [], mode: '' };
        function seasonsFrom(list) {
          return list.map(function (sn) { return { number: sn.number, title: 'Сезон ' + sn.number, episodes: sn.episodes.map(function (e) { return { number: e.number, title: e.title || '', streams: e.streams }; }) }; });
        }
        // фільм: ні серій, ні сторінок сезонів
        if (!mainEps.length && !links.length) {
          if (!page.iframes.length) throw new Error('на сторінці немає плеєра');
          return resolveChain(page.iframes, referer, 'UAflix', card.url).then(function (r) {
            debug.title.mode = r.type === 'serial' ? 'player-playlist' : 'movie';
            return r.type === 'serial' ? { type: 'serial', seasons: seasonsFrom(r.seasons) } : { type: 'movie', streams: r.streams };
          });
        }
        // серіал, режим 1: плейлист усіх серій у плеєрі на сторінці серіалу
        var viaPlayer = page.iframes.length
          ? resolveChain(page.iframes, referer, 'UAflix', card.url, function (r) { return r.type === 'serial'; }).then(function (r) { return { type: 'serial', seasons: seasonsFrom(r.seasons) }; })
              .catch(function (e) { debug.title.playlistError = e && e.message ? e.message : String(e); return null; })
          : Promise.resolve(null);
        return viaPlayer.then(function (res) {
          if (res) { debug.title.mode = 'player-playlist'; return res; }
          // режим 2: окремі сторінки серій; список із головної сторінки доповнюємо сторінками сезонів
          return Promise.all(links.map(function (l) {
            return cachedRequest(l.url, referer).then(function (h) {
              var list = UF.parseEpisodes(h, base);
              debug.title.seasonPages.push({ season: l.number, episodes: list.length });
              return list;
            }).catch(function () { debug.title.seasonPages.push({ season: l.number, episodes: -1 }); return []; });
          })).then(function (lists) {
            var eps = UF.mergeEpisodes([mainEps].concat(lists));
            if (!eps.length) throw new Error('не знайдено жодної серії');
            debug.title.mode = 'episode-pages'; debug.title.episodes = eps.length;
            return { type: 'serial', seasons: groupSeasons(eps, referer, base) };
          });
        });
      });
    }
  });

  /* ---------- діагностика ---------- */
  function diagnostics() {
    var info = { plugin: PLUGIN, version: VERSION, android: androidApp(), ua: (window.navigator && navigator.userAgent) || '', debug: debug };
    var txt = '';
    try { txt = JSON.stringify(info, null, 1); } catch (e) { txt = String(e); }
    return txt.length > 14000 ? txt.slice(0, 14000) + '…(обрізано)' : txt;
  }
  function copyText(text, done) {
    try { if (Lampa.Utils && Lampa.Utils.copyTextToClipboard) { Lampa.Utils.copyTextToClipboard(text, function () { done(true); }, function () { done(false); }); return; } } catch (e) {}
    try { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); }); return; } } catch (e) {}
    try {
      var ta = $('<textarea></textarea>').val(text).css({ position: 'fixed', top: 0, left: 0, opacity: 0 }).appendTo('body');
      ta[0].select(); var ok = document.execCommand('copy'); ta.remove(); done(!!ok);
    } catch (e) { done(false); }
  }
  function copyDiagnostics() {
    copyText(diagnostics(), function (ok) {
      try { Lampa.Noty.show(PLUGIN + (ok ? ': діагностику скопійовано — вставте її в чат' : ': не вдалося скопіювати (дані в window.LarryUA.debug)')); } catch (e) {}
    });
  }

  /* ---------- дрібні утиліти ---------- */
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function pad(n) { return ('0' + n).slice(-2); }
  function clock(minutes) { return minutes ? pad(Math.floor(minutes / 60)) + ':' + pad(minutes % 60) : ''; }
  function voiceName(v) { return v || 'Оригінал'; }
  function pickStream(streams, voice) {
    for (var i = 0; i < streams.length; i++) if (streams[i].voice === voice) return streams[i];
    return streams[0];
  }
  function voicesOf(entries) {
    var set = [];
    entries.forEach(function (e) {
      (e.streams ? e.streams.map(function (s) { return s.voice; }) : (e.voices || [])).forEach(function (v) { if (set.indexOf(v) < 0) set.push(v); });
    });
    return set;
  }
  function tmdbImage(path) {
    if (!path) return '';
    try { if (Lampa.TMDB && Lampa.TMDB.image) return Lampa.TMDB.image('t/p/w300' + path); } catch (e) {}
    return 'https://image.tmdb.org/t/p/w300' + path;
  }

  /* ---------- шаблони та стилі ---------- */
  var TEMPLATE_ITEM = '<div class="online-prestige online-prestige--full selector larry-ua__item">' +
    '<div class="online-prestige__img"><img alt=""><div class="online-prestige__loader"></div></div>' +
    '<div class="online-prestige__body">' +
    '<div class="online-prestige__head"><div class="online-prestige__title">{title}</div><div class="online-prestige__time">{time}</div></div>' +
    '<div class="online-prestige__timeline"></div>' +
    '<div class="online-prestige__footer"><div class="online-prestige__info">{info}</div><div class="online-prestige__quality">{quality}</div></div>' +
    '</div></div>';

  var CSS_OWN = '.view--larry_ua svg{margin-right:.4em;vertical-align:middle}' +
    '.larry-ua-empty{padding:2.5em 1.5em;text-align:center;opacity:.9}' +
    '.larry-ua-empty__title{font-size:1.5em;margin-bottom:.5em;font-weight:500}' +
    '.larry-ua-empty__descr{font-size:1em;opacity:.7;line-height:1.4;margin-bottom:1em}' +
    '.larry-ua-empty__retry{display:inline-block;padding:.6em 1.4em;border-radius:.4em;background:rgba(255,255,255,.12)}' +
    '.larry-ua-empty__retry.focus{background:#fff;color:#000}' +
    '.larry-ua__item--soon{opacity:.55}' +
    '.larry-ua-last{display:flex;align-items:center;margin:0 0 .8em;padding:.9em 1.1em;border-radius:.3em;background:rgba(0,0,0,.3);opacity:.9}' +
    '.larry-ua-last svg{width:1.6em;height:1.6em;margin-right:.7em;flex-shrink:0}' +
    '.larry-ua .online-prestige__episode-number{position:absolute;top:0;right:0;bottom:0;left:0;display:flex;align-items:center;justify-content:center;font-size:2.2em;font-weight:700;text-shadow:0 2px 4px rgba(0,0,0,.8)}';

  // Запасні стилі, якщо в цій збірці Lampa немає власних для «online-prestige»
  var CSS_FALLBACK = '.larry-ua .online-prestige{position:relative;display:flex;margin-bottom:.5em;border-radius:.3em;background:rgba(0,0,0,.3)}' +
    '.larry-ua .online-prestige.focus{background:rgba(255,255,255,.15);box-shadow:0 0 0 .2em #fff}' +
    '.larry-ua .online-prestige__img{position:relative;width:12em;min-height:7.5em;flex-shrink:0;border-radius:.3em;overflow:hidden;background:rgba(255,255,255,.06)}' +
    '.larry-ua .online-prestige__img img{position:absolute;top:0;left:0;width:100%;height:100%;object-fit:cover;opacity:0;transition:opacity .3s}' +
    '.larry-ua .online-prestige__img--loaded img{opacity:1}' +
    '.larry-ua .online-prestige__body{flex-grow:1;padding:1.1em;line-height:1.3;min-width:0}' +
    '.larry-ua .online-prestige__head,.larry-ua .online-prestige__footer{display:flex;justify-content:space-between;align-items:center}' +
    '.larry-ua .online-prestige__title{font-size:1.4em;overflow:hidden;text-overflow:ellipsis}' +
    '.larry-ua .online-prestige__time{padding-left:2em;white-space:nowrap}' +
    '.larry-ua .online-prestige__timeline{margin:.8em 0}' +
    '.larry-ua .online-prestige__info{opacity:.8}' +
    '.larry-ua .online-prestige__quality{padding-left:1em;text-transform:uppercase}';

  function nativePrestige() {
    try {
      var probe = $('<div class="online-prestige" style="position:absolute;left:-9999px;top:0"></div>').appendTo('body');
      var ok = probe.css('display') === 'flex';
      probe.remove();
      return ok;
    } catch (e) { return false; }
  }
  var assetsReady = false;
  function installAssets() {
    if (assetsReady) return;
    assetsReady = true;
    try {
      Lampa.Template.add('larry_ua_item', TEMPLATE_ITEM);
      $('body').append('<style id="larry_ua_css">' + CSS_OWN + (nativePrestige() ? '' : CSS_FALLBACK) + '</style>');
    } catch (e) { console.log('[' + PLUGIN + '] стилі не додано:', e && e.message); }
  }

  /* ---------- компонент картки ---------- */
  function Component(object) {
    var self = this;
    var movie = object.movie || object.card || {};
    var isTv = !!(movie.media_type === 'tv' || object.media_type === 'tv' || movie.type === 'tv' || object.type === 'tv' || movie.number_of_seasons || (movie.seasons && movie.seasons.length) || object.method === 'tv' || movie.method === 'tv' || movie.first_air_date || (movie.name && !movie.title));
    var scroll = new Lampa.Scroll({ mask: true, over: true });
    var filter = new Lampa.Filter(object);
    var files = Lampa.Explorer ? new Lampa.Explorer(object) : new Lampa.Files(object);
    var state = { source: '', data: null, season: 0, voice: '', voices: [], focus: null, tmdb: {}, initialized: false, token: 0, dead: false };
    var tmdbCache = {};

    // Окремий вибір джерела для фільмів і серіалів; старе спільне значення `source` більше не змішує типи.
    var sourceKey = isTv ? 'source_tv' : 'source_movie';
    var defaultSource = isTv ? 'uaserials' : 'uaflix';
    state.source = sourceById(store(sourceKey, defaultSource) || defaultSource).id;

    function title() { return movie.title || movie.name || ''; }
    function original() { return movie.original_title || movie.original_name || title(); }
    function loader(on) { try { if (self.activity && self.activity.loader) self.activity.loader(!!on); } catch (e) {} }
    function hashFor(season, episode) {
      try { return season ? Lampa.Utils.hash([season, season > 10 ? ':' : '', episode, original()].join('')) : Lampa.Utils.hash(original()); }
      catch (e) { return ''; }
    }
    function viewFor(hash) { try { return hash && Lampa.Timeline ? Lampa.Timeline.view(hash) : null; } catch (e) { return null; } }

    /* --- «останній перегляд» --- */
    function lastKey() { return String(movie.id || movie.imdb_id || title()); }
    function getLast() { var all = store('last', {}) || {}; return all[lastKey()] || null; }
    function setLast(rec) {
      var all = store('last', {}) || {};
      all[lastKey()] = rec;
      var keys = Object.keys(all);
      if (keys.length > 100) delete all[keys[0]]; // не даємо сховищу рости безмежно
      save('last', all);
    }

    /* --- керування (пульт/тач) --- */
    function registerController() {
      Lampa.Controller.add('content', {
        toggle: function () {
          Lampa.Controller.collectionSet(scroll.render(), files.render());
          Lampa.Controller.collectionFocus(state.focus || false, scroll.render());
        },
        update: function () {},
        up: function () {
          var N = window.Navigator;
          if (N && N.canmove && N.canmove('up')) N.move('up'); else Lampa.Controller.toggle('head');
        },
        down: function () { var N = window.Navigator; if (N && N.move) N.move('down'); },
        right: function () {
          var N = window.Navigator;
          if (N && N.canmove && N.canmove('right')) N.move('right');
          else if (filter.show) filter.show(Lampa.Lang.translate('title_filter'), 'filter');
        },
        left: function () {
          var N = window.Navigator;
          if (N && N.canmove && N.canmove('left')) N.move('left'); else Lampa.Controller.toggle('menu');
        },
        back: function () { Lampa.Activity.backward(); }
      });
      Lampa.Controller.toggle('content');
    }
    function finish() {
      loader(false);
      if (state.dead) return;
      if (self.activity && self.activity.toggle) self.activity.toggle(); else registerController();
    }

    /* --- список --- */
    function clear() {
      state.focus = null;
      scroll.render().find('.larry-ua-empty, .larry-ua-last').remove();
      scroll.clear();
      if (scroll.reset) scroll.reset();
    }
    function message(head, descr, retry, diag) {
      clear();
      var box = $('<div class="larry-ua-empty"><div class="larry-ua-empty__title"></div><div class="larry-ua-empty__descr"></div></div>');
      box.find('.larry-ua-empty__title').text(head);
      box.find('.larry-ua-empty__descr').text(descr || '');
      if (retry) {
        var btn = $('<div class="larry-ua-empty__retry selector">Повторити</div>');
        btn.on('hover:enter', function () { load(); });
        box.append(btn);
      }
      if (diag) {
        var dbtn = $('<div class="larry-ua-empty__retry selector" style="margin-left:.6em">Діагностика</div>');
        dbtn.on('hover:enter', copyDiagnostics);
        box.append(dbtn);
      }
      scroll.append(box);
      finish();
    }

    function setFilters() {
      var items = [], chosen = [], d = state.data;
      if (d.type === 'serial') {
        var seasons = d.seasons.filter(function (s) { return s.episodes.length; });
        items.push({
          title: 'Сезон', subtitle: 'Сезон ' + state.season, stype: 'season',
          items: seasons.map(function (s) { return { title: s.title || 'Сезон ' + s.number, selected: s.number === state.season, index: s.number }; })
        });
        chosen.push('Сезон: ' + state.season);
      }
      items.push({
        title: 'Озвучка', subtitle: voiceName(state.voice), stype: 'voice',
        items: state.voices.map(function (v, i) { return { title: voiceName(v), selected: v === state.voice, index: i }; })
      });
      chosen.push('Озвучка: ' + voiceName(state.voice));
      items.push({ title: Lampa.Lang.translate('torrent_parser_reset') || 'Скинути фільтр', reset: true });
      filter.set('filter', items);
      filter.chosen('filter', chosen);
    }

    function tmdbSeason(n) {
      if (tmdbCache[n]) return Promise.resolve(tmdbCache[n]);
      return new Promise(function (resolve) {
        var done = false, finishWith = function (map) { if (done) return; done = true; tmdbCache[n] = map; resolve(map); };
        try {
          if (!movie.id || !(Lampa.Api && Lampa.Api.sources && Lampa.Api.sources.tmdb)) return finishWith({});
          setTimeout(function () { finishWith({}); }, 6000); // не чекаємо TMDB довше 6 с
          Lampa.Api.sources.tmdb.get('tv/' + movie.id + '/season/' + n, {}, function (data) {
            var map = {};
            ((data && data.episodes) || []).forEach(function (e) { map[e.episode_number] = e; });
            finishWith(map);
          }, function () { finishWith({}); });
        } catch (e) { finishWith({}); }
      });
    }

    function itemFor(opts) {
      var el = $(Lampa.Template.get('larry_ua_item', { title: esc(opts.title), time: esc(opts.time), info: esc(opts.info), quality: 'auto' }));
      var box = el.find('.online-prestige__img'), img = el.find('img')[0];
      if (opts.number) box.append('<div class="online-prestige__episode-number">' + pad(opts.number) + '</div>');
      if (img && opts.image) {
        img.onload = function () { box.addClass('online-prestige__img--loaded'); el.find('.online-prestige__loader').remove(); };
        img.onerror = function () { el.find('.online-prestige__loader').remove(); };
        img.src = opts.image;
      } else el.find('.online-prestige__loader').remove();
      if (opts.view && Lampa.Timeline && Lampa.Timeline.render) el.find('.online-prestige__timeline').append(Lampa.Timeline.render(opts.view));
      el.on('hover:focus', function (e) { state.focus = e.target; scroll.update($(e.target), true); });
      el.on('hover:enter', opts.onEnter);
      return el;
    }

    function startPlayback(entries, index) {
      var s = state.data.type === 'serial' ? state.season : 0;
      // у плейлист потрапляють лише серії, чий потік уже відомий (клікнута серія — точно)
      var ready = entries.filter(function (e) { return e.streams && e.streams.length; });
      var list = ready.map(function (e) {
        var stream = pickStream(e.streams, state.voice);
        var name = (state.tmdb[e.number] && state.tmdb[e.number].name) || e.title;
        var o = { title: s ? 'S' + s + 'E' + e.number + (name ? ' — ' + name : '') : title(), url: stream.url };
        if (stream.subtitles && stream.subtitles.length) o.subtitles = stream.subtitles;
        var view = viewFor(hashFor(s, e.number));
        if (view) o.timeline = view;
        return o;
      });
      var cur = entries[index], pos = ready.indexOf(cur);
      setLast({ source: state.source, season: s, episode: cur.number, voice: state.voice, time: Date.now() });
      try { Lampa.Favorite.add('history', movie, 100); } catch (e) {}
      Lampa.Player.play(list[pos]);
      Lampa.Player.playlist(list);
    }

    function play(entries, index) {
      var cur = entries[index];
      if (cur.premiere && !cur.streams) {
        return Lampa.Noty.show('Серія ще не вийшла: прем’єра ' + cur.premiere);
      }
      if (cur.streams && cur.streams.length) return startPlayback(entries, index);
      if (!cur.resolve) return Lampa.Noty.show(PLUGIN + ': для цієї серії немає відео');
      loader(true);
      cur.resolve().then(function (streams) {
        loader(false);
        if (state.dead) return;
        cur.streams = streams;
        startPlayback(entries, index);
      }).catch(function (e) {
        loader(false);
        debug.lastError = e && e.message ? e.message : String(e);
        Lampa.Noty.show(PLUGIN + ': ' + debug.lastError + ' (діагностика: Налаштування → ' + PLUGIN + ')');
      });
    }

    function draw(entries, tmdb) {
      if (state.dead) return;
      clear();
      state.tmdb = tmdb;
      var serial = state.data.type === 'serial', source = sourceById(state.source), last = getLast(), focusEl = null;
      if (last && last.source === state.source) {
        var parts = [source.name, voiceName(last.voice)];
        if (last.season) parts.push('Сезон ' + last.season, 'Серія ' + last.episode);
        var line = $('<div class="larry-ua-last">' + ICON + '<span></span></div>');
        line.find('span').text(parts.join(' • '));
        scroll.append(line);
      }
      entries.forEach(function (e, i) {
        var tm = tmdb[e.number] || {}, stream = e.streams ? pickStream(e.streams, state.voice) : null;
        var info = [];
        if (tm.vote_average) info.push('★ ' + parseFloat(tm.vote_average).toFixed(1));
        if (e.premiere && !e.streams) info.push('Прем’єра ' + e.premiere);
        else info.push(voiceName(stream ? stream.voice : (e.voices && e.voices[0]) || ''));
        var runtime = tm.runtime || (serial ? (movie.episode_run_time && movie.episode_run_time[0]) : movie.runtime);
        var el = itemFor({
          title: serial ? e.number + '. ' + (tm.name || e.title || 'Серія ' + e.number) : title(),
          time: clock(runtime), info: info.join(' • '),
          number: serial ? e.number : 0,
          image: tmdbImage(tm.still_path || movie.backdrop_path || movie.poster_path),
          view: viewFor(hashFor(serial ? state.season : 0, e.number)),
          onEnter: function () { play(entries, i); }
        });
        if (e.premiere && !e.streams) el.addClass('larry-ua__item--soon');
        if (last && serial && last.season === state.season && last.episode === e.number) focusEl = el[0];
        scroll.append(el);
      });
      if (focusEl) state.focus = focusEl;
      finish();
    }

    function render() {
      var d = state.data, serial = d.type === 'serial', entries;
      if (serial) {
        var seasons = d.seasons.filter(function (s) { return s.episodes.length; });
        if (!seasons.length) return message('Серій не знайдено', 'Сайт не віддав жодної серії.', true, true);
        var cur = seasons.filter(function (s) { return s.number === state.season; })[0];
        if (!cur) {
          var last = getLast();
          cur = (last && seasons.filter(function (s) { return s.number === last.season; })[0]) || seasons[0];
          state.season = cur.number;
        }
        entries = cur.episodes.filter(function (e) { return e.streams ? e.streams.length : (e.resolve || e.premiere); });
      } else {
        entries = d.streams.length ? [{ number: 0, title: title(), streams: d.streams }] : [];
      }
      if (!entries.length) return message('Відео не знайдено', 'Сайт не віддав посилань на відео.', true, true);
      state.voices = voicesOf(entries);
      if (state.voices.indexOf(state.voice) < 0) {
        var pref = store('voice', '');
        state.voice = state.voices.indexOf(pref) > -1 ? pref : (state.voices.length ? state.voices[0] : '');
      }
      setFilters();
      var token = state.token;
      (serial ? tmdbSeason(state.season) : Promise.resolve({})).then(function (map) {
        if (token === state.token) draw(entries, map);
      });
    }

    function choose(list, manual) {
      return new Promise(function (resolve) {
        if (!manual && (list.length === 1 || list[0].score - list[1].score >= 20)) return resolve(list[0].card);
        loader(false);
        Lampa.Select.show({
          title: 'Що саме відкрити?',
          items: list.slice(0, 8).map(function (x, i) {
            return { title: x.card.title + (x.card.year ? ' (' + x.card.year + ')' : ''), subtitle: x.card.orig || '', index: i };
          }),
          onSelect: function (a) { loader(true); resolve(list[a.index].card); },
          onBack: function () { resolve(null); try { Lampa.Controller.toggle('content'); } catch (e) {} }
        });
      });
    }

    function load() {
     var token = ++state.token, src = sourceById(state.source), manual = object.clarification && object.search ? String(object.search) : '';
      loader(true); clear(); state.data = null;
      src.search(movie, manual, { tv: isTv }).then(function (list) {
        if (token !== state.token) return;
        if (!list.length) {
          return message('Нічого не знайдено', 'На сайті «' + src.name + '» немає «' + title() + '». Уточніть запит (значок пошуку у фільтрі) або оберіть інше джерело.', true);
        }
        return choose(list, manual).then(function (card) {
          if (token !== state.token) return;
          if (!card) return message('Вибір скасовано', 'Оберіть варіант ще раз.', true);
          return src.load(card, movie, { tv: isTv }).then(function (data) {
            if (token !== state.token) return;
            state.data = data;
            render();
          });
        });
      }).catch(function (e) {
        if (token === state.token) { debug.lastError = e && e.message ? e.message : String(e); message('Помилка', debug.lastError, true, true); }
      });
    }

    function initialize() {
      var src = sourceById(state.source);
      filter.render().find('.filter--sort span').text('Джерело');
      filter.set('sort', SOURCES.map(function (s) { return { title: s.name, source: s.id, selected: s.id === state.source }; }));
      filter.chosen('sort', [src.name]);
      filter.onSearch = function (value) { Lampa.Activity.replace({ search: value, clarification: true }); };
      filter.onBack = function () { self.start(); };
      filter.onSelect = function (type, a, b) {
        if (!state.data && type === 'filter') return;
        if (type === 'sort') {
          var id = a && (a.source || a.id);
          if (id && id !== state.source) {
            state.source = id; save(sourceKey, id);
            filter.chosen('sort', [sourceById(id).name]);
            load();
          }
        } else if (type === 'filter') {
          if (a.reset) { state.voice = ''; state.season = 0; save('voice', ''); }
          else if (a.stype === 'season') state.season = b.index;
          else if (a.stype === 'voice') { state.voice = state.voices[b.index]; save('voice', state.voice); }
          render();
        }
      };
      if (filter.addButtonBack) filter.addButtonBack();
      if (files.appendFiles) {
        files.appendFiles(scroll.render());
        files.appendHead(filter.render());
        scroll.minus(files.render().find('.explorer__files-head'));
      } else {
        files.append(scroll.render());
        scroll.append(filter.render());
      }
      scroll.body().addClass('larry-ua');
      load();
    }

    this.create = function () { return files.render(); };
    this.render = function () { return files.render(); };
    this.start = function () {
      if (!state.initialized) { state.initialized = true; initialize(); }
      try { Lampa.Background.immediately(Lampa.Utils.cardImgBackgroundBlur(movie)); } catch (e) {}
      registerController();
    };
    this.pause = function () {};
    this.stop = function () {};
    this.destroy = function () {
      state.dead = true; state.token++;
      try { files.destroy && files.destroy(); scroll.destroy && scroll.destroy(); } catch (e) {}
    };
  }

  /* ---------- кнопка на картці, налаштування, старт ---------- */
  function openCard(movie) {
    Lampa.Activity.push({
      url: '', title: PLUGIN, component: PLUGIN, page: 1, movie: movie,
      search: movie.title || movie.name, search_one: movie.title || movie.name, search_two: movie.original_title || movie.original_name
    });
  }
  function addButton(e) {
    var render = e.object.activity.render();
    if (render.find('.view--' + PLUGIN).length) return;
    var btn = $('<div class="full-start__button selector view--' + PLUGIN + '">' + ICON + '<span>' + PLUGIN + '</span></div>');
    btn.on('hover:enter', function () { openCard(e.data.movie); });
    var torrent = render.find('.view--torrent'), box = render.find('.full-start-new__buttons, .full-start__buttons').first();
    if (torrent.length) torrent.before(btn);
    else if (box.length) box.append(btn);
    else render.find('.full-start__button, .full-start-new__button').last().after(btn);
    if (Lampa.Controller.enabled().name === 'full_start') Lampa.Controller.toggle('full_start');
  }
  function addSettings() {
    if (!Lampa.SettingsApi) return;
    Lampa.SettingsApi.addComponent({ component: PLUGIN, name: PLUGIN, icon: ICON });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_host', type: 'input', values: '', default: '', placeholder: U.DEFAULT_HOST },
      field: { name: 'Адреса сайту UAserials', description: 'Якщо домен змінився. Порожньо — ' + U.DEFAULT_HOST }
    });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_uaflix_host', type: 'input', values: '', default: '', placeholder: UF.DEFAULT_HOST },
      field: { name: 'Адреса сайту UAflix', description: 'Якщо домен змінився. Порожньо — ' + UF.DEFAULT_HOST }
    });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_proxy', type: 'input', values: '', default: '', placeholder: 'https://ваш-проксі/?url={url}' },
      field: { name: 'Проксі (необов’язково)', description: 'Лише якщо сайт не відкривається напряму (CORS). Підстановка {url} — адреса запиту' }
    });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_key', type: 'input', values: '', default: '', placeholder: 'за замовчуванням вбудований' },
      field: { name: 'Ключ розшифровки', description: 'Лише якщо сайт змінив ключ і з’являється помилка розшифровки. Порожньо — вбудований' }
    });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_diag', type: 'button' },
      field: { name: 'Скопіювати діагностику', description: 'Технічні дані останніх запитів у буфер обміну — для звіту про помилку' },
      onChange: copyDiagnostics
    });
    Lampa.SettingsApi.addParam({
      component: PLUGIN, param: { name: PLUGIN + '_voice_reset', type: 'button' },
      field: { name: 'Скинути вибір озвучки', description: 'Наступного разу буде обрано першу доступну' },
      onChange: function () { save('voice', ''); Lampa.Noty.show(PLUGIN + ': вибір озвучки скинуто'); }
    });
  }

  function start() {
    if (start.done) return;
    start.done = true;
    migrate();
    installAssets();
    try { Lampa.Component.add(PLUGIN, Component); } catch (e) { console.log('[' + PLUGIN + '] компонент не зареєстровано:', e && e.message); }
    try { addSettings(); } catch (e) { console.log('[' + PLUGIN + '] налаштування не додано:', e && e.message); }
    Lampa.Listener.follow('full', function (e) {
      if (e.type !== 'complite') return;
      try { addButton(e); } catch (err) { console.log('[' + PLUGIN + '] кнопку не додано:', err && err.message); }
    });
    console.log('[' + PLUGIN + '] готово: кнопка з’явиться на сторінці фільму/серіалу');
  }
 window.LarryUA = { version: VERSION, sources: SOURCES, registerSource: registerSource, request: request, openCard: openCard, debug: debug, diagnostics: diagnostics };
  if (window.appready) start();
  else Lampa.Listener.follow('app', function (e) { if (e.type === 'ready') start(); });
})();
