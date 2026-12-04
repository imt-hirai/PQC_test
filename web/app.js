"use strict";
// パスワード → (PBKDF2) → 32バイトのシード → ML-DSA 鍵。すべてブラウザ内で完結する。
const PQC = (() => {
  const $ = (id) => document.getElementById(id);
  const PBKDF2_ITER = 600000;
  const b64 = (u8) => btoa(String.fromCharCode(...u8));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const say = (t, cls) => { const m = $("m"); m.textContent = t; m.className = "msg " + (cls || ""); };
  const busy = (on, label) => { const b = $("btn"); b.disabled = on; if (label) b.textContent = label; };

  let wasm;
  const loadWasm = () => (wasm ??= (async () => {
    const go = new Go();
    const r = await WebAssembly.instantiateStreaming(fetch("/pq.wasm"), go.importObject);
    go.run(r.instance); // main() が関数を登録して常駐する (完了しないので await しない)
  })());

  async function deriveSeed(password, salt) {
    const pw = new TextEncoder().encode(password.normalize("NFKC"));
    const key = await crypto.subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITER }, key, 256);
    return new Uint8Array(bits);
  }

  async function post(url, body) {
    const r = await fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
    let data = {};
    try { data = await r.json(); } catch (_) {}
    return { ok: r.ok, data };
  }
  const unwrap = (o) => { if (o.error) throw new Error(o.error); return o.data; };

  const pages = {
    register() {
      $("f").addEventListener("submit", async (e) => {
        e.preventDefault();
        if ($("p").value !== $("p2").value) return say("パスワードが一致しません", "err");
        busy(true, "鍵を生成中…"); say("");
        try {
          await loadWasm();
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const seed = await deriveSeed($("p").value, salt);
          const pub = unwrap(pqPublicKey(seed));
          const info = pqInfo();
          const r = await post("/api/pq/register", { username: $("u").value, salt: b64(salt), publicKey: b64(pub) });
          if (!r.ok) throw new Error(r.data.error || "失敗しました");
          const s = $("sizes"); s.hidden = false;
          s.innerHTML = `${info.algorithm} 公開鍵 <b>${pub.length} bytes</b> をサーバーに登録しました。<br>パスワードと秘密鍵は送信していません。`;
          say("作成しました。ログイン画面へ移動します…", "ok");
          setTimeout(() => (location.href = "/login.html"), 2500);
        } catch (err) { say(err.message, "err"); busy(false, "アカウントを作成"); }
      });
    },
    login() {
      $("f").addEventListener("submit", async (e) => {
        e.preventDefault();
        busy(true, "署名中…"); say("");
        try {
          await loadWasm();
          const username = $("u").value;
          const c = (await post("/api/pq/challenge", { username })).data;
          const seed = await deriveSeed($("p").value, unb64(c.salt));
          const sig = unwrap(pqSign(seed, username, unb64(c.nonce)));
          const r = await post("/api/pq/login", { challenge_id: c.challenge_id, signature: b64(sig) });
          if (!r.ok) throw new Error(r.data.error || "失敗しました");
          location.href = "/home.html";
        } catch (err) { say(err.message, "err"); busy(false, "ログイン"); }
      });
    },
    async home() {
      const res = await fetch("/api/me", { credentials: "same-origin" });
      if (!res.ok) return (location.href = "/login.html");
      const d = await res.json();
      const set = (id, t) => ($(id).textContent = t);
      set("name", d.username);
      set("algo", d.auth_algorithm);
      set("pk", d.public_key_size.toLocaleString() + " bytes");
      set("sig", d.signature_size.toLocaleString() + " bytes");
      set("lsig", d.login_signature_size.toLocaleString() + " bytes");
      set("pkhead", d.stored_public_key_head_hex || "-");
      set("pw", d.password_sent_to_server ? "送信した" : "送信していない (公開鍵+署名のみ)");
      $("cmp").innerHTML = `参考: Ed25519 は公開鍵 32 B / 署名 64 B。<br>` +
        `${d.auth_algorithm} は公開鍵 <b>約${Math.round(d.public_key_size / 32)}倍</b>、署名 <b>約${Math.round(d.signature_size / 64)}倍</b>。`;
      $("pq").innerHTML = d.pq_key_exchange
        ? '<span class="badge pq">有効 (ポスト量子)</span>' : '<span class="badge classic">無効 (従来型)</span>';
      set("kx", d.key_exchange);
      set("ver", d.tls_version);
      set("cs", d.cipher_suite);
      $("out").addEventListener("click", async () => { await post("/api/logout"); location.href = "/login.html"; });
    },
  };

  document.addEventListener("DOMContentLoaded", () => pages[document.body.dataset.page]?.());
  return {};
})();
