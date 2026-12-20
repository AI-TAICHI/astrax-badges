/* バッジの判定。確かめるページと手元のテスト（node）が同じこの関数を使う。
   結果 code: valid / revoked / expired / bad_signature / unknown（確かめられない＝有効と表示しない） */
(function (root) {
  const dec = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const json = s => JSON.parse(new TextDecoder().decode(dec(s)));

  async function readJwt(jwt, jwk) {
    const parts = String(jwt).trim().split(".");
    if (parts.length !== 3 || json(parts[0]).alg !== "RS256") return null;
    const alg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const key = await crypto.subtle.importKey("jwk", jwk, alg, false, ["verify"]);
    const ok = await crypto.subtle.verify(alg, key, dec(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
    return ok ? json(parts[1]) : null;
  }

  async function bitAt(encodedList, index) {
    if (encodedList[0] !== "u") throw new Error("encodedList");
    const stream = new Blob([dec(encodedList.slice(1))]).stream().pipeThrough(new DecompressionStream("gzip"));
    const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
    if (!(index >= 0 && index < bytes.length * 8)) throw new Error("index");
    return (bytes[index >> 3] >> (7 - (index % 8))) & 1;   // 0番は先頭バイトの一番左の位
  }

  async function judge(jwt, listJwt, jwk, issuerId, now) {
    try {
      const c = await readJwt(jwt, jwk);
      if (!c || !c.issuer || c.issuer.id !== issuerId) return { code: "bad_signature" };
      const st = c.credentialStatus;
      if (!st || st.type !== "BitstringStatusListEntry" || st.statusPurpose !== "revocation")
        return { code: "unknown", data: c };
      if (!listJwt) return { code: "unknown", data: c };
      const list = await readJwt(listJwt, jwk);
      if (!list || list.issuer.id !== issuerId || list.id !== st.statusListCredential ||
          list.credentialSubject.statusPurpose !== "revocation") return { code: "unknown", data: c };
      if (await bitAt(list.credentialSubject.encodedList, Number(st.statusListIndex)))
        return { code: "revoked", data: c };
      if (c.validUntil && Date.parse(c.validUntil) < (now || Date.now())) return { code: "expired", data: c };
      return { code: "valid", data: c };
    } catch (e) {
      return { code: "unknown" };
    }
  }

  /* 埋め込み済み PNG（iTXt openbadgecredential）から署名済みの中身を取り出す */
  function fromPng(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let p = 8;
    while (p + 8 <= bytes.length) {
      const len = view.getUint32(p);
      const type = String.fromCharCode(...bytes.slice(p + 4, p + 8));
      if (type === "iTXt") {
        const body = new TextDecoder().decode(bytes.slice(p + 8, p + 8 + len));
        if (body.startsWith("openbadgecredential\0")) return body.slice("openbadgecredential\0\0\0\0\0".length);
      }
      p += len + 12;
    }
    return null;
  }

  const LABEL = {
    valid: "✅ 有効（署名が正しく、取り消されていない）",
    revoked: "⛔ 無効（取り消されています。デザインを交換した場合は、新しい方のバッジを使ってください）",
    expired: "⛔ 無効（期限が切れています）",
    bad_signature: "❌ 無効（署名が合わない＝書き換えられているか、ASTRAX の発行でない）",
    unknown: "⚠️ 確かめられません（失効一覧が読めないなど。有効とは扱わないでください）"
  };
  const api = { judge, fromPng, LABEL };
  if (typeof module !== "undefined") module.exports = api; else root.Badge = api;
})(this);
