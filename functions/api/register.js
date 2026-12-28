const CF_BASE = "https://api.cloudflareclient.com/v0a4471";
const CF_HEADERS = {
  "User-Agent": "WARP for Android",
  "CF-Client-Version": "a-6.35-4471",
  "Content-Type": "application/json; charset=UTF-8",
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

async function throwawayX25519PubB64() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const raw = await crypto.subtle.exportKey("raw", kp.publicKey);
  return bytesToBase64(new Uint8Array(raw));
}

function randomHex16() {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function stripPort(addr) {
  if (!addr || typeof addr !== "string") return "";
  if (addr.startsWith("[")) {
    const end = addr.indexOf("]");
    return end > 1 ? addr.slice(1, end) : addr;
  }
  const parts = addr.split(":");
  return parts.length === 2 ? parts[0] : addr;
}

function ensurePem(pubKey) {
  if (!pubKey || typeof pubKey !== "string") return "";
  const trimmed = pubKey.trim();
  if (trimmed.startsWith("-----BEGIN ")) {
    return trimmed.endsWith("\n") ? trimmed : `${trimmed}\n`;
  }
  const lines = trimmed.match(/.{1,64}/g) || [trimmed];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
}

export async function onRequest(context) {
  const { request } = context;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (request.method !== "POST") {
    return jsonResp({ error: "Method Not Allowed" }, 405);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResp({ error: "Невалидный JSON в запросе" }, 400);
  }

  const cleanPub = typeof body?.public_key === "string" ? body.public_key.trim() : "";
  if (!cleanPub) {
    return jsonResp({ error: "Отсутствует public_key" }, 400);
  }
  try {
    const len = atob(cleanPub).length;
    if (len < 60 || len > 150) {
      return jsonResp({ error: "Некорректный формат ECDSA P-256 SPKI public_key" }, 400);
    }
  } catch {
    return jsonResp({ error: "public_key не является валидным base64" }, 400);
  }

  try {
    const regRes = await fetch(`${CF_BASE}/reg`, {
      method: "POST",
      headers: CF_HEADERS,
      body: JSON.stringify({
        key: await throwawayX25519PubB64(),
        key_type: "curve25519",
        tunnel_type: "wireguard",
        fcm_token: "",
        install_id: "",
        locale: "en_US",
        model: "PC",
        os_version: "",
        serial_number: randomHex16(),
        tos: new Date().toISOString(),
      }),
    });

    const regText = await regRes.text();
    if (!regRes.ok) {
      return jsonResp(
        { error: `Cloudflare /reg HTTP ${regRes.status}: ${regText.slice(0, 200)}` },
        502
      );
    }

    const regRaw = JSON.parse(regText);
    const regData = regRaw.result ?? regRaw;
    if (!regData.id || !regData.token) {
      return jsonResp({ error: "Cloudflare /reg не вернул id/token" }, 502);
    }

    const patchRes = await fetch(`${CF_BASE}/reg/${encodeURIComponent(regData.id)}`, {
      method: "PATCH",
      headers: {
        ...CF_HEADERS,
        Authorization: `Bearer ${regData.token}`,
      },
      body: JSON.stringify({
        key: cleanPub,
        key_type: "secp256r1",
        tunnel_type: "masque",
      }),
    });

    const patchText = await patchRes.text();
    if (!patchRes.ok) {
      return jsonResp(
        { error: `Cloudflare PATCH /reg HTTP ${patchRes.status}: ${patchText.slice(0, 200)}` },
        502
      );
    }

    const patchRaw = JSON.parse(patchText);
    const patchData = patchRaw.result ?? patchRaw;
    const cfg = patchData.config || {};
    const peer = (cfg.peers && cfg.peers[0]) || {};
    const ep = peer.endpoint || {};
    const addrs = (cfg.interface && cfg.interface.addresses) || {};

    const endpointPubKey = ensurePem(peer.public_key);
    if (!endpointPubKey) {
      return jsonResp({ error: "Cloudflare не вернул публичный ключ узла MASQUE" }, 502);
    }

    return jsonResp({
      endpoint_v4: stripPort(ep.v4) || "162.159.198.2",
      endpoint_v6: stripPort(ep.v6) || "",
      endpoint_pub_key: endpointPubKey,
      ipv4: addrs.v4 || "172.16.0.2",
      ipv6: addrs.v6 || "",
    });
  } catch (e) {
    return jsonResp({ error: e.message || String(e) }, 502);
  }
}
