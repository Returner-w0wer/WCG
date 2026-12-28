import { generateKeyPairSync, randomBytes } from "node:crypto";

const CF_BASE = "https://api.cloudflareclient.com/v0a4471";
const CF_HEADERS = {
  "User-Agent": "WARP for Android",
  "CF-Client-Version": "a-6.35-4471",
  "Content-Type": "application/json; charset=UTF-8",
};

function throwawayX25519PubB64() {
  const { publicKey } = generateKeyPairSync("x25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  return spki.subarray(spki.length - 32).toString("base64");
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

/**
 * Принимает только ПУБЛИЧНЫЙ ECDSA P-256 SPKI DER ключ в base64.
 * Приватный ключ клиента сюда никогда не отправляется.
 */
export async function registerMasquePublicKey(publicKeyB64) {
  if (typeof publicKeyB64 !== "string" || !publicKeyB64.trim()) {
    throw new Error("Отсутствует public_key");
  }
  const cleanPub = publicKeyB64.trim();
  const der = Buffer.from(cleanPub, "base64");
  if (der.length < 60 || der.length > 150) {
    throw new Error("Некорректный формат ECDSA P-256 SPKI public_key");
  }

  const regBody = {
    key: throwawayX25519PubB64(),
    key_type: "curve25519",
    tunnel_type: "wireguard",
    fcm_token: "",
    install_id: "",
    locale: "en_US",
    model: "PC",
    os_version: "",
    serial_number: randomBytes(8).toString("hex"),
    tos: new Date().toISOString(),
  };

  const regRes = await fetch(`${CF_BASE}/reg`, {
    method: "POST",
    headers: CF_HEADERS,
    body: JSON.stringify(regBody),
  });
  const regText = await regRes.text();
  if (!regRes.ok) {
    throw new Error(`Cloudflare /reg HTTP ${regRes.status}: ${regText.slice(0, 200)}`);
  }

  const regRaw = JSON.parse(regText);
  const regData = regRaw.result ?? regRaw;
  const id = regData.id;
  const token = regData.token;
  if (!id || !token) {
    throw new Error("Cloudflare /reg не вернул id/token");
  }

  const patchRes = await fetch(`${CF_BASE}/reg/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: {
      ...CF_HEADERS,
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      key: cleanPub,
      key_type: "secp256r1",
      tunnel_type: "masque",
    }),
  });
  const patchText = await patchRes.text();
  if (!patchRes.ok) {
    throw new Error(`Cloudflare PATCH /reg HTTP ${patchRes.status}: ${patchText.slice(0, 200)}`);
  }

  const patchRaw = JSON.parse(patchText);
  const patchData = patchRaw.result ?? patchRaw;
  const cfg = patchData.config || {};
  const peer = (cfg.peers && cfg.peers[0]) || {};
  const ep = peer.endpoint || {};
  const addrs = (cfg.interface && cfg.interface.addresses) || {};

  const endpointV4 = stripPort(ep.v4) || "162.159.198.2";
  const endpointV6 = stripPort(ep.v6) || "";
  const endpointPubKey = ensurePem(peer.public_key);
  if (!endpointPubKey) {
    throw new Error("Cloudflare не вернул публичный ключ узла MASQUE");
  }

  return {
    endpoint_v4: endpointV4,
    endpoint_v6: endpointV6,
    endpoint_pub_key: endpointPubKey,
    ipv4: addrs.v4 || "172.16.0.2",
    ipv6: addrs.v6 || "",
  };
}

// Обработчик для Vercel Serverless Functions (/api/register)
export default async function handler(req, res) {
  const origin = process.env.ALLOWED_ORIGIN || "*";
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  if (req.method !== "POST") {
    res.status(405).json({ error: "Method Not Allowed" });
    return;
  }

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const data = await registerMasquePublicKey(body.public_key);
    res.status(200).json(data);
  } catch (e) {
    res.status(502).json({ error: e.message || String(e) });
  }
}
