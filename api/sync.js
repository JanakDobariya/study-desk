// Stores one encrypted blob per desk. The browser encrypts before sending, so this only sees scrambled text.
// Who may read/write: whoever knows the token, which comes from the desk password. Storage path = sha256(token).
import { put, head } from "@vercel/blob";
import { createHash } from "node:crypto";

const ORIGINS = ["https://janakdobariya.github.io"];
const MAX = 3 * 1024 * 1024;

export default async function handler(req, res) {
  const o = req.headers.origin;
  if (o && (ORIGINS.includes(o) || /\.vercel\.app$/.test(new URL(o).hostname))) res.setHeader("Access-Control-Allow-Origin", o);
  res.setHeader("Access-Control-Allow-Headers", "content-type,x-desk-token");
  res.setHeader("Access-Control-Allow-Methods", "GET,PUT,OPTIONS");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  const token = String(req.headers["x-desk-token"] || "");
  if (!/^[0-9a-f]{64}$/.test(token)) return res.status(401).json({ error: "bad token" });
  const path = "desk/" + createHash("sha256").update(token).digest("hex") + ".json";
  try {
    if (req.method === "GET") {
      let meta; try { meta = await head(path); } catch { return res.status(404).json({ error: "none" }); }
      const r = await fetch(meta.url + "?v=" + Date.now(), { cache: "no-store" });
      if (!r.ok) return res.status(404).json({ error: "none" });
      return res.status(200).setHeader("content-type", "application/json").send(await r.text());
    }
    if (req.method === "PUT") {
      const body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      if (!body || body.length > MAX) return res.status(413).json({ error: "too big" });
      const j = JSON.parse(body);
      if (typeof j.t !== "number" || typeof j.iv !== "string" || typeof j.data !== "string") return res.status(400).json({ error: "bad body" });
      await put(path, body, { access: "public", addRandomSuffix: false, allowOverwrite: true, contentType: "application/json", cacheControlMaxAge: 60 });
      return res.status(200).json({ ok: true, t: j.t });
    }
    res.status(405).end();
  } catch (e) { res.status(500).json({ error: String(e.message || e) }); }
}
