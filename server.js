import express from "express";
import { createServer } from "http";
import { WebSocketServer, WebSocket } from "ws";
import crypto from "crypto";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

const app = express();
const server = createServer(app);
const wss = new WebSocketServer({ server, path: "/ws" });

const PORT = process.env.WEBAPP_PORT || process.env.PORT || 8080;
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "";
const GATEWAY_URL = process.env.OPENCLAW_GATEWAY_URL || "";
const GATEWAY_TOKEN = process.env.OPENCLAW_GATEWAY_TOKEN || "";

// --- Telegram initData validation ---
function validateTelegramAuth(initData) {
  if (!BOT_TOKEN) return { valid: false };
  try {
    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    if (!hash) return { valid: false };
    params.delete("hash");

    const pairs = [...params.entries()].sort(([a], [b]) =>
      a.localeCompare(b)
    );
    const dataCheckString = pairs.map(([k, v]) => `${k}=${v}`).join("\n");

    const secretKey = crypto
      .createHmac("sha256", "WebAppData")
      .update(BOT_TOKEN)
      .digest();
    const computed = crypto
      .createHmac("sha256", secretKey)
      .update(dataCheckString)
      .digest("hex");

    if (computed !== hash) return { valid: false };

    const user = params.get("user");
    return { valid: true, user: user ? JSON.parse(user) : null };
  } catch {
    return { valid: false };
  }
}

// --- Static files ---
app.use(express.static(join(__dirname, "public")));
app.use(express.json());

// --- Auth endpoint ---
app.post("/api/auth", (req, res) => {
  const { initData } = req.body;
  if (!initData) return res.status(400).json({ error: "Missing initData" });

  const result = validateTelegramAuth(initData);
  if (!result.valid) return res.status(401).json({ error: "Invalid auth" });

  // Issue a simple session token (HMAC of user ID + timestamp)
  const ts = Date.now();
  const sessionToken = crypto
    .createHmac("sha256", GATEWAY_TOKEN || "fallback-key")
    .update(`${result.user?.id}:${ts}`)
    .digest("hex");

  res.json({
    ok: true,
    user: result.user,
    sessionToken,
    ts,
  });
});

// --- Validate session token ---
function validateSession(token, userId, ts) {
  if (!token || !userId || !ts) return false;
  const expected = crypto
    .createHmac("sha256", GATEWAY_TOKEN || "fallback-key")
    .update(`${userId}:${ts}`)
    .digest("hex");
  return token === expected;
}

// --- WebSocket bridge: Client <-> OpenClaw Gateway ---
wss.on("connection", (clientWs, req) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const sessionToken = url.searchParams.get("token");
  const userId = url.searchParams.get("userId");
  const ts = url.searchParams.get("ts");

  if (!validateSession(sessionToken, userId, ts)) {
    clientWs.close(4001, "Unauthorized");
    return;
  }

  console.log(`[ws] Client connected: user ${userId}`);

  // Connect to OpenClaw gateway
  let gatewayWs = null;
  let connected = false;
  let reqCounter = 0;

  function connectToGateway() {
    if (!GATEWAY_URL) {
      clientWs.send(
        JSON.stringify({
          type: "error",
          message: "Gateway URL not configured",
        })
      );
      return;
    }

    const gwUrl = GATEWAY_URL.replace(/^http/, "ws");
    gatewayWs = new WebSocket(gwUrl);

    gatewayWs.on("open", () => {
      console.log(`[gw] Connected to OpenClaw gateway`);
      // Send connect handshake
      const connectFrame = {
        type: "req",
        id: `connect-${++reqCounter}`,
        method: "connect",
        params: {
          minProtocol: 1,
          maxProtocol: 1,
          client: {
            id: `telegram-miniapp-${userId}`,
            displayName: `Telegram User ${userId}`,
            version: "1.0.0",
            platform: "web",
            mode: "browser",
          },
          auth: { token: GATEWAY_TOKEN },
        },
      };
      gatewayWs.send(JSON.stringify(connectFrame));
    });

    gatewayWs.on("message", (data) => {
      try {
        const frame = JSON.parse(data.toString());

        // Forward hello-ok to client as connected
        if (frame.type === "res" && frame.ok && frame.payload?.type === "hello-ok") {
          connected = true;
          clientWs.send(
            JSON.stringify({
              type: "connected",
              server: frame.payload.server,
              features: frame.payload.features,
            })
          );
          return;
        }

        // Forward chat events to client
        if (frame.type === "event" && frame.event === "chat") {
          clientWs.send(
            JSON.stringify({
              type: "chat",
              payload: frame.payload,
            })
          );
          return;
        }

        // Forward send responses
        if (frame.type === "res") {
          clientWs.send(
            JSON.stringify({
              type: "response",
              id: frame.id,
              ok: frame.ok,
              payload: frame.payload,
              error: frame.error,
            })
          );
        }

        // Forward other events
        if (frame.type === "event") {
          clientWs.send(JSON.stringify({ type: "event", event: frame.event, payload: frame.payload }));
        }
      } catch (e) {
        console.error("[gw] Parse error:", e.message);
      }
    });

    gatewayWs.on("close", (code, reason) => {
      console.log(`[gw] Disconnected: ${code} ${reason}`);
      connected = false;
      clientWs.send(JSON.stringify({ type: "disconnected" }));
    });

    gatewayWs.on("error", (err) => {
      console.error("[gw] Error:", err.message);
      clientWs.send(
        JSON.stringify({ type: "error", message: "Gateway connection error" })
      );
    });
  }

  connectToGateway();

  // Handle messages from client
  clientWs.on("message", (data) => {
    try {
      const msg = JSON.parse(data.toString());

      if (msg.type === "send" && connected && gatewayWs) {
        const sendFrame = {
          type: "req",
          id: `send-${++reqCounter}`,
          method: "chat.send",
          params: {
            sessionKey: msg.sessionKey || "main:aidar",
            message: msg.message,
            idempotencyKey: `tg-${userId}-${Date.now()}-${reqCounter}`,
            deliver: false,
          },
        };
        gatewayWs.send(JSON.stringify(sendFrame));
        // Echo back the request ID so client can track
        clientWs.send(
          JSON.stringify({ type: "sent", id: sendFrame.id })
        );
      }
    } catch (e) {
      console.error("[ws] Client message error:", e.message);
    }
  });

  clientWs.on("close", () => {
    console.log(`[ws] Client disconnected: user ${userId}`);
    if (gatewayWs) gatewayWs.close();
  });
});

// --- Catch-all for SPA ---
app.get("*", (req, res) => {
  res.sendFile(join(__dirname, "public", "index.html"));
});

server.listen(PORT, () => {
  console.log(`OpenClaw Telegram Mini App running on port ${PORT}`);
  console.log(`Gateway: ${GATEWAY_URL || "(not configured)"}`);
});
