/**
 * API SERVICE (Resource Server) - RS256 + JWKS (minimal)
 *
 * Key points:
 * - NO shared secret with Auth.
 * - Fetches public keys via JWKS.
 * - Uses kid from token header to select the right public key.
 *
 * Verification pipeline:
 * 1) Extract Bearer token
 * 2) jwtVerify(token, RemoteJWKS, { issuer, audience, algorithms })
 * 3) Attach req.user
 * 4) Enforce RBAC
 */

import "dotenv/config";
import express from "express";
import { jwtVerify, createRemoteJWKSet } from "jose";

const {
    API_PORT = 3002,
    JWT_ISSUER = "auth-service",
    JWT_AUDIENCE = "api-service",
    JWKS_URL = "http://auth-service:3001/jwks.json"
} = process.env;

// Remote JWKS resolver (with built-in caching)
const JWKS = createRemoteJWKSet(new URL(JWKS_URL));

const app = express();
app.use(express.json());

console.log(`[api] startup RS256 verifier`);
console.log(`[api] expected issuer=${JWT_ISSUER}`);
console.log(`[api] expected audience=${JWT_AUDIENCE}`);
console.log(`[api] jwks_url=${JWKS_URL}`);

app.get("/health", (req, res) =>
    res.json({ status: "ok", service: "api" })
);

// ---- Auth middleware ----
async function auth(req, res, next) {
    const header = req.headers.authorization || "";
    const [type, token] = header.split(" ");

    if (type !== "Bearer" || !token) {
        return res.status(401).json({ error: "missing bearer token" });
    }

    try {
        const { payload } = await jwtVerify(token, JWKS, {
            issuer: JWT_ISSUER,
            audience: JWT_AUDIENCE,
            algorithms: ["RS256"]
        });

        req.user = {
            id: payload.sub,
            role: payload.role
        };

        return next();
    } catch (err) {
        return res.status(401).json({ error: "invalid or expired token" });
    }
}

// ---- RBAC middleware ----
const ROLE_ORDER = ["user", "moderator", "admin"];

function requireRole(minRole) {
    return (req, res, next) => {
        const userRole = req.user?.role;
        if (!userRole) {
            return res.status(401).json({ error: "unauthenticated" });
        }

        const userIdx = ROLE_ORDER.indexOf(userRole);
        const minIdx = ROLE_ORDER.indexOf(minRole);

        if (userIdx === -1 || minIdx === -1) {
            return res.status(403).json({ error: "role not recognized" });
        }

        if (userIdx < minIdx) {
            return res.status(403).json({ error: `requires ${minRole}` });
        }

        return next();
    };
}

// ---- Demo routes ----
app.get("/public", (req, res) => {
    res.json({ message: "Public endpoint: no auth required." });
});

app.get("/me", auth, (req, res) => {
    res.json({ message: "Authenticated endpoint.", user: req.user });
});

app.get("/moderator-zone", auth, requireRole("moderator"), (req, res) => {
    res.json({ message: "Moderator or Admin access granted.", user: req.user });
});

app.get("/admin-zone", auth, requireRole("admin"), (req, res) => {
    res.json({ message: "Admin access granted.", user: req.user });
});

app.listen(Number(API_PORT), () => {
    console.log(`[api] listening on ${API_PORT}`);
});
