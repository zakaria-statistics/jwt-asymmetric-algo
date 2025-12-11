/**
 * AUTH SERVICE (Issuer) - RS256 + JWKS (minimal)
 *
 * Key points:
 * - Uses ASYMMETRIC crypto (RSA).
 * - Private key stays ONLY in auth service.
 * - Public key is exposed via JWKS at /jwks.json.
 * - Tokens include header: { alg: "RS256", kid: "<id>" }
 *
 * For learning simplicity:
 * - This demo generates a fresh RSA keypair at startup.
 *   (In production you load keys from KMS/Vault or files.)
 */

import "dotenv/config";
import express from "express";
import bcrypt from "bcryptjs";
import { Pool } from "pg";
import { generateKeyPairSync } from "crypto";
import {
    importPKCS8,
    importSPKI,
    exportJWK,
    SignJWT
} from "jose";

const {
    AUTH_PORT = 3001,
    POSTGRES_USER,
    POSTGRES_PASSWORD,
    POSTGRES_DB,
    POSTGRES_HOST,
    POSTGRES_PORT = 5432,
    JWT_ISSUER = "auth-service",
    JWT_AUDIENCE = "api-service",
    JWT_ACCESS_TTL = "15m"
} = process.env;

const ALLOWED_ROLES = new Set(["user", "moderator", "admin"]);

// -------------------- DB --------------------
const pool = new Pool({
    user: POSTGRES_USER,
    password: POSTGRES_PASSWORD,
    database: POSTGRES_DB,
    host: POSTGRES_HOST,
    port: Number(POSTGRES_PORT)
});

// -------------------- KEY GENERATION --------------------
const kid = `kid-${Date.now()}`;

// Generate PEM keys
const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

// Convert to KeyLike for jose
const publicKeyLike = await importSPKI(publicKey, "RS256");
const privateKeyLike = await importPKCS8(privateKey, "RS256");

console.log("[auth] generated new RSA keypair pubkey", publicKey);

// Build JWKS response (public only)
const jwk = await exportJWK(publicKeyLike);
const jwkWithMeta = {
    ...jwk,
    kid,
    use: "sig",
    alg: "RS256"
};

// -------------------- APP --------------------
const app = express();
app.use(express.json());

console.log(`[auth] startup RS256`);
console.log(`[auth] issuer=${JWT_ISSUER}`);
console.log(`[auth] audience=${JWT_AUDIENCE}`);
console.log(`[auth] accessTtl=${JWT_ACCESS_TTL}`);
console.log(`[auth] jwks endpoint=/jwks.json`);
console.log(`[auth] kid=${kid} (demo key generated at startup)`);

app.get("/health", (req, res) =>
    res.json({ status: "ok", service: "auth" })
);

/**
 * JWKS endpoint
 * The API will call this to get the public key.
 */
app.get("/jwks.json", (req, res) => {
    res.json({ keys: [jwkWithMeta] });
});

/**
 * Sign access token with RS256 private key.
 * Claims include role so API can enforce RBAC.
 */
async function signAccessToken(user) {
    const now = Math.floor(Date.now() / 1000);

    return await new SignJWT({ role: user.role })
        .setProtectedHeader({ alg: "RS256", kid, typ: "JWT" })
        .setIssuer(JWT_ISSUER)
        .setAudience(JWT_AUDIENCE)
        .setSubject(String(user.id))
        .setIssuedAt(now)
        // jose accepts string durations like "15m"
        .setExpirationTime(JWT_ACCESS_TTL)
        .sign(privateKeyLike);
}

// -------------------- ROUTES --------------------

/**
 * POST /auth/register
 * Body: { email, password, role? }
 *
 * Demo note:
 * - Role on register is allowed for quick testing.
 * - In real systems: force "user" then elevate via admin flow.
 */
app.post("/auth/register", async (req, res) => {
    try {
        const { email, password, role } = req.body || {};
        if (!email || !password) {
            return res.status(400).json({ error: "email and password required" });
        }

        const finalRole = role && ALLOWED_ROLES.has(role) ? role : "user";
        const password_hash = await bcrypt.hash(password, 10);

        const result = await pool.query(
            `INSERT INTO users (email, password_hash, role)
       VALUES ($1, $2, $3)
       RETURNING id, email, role, created_at`,
            [email, password_hash, finalRole]
        );

        const user = result.rows[0];
        const access_token = await signAccessToken(user);

        return res.status(201).json({ user, access_token });
    } catch (err) {
        if (String(err.message).includes("duplicate key")) {
            return res.status(409).json({ error: "email already exists" });
        }
        return res.status(500).json({ error: "server error" });
    }
});

/**
 * POST /auth/login
 * Body: { email, password }
 */
app.post("/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body || {};
        if (!email || !password) {
            return res.status(400).json({ error: "email and password required" });
        }

        const result = await pool.query(
            `SELECT id, email, password_hash, role
       FROM users
       WHERE email = $1`,
            [email]
        );

        const user = result.rows[0];
        if (!user) {
            return res.status(401).json({ error: "invalid credentials" });
        }

        const ok = await bcrypt.compare(password, user.password_hash);
        if (!ok) {
            return res.status(401).json({ error: "invalid credentials" });
        }

        const access_token = await signAccessToken(user);

        return res.json({
            user: { id: user.id, email: user.email, role: user.role },
            access_token
        });
    } catch (err) {
        return res.status(500).json({ error: "server error" });
    }
});

app.listen(Number(AUTH_PORT), () => {
    console.log(`[auth] listening on ${AUTH_PORT}`);
});
