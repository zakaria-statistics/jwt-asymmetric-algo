# WORKFLOW.md — Node JWT RBAC Mini (RS256 + JWKS)

This file documents the **full workflow** for the minimal project:
- **DB**
- **Auth Service (Issuer)**
- **API Service (Resource Server)**
- **Client**
- **Actions done**
- **Creations done (schemas, keys, tokens, runtime objects)**

Scope:
- Asymmetric JWT signing (**RS256**)
- Public key distribution via **JWKS**
- Role-based access control (**user < moderator < admin**)

---

## 0) Players and Responsibilities

### 0.1 Client
- Sends credentials to Auth.
- Stores Access Token.
- Calls API with `Authorization: Bearer <token>`.

### 0.2 Auth Service (Issuer)
- Validates credentials against DB.
- Determines role.
- Builds and **signs** JWT using **private key**.
- Exposes **JWKS** with **public key**.

### 0.3 API Service (Resource Server)
- Receives JWT from client.
- Fetches **JWKS** from Auth (and caches it).
- Verifies JWT signature + claims.
- Enforces RBAC.

### 0.4 Database
- Stores users, password hashes, and roles.

---

## 1) Pre-runtime Setup (Creation Timeline)

### 1.1 DB Creation
**Action**
- PostgreSQL container starts.
- Runs `db/init.sql`.

**Creates**
- `users` table:
  - `id`
  - `email`
  - `password_hash`
  - `role`
  - `created_at`

**Result**
- Persistent storage for identity + authorization data.

---

### 1.2 Auth Service Startup
**Action**
- Auth container starts.
- Loads config from environment:
  - `JWT_ISSUER`
  - `JWT_AUDIENCE`
  - `JWT_ACCESS_TTL`

**Creates**
- **RSA keypair** at startup (demo behavior):
  - **Private key** (kept internal)
  - **Public key**
- A `kid` identifier for the key.

**Derives**
- **JWKS object** containing only the public key:
  - `{ kty, n, e, kid, use: "sig", alg: "RS256" }`

**Exposes**
- `GET /jwks.json` → returns `{ keys: [publicKeyJwk] }`

**Security intent**
- API can verify tokens without any shared secret.

---

### 1.3 API Service Startup
**Action**
- API container starts.
- Loads verifier config:
  - `JWT_ISSUER` (expected)
  - `JWT_AUDIENCE` (expected)
  - `JWKS_URL`

**Creates**
- A **Remote JWKS resolver** (with caching):
  - Will fetch keys when needed.

**Important**
- No keys are created in API.
- API never receives the private key.

---

## 2) Runtime Workflow — Registration

### 2.1 Client → Auth: Register
**Request**
- `POST /auth/register`
- Body:
  ```json
  { "email": "...", "password": "...", "role": "user|moderator|admin" }
