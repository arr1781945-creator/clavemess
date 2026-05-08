# Clavemess

**Privacy-first B2C messaging platform with Post-Quantum Cryptography, anti-fraud, and zero-knowledge support.**

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                        Client (Mobile/Web)                   │
│  Hybrid KEM handshake │ AES-256-GCM encrypt │ ML-DSA-65 sign│
└──────────────┬───────────────────────────────────────────────┘
               │  WSS (WebSocket Secure) + JWT
               ▼
┌─────────────────────────────────────────────────────────────┐
│                    Nginx (TLS 1.3 termination)               │
└──────────────┬──────────────────────────────────────────────┘
               │
       ┌───────┴────────┐
       │                │
       ▼                ▼
┌─────────────┐  ┌─────────────────────────────────────────────┐
│  Django     │  │  Django Channels (Daphne ASGI)              │
│  REST API   │  │  ChatConsumer — E2EE WebSocket relay        │
│  (DRF)      │  │  ← hybrid KEM handshake on connect         │
└──────┬──────┘  │  ← ML-DSA-65 verify every message          │
       │         │  ← AES-256-GCM session encryption           │
       │         └────────────────────────────────────────────-┘
       │
       ├── PostgreSQL (encrypted fields, UUID PKs)
       ├── Redis (Celery broker, Channel Layer, rate-limit cache)
       ├── IPFS (encrypted media blobs, pinned by CID)
       └── C++ Crypto Engine (pybind11)
              ├── liboqs 0.15.0 (all PQC algorithms)
              ├── OpenSSL 3.x (AES-256-GCM, X25519, HKDF)
              └── Constant-time ops, secure memory zeroization
```

---

## Security Architecture

### Post-Quantum Cryptography (Algorithm Agility)

Every user selects their preferred PQC algorithms; defaults are applied server-side.

| Category | Default | Alternatives |
|---|---|---|
| **KEM** | ML-KEM-1024 | ML-KEM-512/768, FrodoKEM, BIKE, HQC, ClassicMcEliece |
| **Signature** | ML-DSA-65 | ML-DSA-44/87, Falcon-512/1024, SLH-DSA, MAYO-1/2/3/5, CROSS, OV, SNOVA |
| **Hybrid KEM** | X25519 + ML-KEM-1024 | BSI TR-02102-1 compliant |
| **Symmetric** | AES-256-GCM | ChaCha20-Poly1305 |
| **KDF** | HKDF-SHA512 | — |

### Anti-Fraud System

Every message is signed with ML-DSA-65 at the C++ level:

```
Sender:  payload → AES-256-GCM encrypt → sign with ML-DSA-65 → transmit
Server:  ML-DSA-65 verify → invalid? → FRAUD BLOCKED + FraudEvent logged
Client:  ML-DSA-65 verify (independently) → invalid? → show fraud warning
```

RBAC enforcement:

| Role | Can Send | Types | Flagged |
|---|---|---|---|
| `admin` | ✅ | All (text, media, file, admin_command) | No |
| `verified_user` | ✅ | text, media, file | No |
| `unverified_user` | ✅ | text only | ✅ Yes |
| `blocked` | ❌ | None | — |

### WebSocket E2EE Flow

```
1. Client connects WSS + JWT token
2. Server → Client: { type: "kem_handshake", pub_b64: "<X25519+ML-KEM-1024 pubkey>" }
3. Client → Server: { type: "kem_response",  ct_b64:  "<ciphertext bundle>" }
4. Both derive: session_key = HKDF-SHA512(x25519_ss || mlkem_ss)
5. All subsequent messages: AES-256-GCM(session_key, plaintext) + ML-DSA-65 sig
6. Server stores ONLY ciphertext — zero-knowledge relay
```

### Anti-Screenshot

> **OS-level screenshots cannot be fully prevented by the server.**

Two countermeasures are deployed:

1. **HTTP headers** — `Cache-Control: no-store`, `CSP: media-src 'none'` prevent browser caching and external media embeds.
2. **Forensic watermarking** — every image/video is stamped with a unique `watermark_id = SHA-256(sender_id || recipient_id || timestamp)`. Visible + LSB steganographic marks allow forensic identification of the leaking party after a leak occurs.

---

## Project Structure

```
clavemess/
├── crypto_engine/              # C++ PQC library
│   ├── include/                # Headers
│   │   ├── pqc_engine.hpp      # KEM + Sig (liboqs 0.15.0)
│   │   ├── symmetric.hpp       # AES-256-GCM, ChaCha20, HKDF
│   │   ├── hybrid_kem.hpp      # X25519 + ML-KEM-1024
│   │   ├── anti_fraud.hpp      # ML-DSA-65 per-message signing
│   │   ├── zk_engine.hpp       # Fiat-Shamir ZK proofs
│   │   └── secure_memory.hpp   # SecureBuffer, zeroization
│   ├── src/                    # Implementations
│   ├── bindings/               # pybind11 Python bindings
│   ├── tests/                  # C++ unit tests
│   └── CMakeLists.txt
│
├── apps/
│   ├── crypto_bridge/          # Python wrappers for C++ module
│   ├── users/                  # Auth, FIDO2, RBAC, GDPR
│   ├── messaging/              # E2EE chat, WebSocket consumer
│   ├── anti_fraud/             # Fraud event models + detector
│   ├── zk_layer/               # ZK proof service
│   ├── ipfs_storage/           # Encrypted IPFS media client
│   ├── compliance/             # Audit log, GDPR, retention
│   └── api/                    # URL routing, exceptions, media views
│
├── clavemess/                  # Django project package
│   ├── settings.py
│   ├── urls.py
│   ├── asgi.py                 # Django Channels ASGI app
│   ├── celery.py
│   └── pqc_config.py           # Algorithm agility config
│
├── docker-compose.yml
├── Dockerfile
├── Dockerfile.crypto           # Builds C++ engine (liboqs + pybind11)
└── nginx.conf
```

---

## Quick Start

### 1. Clone and configure

```bash
git clone https://github.com/yourorg/clavemess.git
cd clavemess
cp .env.example .env
# Edit .env — set DJANGO_SECRET_KEY, database passwords, JWT key, etc.
```

### 2. Build and launch

```bash
# Build crypto engine + Django app
docker compose build

# Start all services
docker compose up -d

# Check health
curl http://localhost:8000/api/health/
```

### 3. Initial setup

```bash
# Run migrations
docker compose exec web python manage.py migrate

# Create superuser
docker compose exec web python manage.py createsuperuser

# Collect static files
docker compose exec web python manage.py collectstatic --noinput
```

---

## Building the Crypto Engine (standalone)

```bash
# Install liboqs 0.15.0
git clone --branch 0.15.0 https://github.com/open-quantum-safe/liboqs.git
cd liboqs
cmake -B build -DCMAKE_BUILD_TYPE=Release -DOQS_USE_OPENSSL=ON \
      -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON
cmake --build build --parallel $(nproc)
sudo cmake --install build
cd ..

# Build clavemess_crypto.so
cmake -B crypto_engine/build -S crypto_engine -DCMAKE_BUILD_TYPE=Release
cmake --build crypto_engine/build --parallel $(nproc)

# Run C++ tests
cd crypto_engine/build
ctest --output-on-failure
```

---

## API Reference

### Authentication

```bash
# Register
POST /api/v1/users/register/
{ "email": "alice@example.com", "password": "...", "password_confirm": "...", "gdpr_consent": true }

# Login (email + password → JWT)
POST /api/v1/auth/token/
{ "email": "alice@example.com", "password": "..." }

# Refresh token
POST /api/v1/auth/token/refresh/
{ "refresh": "<refresh_token>" }
```

### FIDO2 MFA

```bash
# Begin registration
GET /api/v1/users/mfa/register/begin/       → PublicKeyCredentialCreationOptions

# Complete registration
POST /api/v1/users/mfa/register/complete/   + WebAuthn credential

# Begin authentication
POST /api/v1/users/mfa/authenticate/begin/  { "email": "alice@example.com" }

# Complete authentication → JWT
POST /api/v1/users/mfa/authenticate/complete/ + WebAuthn assertion
```

### Messaging

```bash
# Open or create DM channel
POST /api/v1/channels/dm/
{ "recipient_id": "<uuid>" }

# Create group channel
POST /api/v1/channels/
{ "name": "team-alpha", "member_ids": ["<uuid>", "<uuid>"] }

# Message history (ciphertext)
GET /api/v1/channels/<channel_id>/messages/?before_ms=<timestamp>

# Get channel member public keys (for key exchange)
GET /api/v1/channels/<channel_id>/members/

# Upload encrypted media
POST /api/v1/media/upload/    (multipart: file, recipient_id, channel_id)

# Download encrypted media blob
GET /api/v1/media/<cid>/
```

### WebSocket (chat)

```
wss://yourdomain.com/ws/chat/<channel_id>/?token=<jwt>
```

Message format:
```json
{
  "type": "message",
  "payload_b64": "<base64 AES-256-GCM ciphertext>",
  "signature_b64": "<base64 ML-DSA-65 signature>",
  "timestamp_ms": 1700000000000,
  "message_type": "text",
  "sender_role": "verified_user"
}
```

---

## GDPR

```bash
# Data export (Art. 20 — portability)
POST /api/v1/users/gdpr/export/

# Right to erasure (Art. 17)
POST /api/v1/users/gdpr/erasure/
{ "password": "...", "confirm": true }
```

Erasure pipeline (24h delayed):
- Messages: payload zeroed, soft-deleted
- IPFS media: unpinned (garbage collected)
- PQC keys: deleted
- User record: pseudonymised (email hashed)
- Audit logs: FK set null, email hashed (records retained per Art. 17(3)(b))
- Fraud events: FK set null (records retained)

---

## Security Checklist (Production)

- [ ] Replace `os.urandom(32)` file encryption key with KMS-derived key
- [ ] Configure SSL certificates in `nginx.conf`
- [ ] Set `DJANGO_SECRET_KEY` to a 50+ char random string
- [ ] Set `JWT_SIGNING_KEY` to a separate 256-bit random key
- [ ] Set `POSTGRES_PASSWORD` to a strong password
- [ ] Set `FIDO2_RP_ID` to your actual domain
- [ ] Set `CORS_ALLOWED_ORIGINS` to your frontend origin only
- [ ] Enable `SECURE_SSL_REDIRECT=True`
- [ ] Configure SMTP for email verification
- [ ] Set `SENTRY_DSN` for error monitoring
- [ ] Review `AXES_FAILURE_LIMIT` and `AXES_COOLOFF_TIME`
- [ ] Set `DATA_RETENTION_DAYS` per your privacy policy

---

## Technology Stack

| Layer | Technology |
|---|---|
| PQC Algorithms | liboqs 0.15.0 |
| Classical Crypto | OpenSSL 3.x |
| Python Bindings | pybind11 |
| Web Framework | Django 5.x + DRF |
| WebSockets | Django Channels 4.x + Daphne |
| Database | PostgreSQL 16 |
| Cache / Broker | Redis 7 |
| Task Queue | Celery 5.x |
| Auth | JWT (SimpleJWT) + OAuth2 (allauth) + FIDO2 |
| RBAC | django-guardian |
| Rate Limiting | Django Axes |
| Security Headers | django-csp |
| Decentralised Storage | IPFS (kubo) |
| Containerisation | Docker + Compose |
| Reverse Proxy | Nginx |

---

## License

Proprietary — All rights reserved. Contact hello@clavemess.io for licensing.
