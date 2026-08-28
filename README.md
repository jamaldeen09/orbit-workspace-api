# Orbit Workspace API 🚀

[![FastAPI](https://img.shields.io/badge/FastAPI-0.141.1-009688.svg?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-AsyncPG-4169E1.svg?style=flat-square&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Redis](https://img.shields.io/badge/Upstash-Redis-FF4438.svg?style=flat-square&logo=redis&logoColor=white)](https://upstash.com/)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0-D71F00.svg?style=flat-square&logo=sqlalchemy&logoColor=white)](https://www.sqlalchemy.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE.md)

**Orbit Workspace API** is a high-performance, asynchronous backend authentication and user management service built with **FastAPI**, **SQLAlchemy (AsyncPG)**, **Upstash Redis**, and **Cloudinary**. Designed with security and scalability in mind, it provides passwordless email OTP verification, Google OAuth 2.0 integration, a dual-token JWT lifecycle (Access + Hashed Refresh Tokens), session caching, and secure media uploads.

---

## 📑 Table of Contents

- [Overview & Architecture](#-overview--architecture)
- [Key Features](#-key-features)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Database Schema](#-database-schema)
- [Getting Started](#-getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Environment Configuration](#environment-configuration)
- [Running the Application](#-running-the-application)
- [API Reference](#-api-reference)
  - [Authentication Endpoints (`/api/v1/auth`)](#authentication-endpoints-apiv1auth)
  - [User & Onboarding Endpoints (`/api/v1/users`)](#user--onboarding-endpoints-apiv1users)
  - [Media Upload Endpoints (`/api/v1`)](#media-upload-endpoints-apiv1)
- [Interactive API Documentation](#-interactive-api-documentation)
- [Security Highlights](#-security-highlights)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🏗 Overview & Architecture

The service coordinates authentication state, sessions, and user profiles across a multi-tier architecture:

```
                      ┌──────────────────────────────────────────────┐
                      │              Client Application              │
                      └──────┬──────────────────▲────────────────────┘
                             │                  │
                      HTTPS  │                  │  JSON / Tokens / Redirects
                             ▼                  │
               ┌────────────────────────────────┴──────────────────┐
               │              FastAPI Application                  │
               │  ┌──────────────────────────────────────────────┐ │
               │  │  Middleware: Starlette Session, CORS, Errors │ │
               │  └──────────────────────────────────────────────┘ │
               │  ┌──────────────────────────────────────────────┐ │
               │  │  Routers: Auth, Users, Media Uploads         │ │
               │  └───────┬──────────────┬──────────────┬────────┘ │
               └──────────┼──────────────┼──────────────┼──────────┘
                          │              │              │
             Async Queries│   OTP / TTL  │  File Stream │  Transactional
                          ▼   Cache      ▼              ▼  Emails
    ┌───────────────────────┐ ┌───────────────┐ ┌───────────────┐ ┌───────────────┐
    │  PostgreSQL Database  │ │ Upstash Redis │ │  Cloudinary   │ │  Resend API   │
    │  - users              │ │ - OTP codes   │ │ - User Avatars│ │ - OTP Delivery│
    │  - sessions           │ │ - Session TTL │ │ - Media Assets│ │   with Retry  │
    └───────────────────────┘ └───────────────┘ └───────────────┘ └───────────────┘
```

### Architecture Highlights:
1. **Passwordless OTP Flow**: Generates cryptographically secure 6-digit OTPs cached in Upstash Redis (10-minute TTL) and dispatches them via Resend asynchronously in background tasks with exponential backoff.
2. **Dual-Token Session Strategy**:
   - **Access Token**: Short-lived (15 minutes), containing encoded user claims and session ID. Verified against Redis cache to minimize database hits.
   - **Refresh Token**: Long-lived (7 days), stored as a SHA-256 cryptographic hash in PostgreSQL with composite indexing (`idx_token_hash_id`).
3. **Session Re-hydration & Cache Invalidation**: Active sessions are cached in Redis with TTLs aligned to access tokens. Session revocation (logout / token rotation) cleans up both the persistence layer and Redis cache.
4. **Onboarding Enforcement**: Middleware-level validation verifies that users have completed initial profile configuration before allowing access to restricted endpoints.

---

## ✨ Key Features

- **🔐 Passwordless Authentication**: Seamless email-based OTP login and signup.
- **🌐 Google OAuth 2.0 / OpenID Connect**: Integrated social authentication with Authlib and Starlette session management.
- **⚡ High Performance**: Fully asynchronous architecture using `asyncpg`, `asyncio`, and `upstash-redis`.
- **🛡️ Secure Token Lifecycle**: JWT tokens signed with separate access/refresh secrets, constant-time hash comparisons, and hashed database storage.
- **🖼️ Media Asset Management**: Stream-validated image uploads to Cloudinary with file-type checks, 5MB file-size limits, and user-scoped cloud storage folders.
- **📬 Resilient Email Delivery**: Asynchronous OTP email dispatch using Resend with built-in retry and exponential backoff.
- **🚦 Standardized Error Handling**: Uniform JSON error responses for Pydantic validation errors (`422`), database disconnects (`503`), schema mismatches (`500`), and authorization failures (`401`/`403`).

---

## 💻 Tech Stack

| Category | Technology / Library | Description |
| :--- | :--- | :--- |
| **Framework** | [FastAPI](https://fastapi.tiangolo.com/) | Modern, high-performance web framework for building APIs with Python 3.10+ |
| **Server** | [Uvicorn](https://www.uvicorn.org/) / [Starlette](https://www.starlette.io/) | Lightning-fast ASGI web server and toolkit |
| **Database ORM** | [SQLAlchemy 2.0](https://www.sqlalchemy.org/) | Async ORM and SQL toolkit |
| **Database Driver** | [AsyncPG](https://github.com/MagicStack/asyncpg) | Fast, asynchronous PostgreSQL database client library |
| **Cache Store** | [Upstash Redis](https://upstash.com/) (`upstash-redis`) | Serverless HTTP/REST Redis client for Python |
| **Authentication** | [PyJWT](https://pyjwt.readthedocs.io/) & [Authlib](https://authlib.org/) | JSON Web Token encoding/decoding and OAuth 2.0 / OpenID Connect |
| **Data Validation** | [Pydantic v2](https://docs.pydantic.dev/) | Data parsing, schema validation, and environment configuration |
| **Email Service** | [Resend](https://resend.com/) | Developer-first email delivery platform |
| **Media Storage** | [Cloudinary](https://cloudinary.com/) | Cloud storage, optimization, and media management |

---

## 📁 Project Structure

```text
orbit-workspace-api/
├── .env                       # Local environment variables (do not commit)
├── .gitignore                  # Git ignore patterns
├── LICENSE.md                  # MIT License
├── requirements.txt            # Python dependencies
└── app/
    ├── __init__.py
    ├── main.py                 # FastAPI application initialization & global exception handlers
    └── api/
        ├── __init__.py
        ├── core/               # Core configurations and database initializations
        │   ├── __init__.py
        │   ├── cloudinary.py   # Cloudinary SDK credentials configuration
        │   ├── database.py     # SQLAlchemy async engine, sessionmaker, and Base
        │   ├── env.py          # Environment variable validation via Pydantic
        │   ├── models.py       # PostgreSQL database models (User, Session)
        │   ├── oauth.py        # Google OAuth provider registration (Authlib)
        │   └── upstash.py      # Upstash Redis client instantiation
        ├── utils/              # Helper utilities and shared business logic
        │   ├── __init__.py
        │   ├── email.py        # Resend email dispatch with retry logic
        │   ├── upload.py       # File size/type validator & Cloudinary stream uploader
        │   └── validators.py   # Exception and Pydantic validation error formatters
        └── v1/                 # API Version 1 endpoints and services
            ├── __init__.py
            ├── api.py          # Root v1 router, image upload and deletion endpoints
            ├── auth/           # Authentication domain
            │   ├── __init__.py
            │   ├── router.py   # Endpoints: /signup, /login, /verify-otp, /google, /refresh, /session, /logout
            │   ├── schemas.py  # Auth Pydantic payloads, claims, and custom bearer handlers
            │   └── services.py # Core authentication logic, token generation, and session caching
            └── user/           # User profile domain
                ├── __init__.py
                ├── router.py   # Endpoints: /onboarding, /profile/me
                ├── schemas.py  # User update payloads & name sanitation validators
                └── services.py # Name sanitization and regex validation logic
```

---

## 🗄 Database Schema

The database is built on PostgreSQL using SQLAlchemy 2.0 async models:

### `users` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR` | `PRIMARY KEY`, Default UUID4 | Unique user identifier |
| `email` | `VARCHAR` | `UNIQUE`, `INDEX`, `NOT NULL` | User email address |
| `full_name` | `VARCHAR` | `NULLABLE` | Full name (set during onboarding) |
| `image` | `VARCHAR` | `NULLABLE` | Cloudinary avatar image URL |
| `created_at` | `TIMESTAMPTZ` | Server default `now()` | Timestamp of user creation |
| `updated_at` | `TIMESTAMPTZ` | Server default `now()` | Timestamp of last user update |

### `sessions` Table
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR` | `PRIMARY KEY`, Default UUID4 | Unique session identifier |
| `user_id` | `VARCHAR` | `FOREIGN KEY (users.id) ON DELETE CASCADE` | Associated user ID |
| `token_hash` | `VARCHAR` | `NULLABLE` | SHA-256 hash of the long-lived refresh token |
| `expires_at` | `TIMESTAMPTZ` | `NULLABLE` | Expiration timestamp of the session (7 days) |
| `user_agent` | `VARCHAR` | `NULLABLE` | Client browser User-Agent string |
| `ip_address` | `VARCHAR` | `NULLABLE` | Client IP address (extracts `x-forwarded-for`) |
| `created_at` | `TIMESTAMPTZ` | Server default `now()` | Session creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | Server default `now()` | Session update timestamp |

> **Indices**: Composite index `idx_token_hash_id` on `(token_hash, id)` for efficient refresh token lookups.

---

## 🚀 Getting Started

### Prerequisites

Ensure you have the following installed on your machine:
- **Python 3.10+**
- **PostgreSQL instance** (local or hosted, e.g. Neon, Supabase)
- **Upstash Redis database**
- **Resend account** (for sending emails)
- **Cloudinary account** (for image storage)
- **Google Cloud Console OAuth 2.0 Credentials**

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/jamaldeen09/orbit-workspace-api.git
   cd orbit-workspace-api
   ```

2. **Create and activate a virtual environment:**
   ```bash
   # On macOS/Linux:
   python3 -m venv .venv
   source .venv/bin/activate

   # On Windows:
   python -m venv .venv
   .venv\Scripts\activate
   ```

3. **Install dependencies:**
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

---

### Environment Configuration

Create a `.env` file in the project root by copying the template below:

```bash
# PostgreSQL Connection (AsyncPG dialect required)
DATABASE_URL="postgresql+asyncpg://<username>:<password>@<host>:<port>/<database_name>"

# JWT Secrets (Generate secure 64-char strings)
ACCESS_TOKEN_SECRET="your-super-secret-access-token-key"
REFRESH_TOKEN_SECRET="your-super-secret-refresh-token-key"
SESSION_SECRET="your-starlette-session-secret"

# Resend Email Service
RESEND_API_KEY="re_xxxxxxxxxxxxxxxxxxxxxxxx"

# Google OAuth 2.0
GOOGLE_CLIENT_ID="your-google-client-id.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET="your-google-client-secret"
GOOGLE_CALLBACK_URL="http://localhost:8000/api/v1/auth/google/callback"

# Cloudinary Media Storage
CLOUDINARY_CLOUD_NAME="your-cloudinary-cloud-name"
CLOUDINARY_API_KEY="your-cloudinary-api-key"
CLOUDINARY_API_SECRET="your-cloudinary-api-secret"

# Upstash Redis (Required by Redis.from_env())
UPSTASH_REDIS_REST_URL="https://your-upstash-instance.upstash.io"
UPSTASH_REDIS_REST_TOKEN="your-upstash-rest-token"
```

---

## 🏃 Running the Application

### Development Mode (with Auto-Reload)

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Production Mode

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

---

## 📡 API Reference

Base prefix: `/api/v1`

### Authentication Endpoints (`/api/v1/auth`)

| Method | Endpoint | Auth Required | Description |
| :--- | :--- | :---: | :--- |
| `POST` | `/auth/signup` | No | Sends an OTP code to the email address if not already registered. |
| `POST` | `/auth/login` | No | Sends an OTP code to the email address if the account exists. |
| `POST` | `/auth/verify-otp` | No | Verifies 6-digit OTP; provisions user/session and returns Access + Refresh tokens. |
| `GET` | `/auth/google` | No | Initiates Google OAuth 2.0 authorization redirect. |
| `GET` | `/auth/google/callback`| No | Handles Google OAuth callback, creates session, redirects client to frontend. |
| `GET` | `/auth/session` | Bearer Token | Retrieves active session claims from Redis/DB. |
| `POST` | `/auth/refresh` | `x-refresh-token` | Validates refresh token hash and generates a new access token. |
| `POST` | `/auth/logout` | Bearer Token | Revokes the current session and purges Redis cache. |
| `DELETE` | `/auth/users/me` | Bearer Token | Permanently deletes user account and cascade-removes all active sessions. |

#### Example: Verify OTP Request
```http
POST /api/v1/auth/verify-otp HTTP/1.1
Content-Type: application/json

{
  "email": "user@example.com",
  "otp": "123456"
}
```

#### Example: Successful Authentication Response
```json
{
  "success": true,
  "message": "You have been successfully logged into your account.",
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
  }
}
```

---

### User & Onboarding Endpoints (`/api/v1/users`)

| Method | Endpoint | Auth Required | Description |
| :--- | :--- | :---: | :--- |
| `PATCH` | `/users/onboarding` | Bearer Token | Sets user `full_name`, completes onboarding, issues updated access token. |
| `PATCH` | `/users/profile/me` | Bearer Token | Updates `full_name` and/or `image_url` for the authenticated user. |

#### Example: Onboarding Payload
```json
{
  "full_name": "Jane Doe"
}
```

---

### Media Upload Endpoints (`/api/v1`)

| Method | Endpoint | Auth Required | Description |
| :--- | :--- | :---: | :--- |
| `POST` | `/upload/image` | Bearer Token | Uploads an image (multipart/form-data, max 5MB) to Cloudinary. |
| `DELETE` | `/image` | Bearer Token | Deletes an image from Cloudinary using its `public_id`. |

#### Example: Upload Response
```json
{
  "success": true,
  "message": "Successfully uploaded image.",
  "data": {
    "url": "https://res.cloudinary.com/demo/image/upload/v1234567890/user:uuid/uploads/sample.jpg",
    "public_id": "user:uuid/uploads/sample"
  }
}
```

---

## 📖 Interactive API Documentation

Once the application is running, you can explore and test the endpoints directly through interactive Swagger and ReDoc documentation:

- **Swagger UI**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **ReDoc**: [http://localhost:8000/redoc](http://localhost:8000/redoc)

---

## 🔒 Security Highlights

- **Hashed Refresh Tokens**: Refresh tokens are hashed via SHA-256 before being committed to PostgreSQL, preventing token leakage in the event of database exposure.
- **Short-Lived Access Tokens**: Access tokens expire after 15 minutes, limiting vulnerability windows.
- **Constant-Time Comparison**: Hash verification uses `secrets.compare_digest` to prevent timing attacks.
- **Input Sanitization**: User names undergo whitespace normalization and regex validation to prevent injection or formatting inconsistencies.
- **Upload Guardrails**: Uploaded files undergo MIME type verification (`image/*`) and file-size validation prior to being processed by the storage layer.

---

## 🤝 Contributing

Contributions are welcome! Please follow these steps to contribute:

1. **Fork the repository**
2. **Create a feature branch**:
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. **Commit your changes**:
   ```bash
   git commit -m "feat: add amazing feature"
   ```
4. **Push to the branch**:
   ```bash
   git push origin feature/amazing-feature
   ```
5. **Open a Pull Request**

---

## 📄 License

This project is licensed under the **MIT License**. See the [LICENSE.md](LICENSE.md) file for complete details.
