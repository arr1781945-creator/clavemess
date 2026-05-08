"""
Clavemess Django settings.

Environment variables loaded from .env via python-decouple.
All secrets MUST be set via environment; no hardcoded defaults in production.
"""

import sys
from pathlib import Path
from datetime import timedelta
from decouple import config, Csv

# ─────────────────────────────────────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────────────────────────────────────

sys.path.insert(0, str(BASE_DIR / "apps"))
sys.path.insert(0, str(BASE_DIR))
# ─────────────────────────────────────────────────────────────────────────────
# Core
# ─────────────────────────────────────────────────────────────────────────────

SECRET_KEY = config("DJANGO_SECRET_KEY")
DEBUG = config("DJANGO_DEBUG", default=False, cast=bool)
ALLOWED_HOSTS = config("DJANGO_ALLOWED_HOSTS", cast=Csv())
ENVIRONMENT = config("DJANGO_ENVIRONMENT", default="production")

# ─────────────────────────────────────────────────────────────────────────────
# Installed apps
# ─────────────────────────────────────────────────────────────────────────────

DJANGO_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.sites",
]

THIRD_PARTY_APPS = [
    # REST
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",
    "corsheaders",
    "django_filters",
    # WebSockets
    "channels",
    "daphne",
    # Auth
    "allauth",
    "allauth.account",
    "allauth.socialaccount",
    "allauth.socialaccount.providers.google",
    "allauth.socialaccount.providers.github",
    # Security
    "axes",
    "csp",
    "guardian",
    # Celery
    "django_celery_beat",
    "django_celery_results",
]

LOCAL_APPS = [
    "apps.crypto_bridge",
    "apps.users",
    "apps.messaging",
    "apps.anti_fraud",
    "apps.zk_layer",
    "apps.ipfs_storage",
    "apps.compliance",
    "apps.api",
]

INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS

SITE_ID = 1

# ─────────────────────────────────────────────────────────────────────────────
# Middleware
# ─────────────────────────────────────────────────────────────────────────────

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "csp.middleware.CSPMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "axes.middleware.AxesMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "apps.compliance.middleware.AuditLogMiddleware",
]

ROOT_URLCONF = "clavemess.urls"

# ─────────────────────────────────────────────────────────────────────────────
# Templates
# ─────────────────────────────────────────────────────────────────────────────

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# ASGI / WSGI
# ─────────────────────────────────────────────────────────────────────────────

ASGI_APPLICATION = "clavemess.asgi.application"
WSGI_APPLICATION = "clavemess.wsgi.application"

# ─────────────────────────────────────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────────────────────────────────────

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME":     config("POSTGRES_DB"),
        "USER":     config("POSTGRES_USER"),
        "PASSWORD": config("POSTGRES_PASSWORD"),
        "HOST":     config("POSTGRES_HOST", default="db"),
        "PORT":     config("POSTGRES_PORT", default="5432"),
        "CONN_MAX_AGE": 60,
        "OPTIONS": {
            "connect_timeout": 10,
            "sslmode": "prefer",
        },
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.UUIDField"

# ─────────────────────────────────────────────────────────────────────────────
# Cache / Redis
# ─────────────────────────────────────────────────────────────────────────────

REDIS_URL = config("REDIS_URL", default="redis://redis:6379/0")

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
        "TIMEOUT": 300,
        "KEY_PREFIX": "clavemess",
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Django Channels
# ─────────────────────────────────────────────────────────────────────────────

CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": [REDIS_URL],
            "capacity": 1500,
            "expiry": 10,
        },
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Auth
# ─────────────────────────────────────────────────────────────────────────────

AUTH_USER_MODEL = "users.User"

AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
    "guardian.backends.ObjectPermissionBackend",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 14}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

# ─────────────────────────────────────────────────────────────────────────────
# JWT
# ─────────────────────────────────────────────────────────────────────────────

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME":  timedelta(
        minutes=config("JWT_ACCESS_TOKEN_LIFETIME_MINUTES", default=15, cast=int)),
    "REFRESH_TOKEN_LIFETIME": timedelta(
        days=config("JWT_REFRESH_TOKEN_LIFETIME_DAYS", default=7, cast=int)),
    "ROTATE_REFRESH_TOKENS":  True,
    "BLACKLIST_AFTER_ROTATION": True,
    "UPDATE_LAST_LOGIN": True,
    "ALGORITHM": "HS256",
    "SIGNING_KEY": config("JWT_SIGNING_KEY", default=SECRET_KEY),
    "AUTH_HEADER_TYPES": ("Bearer",),
    "AUTH_TOKEN_CLASSES": ("rest_framework_simplejwt.tokens.AccessToken",),
    "TOKEN_TYPE_CLAIM": "token_type",
}

# ─────────────────────────────────────────────────────────────────────────────
# Django REST Framework
# ─────────────────────────────────────────────────────────────────────────────

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "20/minute",
        "user": "200/minute",
        "auth": "10/minute",
    },
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.CursorPagination",
    "PAGE_SIZE": 50,
    "EXCEPTION_HANDLER": "apps.api.exceptions.custom_exception_handler",
}

# ─────────────────────────────────────────────────────────────────────────────
# CORS
# ─────────────────────────────────────────────────────────────────────────────

CORS_ALLOWED_ORIGINS = config(
    "CORS_ALLOWED_ORIGINS",
    default="http://localhost:3000",
    cast=Csv(),
)
CORS_ALLOW_CREDENTIALS = True
CORS_ALLOW_HEADERS = [
    "accept",
    "accept-encoding",
    "authorization",
    "content-type",
    "dnt",
    "origin",
    "user-agent",
    "x-csrftoken",
    "x-requested-with",
    "x-clavemess-session",
]

# ─────────────────────────────────────────────────────────────────────────────
# CSP (Content Security Policy)
# ─────────────────────────────────────────────────────────────────────────────

CSP_DEFAULT_SRC = ("'none'",)
CSP_SCRIPT_SRC  = ("'self'",)
CSP_STYLE_SRC   = ("'self'",)
CSP_IMG_SRC     = ("'self'", "data:", "blob:")
CSP_FONT_SRC    = ("'self'",)
CSP_CONNECT_SRC = ("'self'", "wss:", "ws:")
CSP_MEDIA_SRC   = ("'none'",)   # block external media loading (anti-screenshot)
CSP_OBJECT_SRC  = ("'none'",)
CSP_FRAME_SRC   = ("'none'",)
CSP_WORKER_SRC  = ("'self'", "blob:")

# ─────────────────────────────────────────────────────────────────────────────
# Security headers
# ─────────────────────────────────────────────────────────────────────────────

SECURE_BROWSER_XSS_FILTER       = True
SECURE_CONTENT_TYPE_NOSNIFF     = True
SECURE_HSTS_SECONDS             = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS  = True
SECURE_HSTS_PRELOAD             = True
SECURE_SSL_REDIRECT             = not DEBUG
SESSION_COOKIE_SECURE           = not DEBUG
SESSION_COOKIE_HTTPONLY         = True
SESSION_COOKIE_SAMESITE         = "Strict"
CSRF_COOKIE_SECURE              = not DEBUG
CSRF_COOKIE_HTTPONLY            = True
X_FRAME_OPTIONS                 = "DENY"
SECURE_REFERRER_POLICY          = "no-referrer"

# ─────────────────────────────────────────────────────────────────────────────
# Django Axes (brute-force protection)
# ─────────────────────────────────────────────────────────────────────────────

AXES_FAILURE_LIMIT        = config("AXES_FAILURE_LIMIT", default=5, cast=int)
AXES_COOLOFF_TIME         = config("AXES_COOLOFF_TIME", default=1, cast=int)  # hours
AXES_LOCKOUT_CALLABLE     = "apps.users.axes_callbacks.lockout_response"
AXES_RESET_ON_SUCCESS     = True
AXES_ENABLE_ADMIN         = True
AXES_USERNAME_FORM_FIELD  = "email"
AXES_LOCK_OUT_AT_FAILURE  = True
AXES_LOCKOUT_PARAMETERS   = ["ip_address", "username"]

# ─────────────────────────────────────────────────────────────────────────────
# django-allauth
# ─────────────────────────────────────────────────────────────────────────────

ACCOUNT_USER_MODEL_USERNAME_FIELD = None
ACCOUNT_EMAIL_REQUIRED            = True
ACCOUNT_USERNAME_REQUIRED         = False
ACCOUNT_AUTHENTICATION_METHOD     = "email"
ACCOUNT_EMAIL_VERIFICATION        = "mandatory"
ACCOUNT_ADAPTER               = "apps.users.adapters.ClavemessAccountAdapter"
SOCIALACCOUNT_ADAPTER         = "apps.users.adapters.ClavemessSocialAccountAdapter"

SOCIALACCOUNT_PROVIDERS = {
    "google": {
        "SCOPE": ["profile", "email"],
        "AUTH_PARAMS": {"access_type": "online"},
        "APP": {
            "client_id": config("GOOGLE_CLIENT_ID", default=""),
            "secret":    config("GOOGLE_CLIENT_SECRET", default=""),
        },
    },
    "github": {
        "SCOPE": ["user:email"],
        "APP": {
            "client_id": config("GITHUB_CLIENT_ID", default=""),
            "secret":    config("GITHUB_CLIENT_SECRET", default=""),
        },
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# FIDO2 / WebAuthn
# ─────────────────────────────────────────────────────────────────────────────

FIDO2_RP_ID     = config("FIDO2_RP_ID", default="localhost")
FIDO2_RP_NAME   = config("FIDO2_RP_NAME", default="Clavemess")
FIDO2_ORIGIN    = config("FIDO2_ORIGIN", default="http://localhost:8000")

# ─────────────────────────────────────────────────────────────────────────────
# Celery
# ─────────────────────────────────────────────────────────────────────────────

CELERY_BROKER_URL         = config("CELERY_BROKER_URL", default="redis://redis:6379/1")
CELERY_RESULT_BACKEND     = config("CELERY_RESULT_BACKEND", default="redis://redis:6379/2")
CELERY_ACCEPT_CONTENT     = ["json"]
CELERY_TASK_SERIALIZER    = "json"
CELERY_RESULT_SERIALIZER  = "json"
CELERY_TIMEZONE           = "UTC"
CELERY_TASK_TRACK_STARTED = True
CELERY_TASK_TIME_LIMIT    = 300
CELERY_TASK_SOFT_TIME_LIMIT = 240
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_ROUTES = {
    "apps.anti_fraud.tasks.*":  {"queue": "fraud"},
    "apps.ipfs_storage.tasks.*": {"queue": "ipfs"},
    "apps.compliance.tasks.*":  {"queue": "compliance"},
}

# ─────────────────────────────────────────────────────────────────────────────
# IPFS
# ─────────────────────────────────────────────────────────────────────────────

IPFS_API_URL     = config("IPFS_API_URL", default="http://ipfs:5001")
IPFS_GATEWAY_URL = config("IPFS_GATEWAY_URL", default="https://ipfs.io/ipfs/")

# ─────────────────────────────────────────────────────────────────────────────
# Crypto engine
# ─────────────────────────────────────────────────────────────────────────────

CRYPTO_ENGINE = {
    "LIB_PATH":           config("CRYPTO_ENGINE_LIB_PATH",
                                  default="/app/crypto_engine/build/clavemess_crypto.so"),
    "DEFAULT_KEM":        config("DEFAULT_KEM_ALGORITHM", default="ML_KEM_1024"),
    "DEFAULT_SIG":        config("DEFAULT_SIG_ALGORITHM", default="ML_DSA_65"),
    "DEFAULT_SYMMETRIC":  config("DEFAULT_SYMMETRIC_ALGORITHM", default="AES256GCM"),
    "SECURE_HEAP_SIZE":   config("SECURE_HEAP_SIZE", default=131072, cast=int),
}

# ─────────────────────────────────────────────────────────────────────────────
# GDPR / Compliance
# ─────────────────────────────────────────────────────────────────────────────

DATA_RETENTION_DAYS      = config("DATA_RETENTION_DAYS", default=365, cast=int)
GDPR_ERASURE_DELAY_HOURS = config("GDPR_ERASURE_DELAY_HOURS", default=24, cast=int)

# ─────────────────────────────────────────────────────────────────────────────
# Static / media
# ─────────────────────────────────────────────────────────────────────────────

STATIC_URL  = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_URL   = "/media/"
MEDIA_ROOT  = BASE_DIR / "media"

# ─────────────────────────────────────────────────────────────────────────────
# Internationalisation
# ─────────────────────────────────────────────────────────────────────────────

LANGUAGE_CODE = "en-us"
TIME_ZONE     = "UTC"
USE_I18N      = True
USE_TZ        = True

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {
            "()": "structlog.stdlib.ProcessorFormatter",
            "processor": "structlog.processors.JSONRenderer",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
        },
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": BASE_DIR / "logs" / "clavemess.log",
            "maxBytes": 10 * 1024 * 1024,  # 10 MB
            "backupCount": 5,
            "formatter": "json",
        },
    },
    "root": {
        "handlers": ["console", "file"],
        "level": "INFO",
    },
    "loggers": {
        "django": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "apps.anti_fraud": {"handlers": ["console", "file"], "level": "WARNING"},
        "apps.crypto_bridge": {"handlers": ["console"], "level": "INFO"},
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# Email
# ─────────────────────────────────────────────────────────────────────────────

EMAIL_HOST          = config("EMAIL_HOST", default="localhost")
EMAIL_PORT          = config("EMAIL_PORT", default=587, cast=int)
EMAIL_HOST_USER     = config("EMAIL_HOST_USER", default="")
EMAIL_HOST_PASSWORD = config("EMAIL_HOST_PASSWORD", default="")
EMAIL_USE_TLS       = config("EMAIL_USE_TLS", default=True, cast=bool)
DEFAULT_FROM_EMAIL  = config("DEFAULT_FROM_EMAIL", default="noreply@clavemess.io")
