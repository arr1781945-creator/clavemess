"""
apps/users/adapters.py

Re-exports the adapter classes defined in oauth.py so they can be
referenced from settings.py as 'apps.users.adapters.ClavemessAccountAdapter'
without circular imports.
"""

from apps.users.oauth import (  # noqa: F401
    ClavemessAccountAdapter,
    ClavemessSocialAccountAdapter,
)
