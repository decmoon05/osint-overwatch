"""Rate limiting for FastAPI endpoints.

Per SECURE_CODING.md section 6.2: Rate limiting to prevent excessive requests.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import settings

limiter = Limiter(key_func=get_remote_address, default_limits=[settings.rate_limit])
