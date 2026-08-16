"""Rate limiting.

Caps brute-force login attempts and automated scraping of the registry. The key
is the caller's IP as resolved by `security.client_ip`, which respects the
proxy-trust setting rather than blindly believing X-Forwarded-For.
"""

from __future__ import annotations

from slowapi import Limiter

from app.security import client_ip

limiter = Limiter(key_func=client_ip, headers_enabled=True)
