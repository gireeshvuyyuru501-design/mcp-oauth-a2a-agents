"""Client-credentials token fetching with a small cache."""

from __future__ import annotations

import time

import httpx


class TokenRequestError(Exception):
    pass


class TokenProvider:
    def __init__(self, token_url: str, client_id: str, client_secret: str):
        self.token_url = token_url
        self.client_id = client_id
        self._secret = client_secret
        self._cache: dict[tuple[str, str], tuple[str, float]] = {}

    async def get(self, *, audience: str, scopes: list[str]) -> str:
        cache_key = (audience, " ".join(sorted(scopes)))
        cached = self._cache.get(cache_key)
        if cached and cached[1] - 30 > time.time():
            return cached[0]
        async with httpx.AsyncClient(timeout=10) as http:
            response = await http.post(
                self.token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self._secret,
                    "scope": " ".join(scopes),
                    "resource": audience,
                },
            )
        if response.status_code != 200:
            detail = response.json().get("error", "unknown_error") if response.content else "empty_response"
            raise TokenRequestError(f"token request failed: {detail}")
        body = response.json()
        self._cache[cache_key] = (body["access_token"], time.time() + int(body["expires_in"]))
        return body["access_token"]
