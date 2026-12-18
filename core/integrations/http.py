import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from core.integrations.errors import IntegrationAPIError

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_RETRY_DELAY = 60


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class ReadOnlyAPIClient:
    def __init__(
        self,
        *,
        base_url,
        provider,
        headers,
        timeout=15,
        max_retries=2,
        opener=None,
        sleeper=time.sleep,
    ):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
            raise ValueError("An HTTPS API origin is required.")
        if not headers or any(not key or not value for key, value in headers.items()):
            raise ValueError("API request headers are required.")
        self.base_url = base_url.rstrip("/")
        self.provider = provider
        self.headers = dict(headers)
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self._opener = opener or urllib.request.build_opener(_NoRedirectHandler())
        self._sleep = sleeper

    def get(self, path, params=None):
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or any(part in (".", "..") for part in path.split("/"))
        ):
            raise ValueError("Invalid API path.")
        query = urllib.parse.urlencode(params or {}, doseq=True)
        url = self.base_url + path
        if query:
            url += "?" + query
        request = urllib.request.Request(
            url,
            headers=self.headers,
            method="GET",
        )
        for attempt in range(self.max_retries + 1):
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    body = response.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise IntegrationAPIError(
                            "response_too_large",
                            f"{self.provider} returned a response larger than the allowed limit.",
                        )
                    try:
                        return json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise IntegrationAPIError(
                            "invalid_response",
                            f"{self.provider} returned invalid JSON.",
                        ) from None
            except urllib.error.HTTPError as error:
                status = error.code
                if (
                    status in (429, 500, 502, 503, 504)
                    and attempt < self.max_retries
                    and self._wait_before_retry(attempt, error.headers)
                ):
                    continue
                if status == 401:
                    code, message = (
                        "authentication_failed",
                        f"{self.provider} rejected the API credentials.",
                    )
                elif status == 403:
                    code, message = (
                        "permission_denied",
                        f"The account or token cannot read this {self.provider} resource.",
                    )
                elif status == 404:
                    code, message = (
                        "resource_unavailable",
                        f"The {self.provider} resource is unavailable to this account.",
                    )
                elif status == 429:
                    code, message = (
                        "rate_limited",
                        f"{self.provider} rate limit reached.",
                    )
                elif 300 <= status < 400:
                    code, message = (
                        "redirect_blocked",
                        f"A {self.provider} redirect was blocked for credential safety.",
                    )
                else:
                    code, message = (
                        "http_error",
                        f"{self.provider} returned an HTTP error.",
                    )
                raise IntegrationAPIError(code, message, status=status) from None
            except TimeoutError:
                if attempt < self.max_retries:
                    self._sleep(min(2**attempt, MAX_RETRY_DELAY))
                    continue
                raise IntegrationAPIError(
                    "timeout", f"The connection to {self.provider} timed out."
                ) from None
            except urllib.error.URLError as error:
                if isinstance(error.reason, TimeoutError):
                    if attempt < self.max_retries:
                        self._sleep(min(2**attempt, MAX_RETRY_DELAY))
                        continue
                    raise IntegrationAPIError(
                        "timeout", f"The connection to {self.provider} timed out."
                    ) from None
                if attempt < self.max_retries:
                    self._sleep(min(2**attempt, MAX_RETRY_DELAY))
                    continue
                raise IntegrationAPIError(
                    "network_unavailable",
                    f"{self.provider} could not be reached. Check the internet connection.",
                ) from None
            except OSError:
                if attempt < self.max_retries:
                    self._sleep(min(2**attempt, MAX_RETRY_DELAY))
                    continue
                raise IntegrationAPIError(
                    "network_unavailable",
                    f"{self.provider} could not be reached. Check the internet connection.",
                ) from None
        raise IntegrationAPIError(
            "network_unavailable",
            f"{self.provider} could not be reached. Check the internet connection.",
        )

    def _wait_before_retry(self, attempt, headers):
        retry_after = headers.get("Retry-After") if headers else None
        delay = None
        if retry_after:
            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                try:
                    retry_at = datetime.strptime(
                        retry_after, "%a, %d %b %Y %H:%M:%S GMT"
                    ).replace(tzinfo=timezone.utc)  # noqa: UP017 - Python 3.10 support
                    delay = (retry_at - datetime.now(timezone.utc)).total_seconds()  # noqa: UP017
                except (TypeError, ValueError):
                    delay = None
        if delay is None:
            delay = 2**attempt
        if delay > MAX_RETRY_DELAY:
            return False
        self._sleep(max(0, delay))
        return True
