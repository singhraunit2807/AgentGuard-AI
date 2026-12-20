"""Fail-closed, shared, non-renewing scan admission budget."""
import json
import os
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

KEY = "agentguard:beta:quota:v1"
LIMIT = 100

SCRIPT = """
local v = redis.call('GET', KEYS[1])
if not v then return -1 end
local n = tonumber(v)
if not n or n < 0 or n ~= math.floor(n) then return -1 end
if n >= tonumber(ARGV[1]) then return 0 end
redis.call('INCR', KEYS[1])
return 1
"""

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def reserve():
    try:
        url = os.environ.get("KV_REST_API_URL", "").rstrip("/")
        token = os.environ.get("KV_REST_API_TOKEN", "")
        p = urlsplit(url)
        if (p.scheme != "https" or not p.hostname
                or not p.hostname.endswith(".upstash.io")
                or p.username or p.password or p.port not in (None, 443)
                or p.path or p.query or p.fragment or not token):
            return -1
        payload = json.dumps(["EVAL", SCRIPT, 1, KEY, LIMIT]).encode("utf-8")
        request = Request(url, data=payload, method="POST",
                          headers={"Authorization": "Bearer " + token,
                                   "Content-Type": "application/json"})
        with build_opener(NoRedirect()).open(request, timeout=3) as response:
            body = response.read(4097)
            if len(body) > 4096:
                return -1
        result = json.loads(body)
        if not isinstance(result, dict) or "error" in result:
            return -1
        value = result.get("result")
        return value if type(value) is int and value in (-1, 0, 1) else -1
    except Exception:
        return -1
