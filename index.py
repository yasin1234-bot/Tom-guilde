# =============================================================================
#  api/index.py  -  Vercel entry point for guild.py
#  guild.py এর সব রুট (/guild, /guild/leave, /update, /profile, /api/health)
#  এখানে অটো কাজ করবে, guild.py তে কোনো পরিবর্তন লাগবে না।
# =============================================================================
import asyncio
import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, urlencode, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from aiohttp.test_utils import make_mocked_request

import guild

_app = guild.create_app()


def _original_path(raw: str) -> str:
    """vercel.json rewrite sends the real path as ?__path=...; rebuild the original URL."""
    parts = urlsplit(raw)
    path = None
    rest = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if k == '__path' and path is None:
            path = '/' + v.lstrip('/')
        else:
            rest.append((k, v))
    if path is None:
        path = parts.path or '/'
    return path + ('?' + urlencode(rest) if rest else '')


async def _dispatch(method: str, path_qs: str):
    # root page: show available endpoints
    if urlsplit(path_qs).path in ('', '/'):
        body = json.dumps({
            'ok': True,
            'app': 'GUILD API',
            'endpoints': {
                'join': '/guild?id=<guild_id>&region=BD&jwt-token=<jwt>',
                'leave': '/guild/leave?id=<guild_id>&region=BD&jwt-token=<jwt>',
                'bio': '/update?bio=<text>&token=<jwt>',
                'gallery': '/profile?item_id=<ids>&token=<jwt>',
                'health': '/api/health',
            },
        }).encode()
        return 200, 'application/json', body

    request = make_mocked_request(method, path_qs, app=_app)
    match_info = await _app.router.resolve(request)

    if match_info.http_exception is not None:
        exc = match_info.http_exception
        body = json.dumps({
            'ok': False,
            'error': exc.reason or 'Not found',
            'path_seen': urlsplit(path_qs).path,
        }).encode()
        return exc.status, 'application/json', body

    request._match_info = match_info
    response = await match_info.handler(request)
    body = response.body if isinstance(response.body, (bytes, bytearray)) else b''
    return response.status, response.content_type, bytes(body)


class handler(BaseHTTPRequestHandler):
    def _run(self, method: str):
        try:
            status, ctype, body = asyncio.run(_dispatch(method, _original_path(self.path)))
        except Exception as e:
            status, ctype = 500, 'application/json'
            body = json.dumps({'ok': False, 'error': f'{type(e).__name__}: {e}'}).encode()

        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._run('GET')

    def do_POST(self):
        self._run('POST')
