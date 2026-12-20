# =============================================================================
#  guild_join_api.py
#  Standalone Guild/Clan Join + Leave API  (GET version)
#  Example:
#    http://0.0.0.0:20001/guild?id=3101807266&region=BD&jwt-token=YOUR_JWT
#    http://0.0.0.0:20001/guild/leave?id=3101807266&region=BD&jwt-token=YOUR_JWT
#    http://0.0.0.0:20001/update?bio=HelloWorld&token=YOUR_JWT
#    http://0.0.0.0:20001/profile?item_id=203000573 909000001&token=YOUR_JWT
# =============================================================================
import asyncio
import base64
import json
import os
import socket
import ssl
import time
from typing import Optional, Tuple

import aiohttp
import aiohttp.web
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
AES_KEY = b'4>!?DMF*4U+:T$.4'
AES_IV = b'tru1*eN!tIC.b}j~'

WEB_HOST = '0.0.0.0'
WEB_PORT = int(os.environ.get('GUILD_API_PORT', 20001))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def encode_varint(n: int) -> bytes:
    if n < 0:
        return b''
    buf = bytearray()
    while True:
        result = n & 127
        n >>= 7
        if n:
            buf.append(result | 128)
        else:
            buf.append(result)
            break
    return bytes(buf)


def _create_clan_payload(clan_id: str) -> Optional[bytes]:
    try:
        varint = encode_varint(8) + encode_varint(int(clan_id)) + encode_varint(16) + encode_varint(1)
        return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(varint, AES.block_size))
    except Exception:
        return None


REGION_CLIENT_URLS = {
    'IND': 'https://clientbp.freefireind.in',
    'BR': 'https://client.us.freefiremobile.com',
    'US': 'https://client.us.freefiremobile.com',
    'NA': 'https://client.us.freefiremobile.com',
    'SAC': 'https://client.us.freefiremobile.com',
}


def _default_client_url(region: str = 'BD') -> str:
    return REGION_CLIENT_URLS.get(str(region or 'BD').upper(), 'https://clientbp.ppmainecoonghj.com')


def _normalize_server_url(url: Optional[str], region: str = 'BD') -> str:
    text = str(region or 'BD').upper()
    text_2 = str(url or '').strip().rstrip('/')
    if text == 'IND':
        if (not text_2 or 'client.ind.freefiremobile.com' in text_2
                or 'ppmainecoonghj.com' in text_2):
            return 'https://clientbp.freefireind.in'
    return text_2 or _default_client_url(text)


def _http_rel_candidates(base: str, host: str) -> list:
    candidates = [base]
    if base != 'OB56':
        candidates.append('OB56')
    for extra in ('OB55', 'OB54', 'OB53'):
        if extra not in candidates:
            candidates.append(extra)
    return candidates


# ---------------------------------------------------------------------------
# Core join_clan
# ---------------------------------------------------------------------------
async def join_clan(
    jwt_token: str,
    clan_id: str,
    region: str = 'BD',
    server_url: Optional[str] = None,
    release_version: Optional[str] = None,
) -> Tuple[bool, str]:
    try:
        clan_payload = _create_clan_payload(clan_id)
        if not clan_payload:
            return (False, 'Payload construction failed')

        normalize_server_url = _normalize_server_url(server_url, region)
        message = f'{normalize_server_url}/RequestJoinClan'
        part = normalize_server_url.replace('https://', '').replace('http://', '').split('/')[0]
        text = 'OB56'

        tcpconnector = aiohttp.TCPConnector(family=socket.AF_INET)
        async with aiohttp.ClientSession(
            connector=tcpconnector,
            timeout=aiohttp.ClientTimeout(total=12),
        ) as clientsession:
            text_2 = ''
            for http_rel_candidate in _http_rel_candidates(text, part):
                headers = {
                    'Authorization': f'Bearer {jwt_token}',
                    'X-Unity-Version': '2018.4.12f1',
                    'X-GA': 'v1 1',
                    'X-GA-SV': str(int(time.time())),
                    'ReleaseVersion': http_rel_candidate,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                    'Host': part,
                    'Accept': '*/*',
                    'Accept-Encoding': 'deflate, gzip',
                }
                async with clientsession.post(message, headers=headers, data=clan_payload) as resp:
                    if resp.status == 200:
                        return (True, '')
                    text_2 = (await resp.text())[:100]
                    if resp.status not in (401, 500) and 'PROTOCOL_NOT_AVAILABLE' not in text_2:
                        return (False, text_2)
            return (False, text_2)
    except Exception as e:
        return (False, str(e))


# ---------------------------------------------------------------------------
# Core leave_clan  (same logic as join_clan, endpoint: /QuitClan)
# ---------------------------------------------------------------------------
async def leave_clan(
    jwt_token: str,
    clan_id: str,
    region: str = 'BD',
    server_url: Optional[str] = None,
    release_version: Optional[str] = None,
) -> Tuple[bool, str]:
    try:
        clan_payload = _create_clan_payload(clan_id)
        if not clan_payload:
            return (False, 'Payload construction failed')

        normalize_server_url = _normalize_server_url(server_url, region)
        message = f'{normalize_server_url}/QuitClan'
        part = normalize_server_url.replace('https://', '').replace('http://', '').split('/')[0]
        text = 'OB56'

        tcpconnector = aiohttp.TCPConnector(family=socket.AF_INET)
        async with aiohttp.ClientSession(
            connector=tcpconnector,
            timeout=aiohttp.ClientTimeout(total=12),
        ) as clientsession:
            text_2 = ''
            for http_rel_candidate in _http_rel_candidates(text, part):
                headers = {
                    'Authorization': f'Bearer {jwt_token}',
                    'X-Unity-Version': '2018.4.12f1',
                    'X-GA': 'v1 1',
                    'X-GA-SV': str(int(time.time())),
                    'ReleaseVersion': http_rel_candidate,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                    'Host': part,
                    'Accept': '*/*',
                    'Accept-Encoding': 'deflate, gzip',
                }
                async with clientsession.post(message, headers=headers, data=clan_payload) as resp:
                    if resp.status == 200:
                        return (True, '')
                    text_2 = (await resp.text())[:100]
                    if resp.status not in (401, 500) and 'PROTOCOL_NOT_AVAILABLE' not in text_2:
                        return (False, text_2)
            return (False, text_2)
    except Exception as e:
        return (False, str(e))


# ---------------------------------------------------------------------------
# Guild name lookup  (join / leave এর রেসপন্সে গিল্ডের নাম দেখানোর জন্য)
#   প্লেয়ারের UID দিয়ে গেম সার্ভার থেকে প্লেয়ার ইনফো (/GetPlayerPersonalShow) আনে,
#   তারপর ইনফোর ভেতরে গিল্ড আইডি মিলিয়ে গিল্ডের নাম বের করে।
#   UID: লিভের সময় নিজের account_id (JWT থেকে), জয়েনের সময় চাইলে &uid=<মেম্বারের UID> দেওয়া যায়।
#   শেষ চেষ্টা হিসেবে /GetClanInfoByClanID থেকে গিল্ড আইডি দিয়ে নাম আনে।
# ---------------------------------------------------------------------------
def _pb_read_varint(data: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _pb_parse(data: bytes):
    """Schema ছাড়া protobuf parse। valid না হলে None।"""
    pos, out = 0, []
    try:
        while pos < len(data):
            tag, pos = _pb_read_varint(data, pos)
            field, wire = tag >> 3, tag & 7
            if field == 0:
                return None
            if wire == 0:
                val, pos = _pb_read_varint(data, pos)
            elif wire == 2:
                ln, pos = _pb_read_varint(data, pos)
                val = data[pos:pos + ln]
                if len(val) != ln:
                    return None
                pos += ln
            elif wire == 1:
                val = data[pos:pos + 8]
                pos += 8
            elif wire == 5:
                val = data[pos:pos + 4]
                pos += 4
            else:
                return None
            out.append((field, wire, val))
    except IndexError:
        return None
    return out


def _find_guild_name(data: bytes, clan_id: int, depth: int = 0) -> Optional[str]:
    """গিল্ড আইডি (ফিল্ড ১) মিলিয়ে নাম (ফিল্ড ২) খোঁজে, ফিল্ড নম্বরের ওপর নির্ভর করে না।"""
    fields = _pb_parse(data)
    if not fields or depth > 6:
        return None
    ids = [v for f, w, v in fields if f == 1 and w == 0]
    names = [v for f, w, v in fields if f == 2 and w == 2]
    if clan_id in ids and names:
        try:
            name = names[0].decode('utf-8')
            if name and not any(ord(c) < 32 for c in name):
                return name
        except UnicodeDecodeError:
            pass
    for f, w, v in fields:
        if w == 2 and len(v) > 2:
            found = _find_guild_name(v, clan_id, depth + 1)
            if found:
                return found
    return None


def _find_guild(data: bytes, clan_id: int, depth: int = 0) -> Optional[dict]:
    """গিল্ড আইডি মিলিয়ে নাম (ফিল্ড ২) আর লিডারের UID (ফিল্ড ৩) খোঁজে।"""
    fields = _pb_parse(data)
    if not fields or depth > 6:
        return None
    ids = [v for f, w, v in fields if f == 1 and w == 0]
    names = [v for f, w, v in fields if f == 2 and w == 2]
    if clan_id in ids and names:
        try:
            name = names[0].decode('utf-8')
            if name and not any(ord(c) < 32 for c in name):
                leader = next((v for f, w, v in fields if f == 3 and w == 0), None)
                ints = [(f, v) for f, w, v in fields if w == 0 and f != 1]
                summary = []
                for f, w, v in fields:
                    if w == 0:
                        summary.append((f, v))
                    elif w == 2:
                        try:
                            text = v.decode('utf-8')
                            ok_text = bool(text) and not any(ord(c) < 32 for c in text)
                        except UnicodeDecodeError:
                            ok_text = False
                        summary.append((f, text[:30] if ok_text else f'<{len(v)} bytes>'))
                return {'name': name, 'leader_uid': leader, 'ints': ints, 'summary': summary}
        except UnicodeDecodeError:
            pass
    for f, w, v in fields:
        if w == 2 and len(v) > 2:
            found = _find_guild(v, clan_id, depth + 1)
            if found:
                return found
    return None


def _find_nickname(data: bytes, uid: int, depth: int = 0) -> Optional[str]:
    """UID (ফিল্ড ১) মিলিয়ে নিকনেম (ফিল্ড ৩) খোঁজে।"""
    fields = _pb_parse(data)
    if not fields or depth > 6:
        return None
    ids = [v for f, w, v in fields if f == 1 and w == 0]
    nicks = [v for f, w, v in fields if f == 3 and w == 2]
    if uid in ids and nicks:
        try:
            nick = nicks[0].decode('utf-8')
            if nick and not any(ord(c) < 32 for c in nick):
                return nick
        except UnicodeDecodeError:
            pass
    for f, w, v in fields:
        if w == 2 and len(v) > 2:
            found = _find_nickname(v, uid, depth + 1)
            if found:
                return found
    return None


def _uid_from_jwt(jwt_token: str) -> Optional[int]:
    try:
        return int(decode_jwt_claims(jwt_token).get('account_id'))
    except Exception:
        return None


async def _game_post(jwt_token: str, base: str, path: str, plain: bytes) -> Optional[bytes]:
    part = base.replace('https://', '').replace('http://', '').split('/')[0]
    combos = [
        (AES_KEY, AES_IV, 'OB56'),
        (AES_KEY, AES_IV, 'OB55'),
        (BIO_AES_KEY, BIO_AES_IV, 'OB55'),
    ]
    try:
        tcpconnector = aiohttp.TCPConnector(family=socket.AF_INET, ssl=False)
        async with aiohttp.ClientSession(
            connector=tcpconnector,
            timeout=aiohttp.ClientTimeout(total=8),
        ) as clientsession:
            for key, iv, version in combos:
                encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, AES.block_size))
                headers = {
                    'Authorization': f'Bearer {jwt_token}',
                    'X-Unity-Version': '2018.4.12f1',
                    'X-GA': 'v1 1',
                    'X-GA-SV': str(int(time.time())),
                    'ReleaseVersion': version,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                    'Host': part,
                    'Accept': '*/*',
                    'Accept-Encoding': 'deflate, gzip',
                }
                async with clientsession.post(base + path, headers=headers, data=encrypted) as resp:
                    if resp.status == 200:
                        return await resp.read()
    except Exception as e:
        print(f'[GUILD-NAME] {type(e).__name__}: {e} -> {path}')
    return None


async def get_guild_info(
    jwt_token: str,
    clan_id: str,
    region: str = 'BD',
    server_url: Optional[str] = None,
    uid: Optional[str] = None,
) -> dict:
    """{'name', 'leader_uid', 'leader_nickname'} রিটার্ন করে, না পেলে খালি dict (exception দেয় না)।"""
    try:
        cid = int(clan_id)
    except (TypeError, ValueError):
        return {}

    try:
        region = str(region or 'BD').upper()
        base = _normalize_server_url(
            server_url or (BIO_REGION_URLS.get(region) if region not in ('BD', 'IND') else None),
            region,
        )

        # 1) প্লেয়ার UID দিয়ে ইনফো: দেওয়া uid আগে, তারপর নিজের account_id
        uids = []
        for candidate in (uid, _uid_from_jwt(jwt_token)):
            try:
                value = int(candidate)
            except (TypeError, ValueError):
                continue
            if value not in uids:
                uids.append(value)

        guild = None
        source = None
        for value in uids:
            plain = encode_varint(8) + encode_varint(value) + encode_varint(16) + encode_varint(1)
            data = await _game_post(jwt_token, base, '/GetPlayerPersonalShow', plain)
            guild = _find_guild(data, cid) if data else None
            if guild:
                source = data
                break

        # 2) শেষ চেষ্টা: গিল্ড আইডি দিয়ে সরাসরি গিল্ড ইনফো
        if not guild:
            plain = encode_varint(8) + encode_varint(cid) + encode_varint(16) + encode_varint(1)
            data = await _game_post(jwt_token, base, '/GetClanInfoByClanID', plain)
            guild = _find_guild(data, cid) if data else None
            source = data
        if not guild:
            return {}

        info = {'name': guild['name']}

        # 3) লিডারের নিকনেম
        #    লিডারের UID কোন ফিল্ডে আছে নিশ্চিত না, তাই ফিল্ড ৩ আগে, তারপর গিল্ডের বড় সংখ্যার ফিল্ডগুলো চেষ্টা করে।
        #    যে UID-র নিকনেম পাওয়া যায় সেটাই লিডার।
        print(f"[GUILD-DEBUG] guild fields: {guild.get('summary')}")
        candidates = []
        if guild.get('leader_uid'):
            candidates.append(guild['leader_uid'])
        for _f, value in guild.get('ints', []):
            if value > 10_000_000 and value != cid and value not in candidates:
                candidates.append(value)

        for cand in candidates[:3]:
            nick = _find_nickname(source, cand) if source else None
            how = 'same response'
            if not nick:
                how = 'separate lookup'
                plain = encode_varint(8) + encode_varint(cand) + encode_varint(16) + encode_varint(1)
                data = await _game_post(jwt_token, base, '/GetPlayerPersonalShow', plain)
                nick = _find_nickname(data, cand) if data else None
            print(f'[GUILD-DEBUG] leader candidate {cand}: nickname={nick!r} ({how})')
            if nick:
                info['leader_uid'] = cand
                info['leader_nickname'] = nick
                break
        return info
    except Exception as e:
        print(f'[GUILD-NAME] {type(e).__name__}: {e}')
    return {}


def _guild_label(clan_id: str, info: dict) -> str:
    label = f"{info['name']} ({clan_id})" if info.get('name') else str(clan_id)
    if info.get('leader_nickname'):
        label += f" | Leader: {info['leader_nickname']}"
    return label


# ---------------------------------------------------------------------------
# GET /guild?id=...&region=...&jwt-token=...
# ---------------------------------------------------------------------------
async def api_guild_join_get(request: aiohttp.web.Request):
    q = request.query
    jwt_token = str(q.get('jwt-token') or q.get('jwt_token') or q.get('token') or '').strip()
    clan_id = str(q.get('id') or q.get('clan_id') or q.get('guild_id') or '').strip()
    region = str(q.get('region') or 'BD').upper()
    server_url = q.get('server_url')
    release_version = q.get('release_version')

    if not jwt_token:
        return aiohttp.web.json_response({'ok': False, 'error': 'jwt-token required'}, status=400)
    if not clan_id:
        return aiohttp.web.json_response({'ok': False, 'error': 'id (clan/guild id) required'}, status=400)

    ok, err = await join_clan(
        jwt_token=jwt_token,
        clan_id=clan_id,
        region=region,
        server_url=server_url,
        release_version=release_version,
    )
    if ok:
        info = await get_guild_info(jwt_token, clan_id, region, server_url, q.get('uid'))
        return aiohttp.web.json_response({
            'ok': True,
            'message': 'Join request sent successful',
            'clan_id': clan_id,
            'guild_name': info.get('name'),
            'guild_leader': info.get('leader_nickname'),
            'guild_leader_uid': info.get('leader_uid'),
            'region': region,
        })
    return aiohttp.web.json_response({'ok': False, 'error': err}, status=502)


# ---------------------------------------------------------------------------
# GET /guild/leave?id=...&region=...&jwt-token=...
# ---------------------------------------------------------------------------
async def api_guild_leave_get(request: aiohttp.web.Request):
    q = request.query
    jwt_token = str(q.get('jwt-token') or q.get('jwt_token') or q.get('token') or '').strip()
    clan_id = str(q.get('id') or q.get('clan_id') or q.get('guild_id') or '').strip()
    region = str(q.get('region') or 'BD').upper()
    server_url = q.get('server_url')
    release_version = q.get('release_version')

    if not jwt_token:
        return aiohttp.web.json_response({'ok': False, 'error': 'jwt-token required'}, status=400)
    if not clan_id:
        return aiohttp.web.json_response({'ok': False, 'error': 'id (clan/guild id) required'}, status=400)

    info = await get_guild_info(jwt_token, clan_id, region, server_url, q.get('uid'))

    ok, err = await leave_clan(
        jwt_token=jwt_token,
        clan_id=clan_id,
        region=region,
        server_url=server_url,
        release_version=release_version,
    )
    if ok:
        return aiohttp.web.json_response({
            'ok': True,
            'message': 'Leave request sent successful',
            'clan_id': clan_id,
            'guild_name': info.get('name'),
            'guild_leader': info.get('leader_nickname'),
            'guild_leader_uid': info.get('leader_uid'),
            'region': region,
        })
    return aiohttp.web.json_response({'ok': False, 'error': err}, status=502)


# ---------------------------------------------------------------------------
# Bio update  (endpoint: /UpdateSocialBasicInfo)
# ---------------------------------------------------------------------------
BIO_AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
BIO_AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
BIO_RELEASE_VERSION = 'OB55'
BIO_UPDATE_PATH = '/UpdateSocialBasicInfo'

BIO_REGION_URLS = {
    'BD': 'https://clientbp.ppmainecoonghj.com',
    'IND': 'https://client.ind.freefiremobile.com',
    'PK': 'https://clientbp.ggpolarbear.com',
    'ME': 'https://clientbp.ggpolarbear.com',
    'VN': 'https://clientbp.ggpolarbear.com',
    'SG': 'https://clientbp.ggpolarbear.com',
    'ID': 'https://clientbp.ggpolarbear.com',
    'TH': 'https://clientbp.ggpolarbear.com',
    'BR': 'https://client.us.freefiremobile.com',
    'NA': 'https://client.us.freefiremobile.com',
    'US': 'https://client.us.freefiremobile.com',
    'RU': 'https://clientbp.ggpolarbear.com',
}


def decode_jwt_claims(jwt: str) -> dict:
    try:
        parts = jwt.split('.')
        if len(parts) != 3:
            return {}
        payload = parts[1]
        payload += '=' * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def detect_region_from_jwt(jwt: str):
    claims = decode_jwt_claims(jwt)
    return (
        claims.get('noti_region')
        or claims.get('lock_region')
        or claims.get('country_code')
    )


def build_bio_endpoint_list(jwt: str) -> list:
    home_region = detect_region_from_jwt(jwt)
    ordered = []
    seen = set()

    if home_region and home_region in BIO_REGION_URLS:
        url = BIO_REGION_URLS[home_region] + BIO_UPDATE_PATH
        ordered.append((home_region + ' (primary)', url))
        seen.add(url)

    for region, base in BIO_REGION_URLS.items():
        url = base + BIO_UPDATE_PATH
        if url in seen:
            continue
        seen.add(url)
        ordered.append((region, url))

    return ordered


def build_field(field_num: int, value) -> bytes:
    if isinstance(value, int):
        tag = encode_varint((field_num << 3) | 0)
        return tag + encode_varint(value)
    elif isinstance(value, str):
        data = value.encode('utf-8')
        tag = encode_varint((field_num << 3) | 2)
        return tag + encode_varint(len(data)) + data
    elif isinstance(value, bytes):
        tag = encode_varint((field_num << 3) | 2)
        return tag + encode_varint(len(value)) + value
    raise ValueError(f'Unsupported type: {type(value)}')


def build_bio_payload(bio_text: str) -> bytes:
    packet = bytearray()
    packet.extend(build_field(2, 17))
    packet.extend(build_field(5, b''))
    packet.extend(build_field(6, b''))
    packet.extend(build_field(8, bio_text))
    packet.extend(build_field(9, 1))
    packet.extend(build_field(11, b''))
    packet.extend(build_field(12, b''))
    return bytes(packet)


def encrypt_bio_data(data_bytes: bytes) -> bytes:
    return AES.new(BIO_AES_KEY, AES.MODE_CBC, BIO_AES_IV).encrypt(pad(data_bytes, AES.block_size))


async def update_bio(
    jwt_token: str,
    bio_text: str,
    region: Optional[str] = None,
    server_url: Optional[str] = None,
) -> dict:
    plain = build_bio_payload(bio_text)
    region = str(region or detect_region_from_jwt(jwt_token) or 'BD').upper()
    base = _normalize_server_url(
        server_url or (BIO_REGION_URLS.get(region) if region not in ('BD', 'IND') else None),
        region,
    )
    url = base + BIO_UPDATE_PATH
    part = base.replace('https://', '').replace('http://', '').split('/')[0]

    # try the guild key first (same as join/leave), then the old bio key
    keys = [
        ('guild-key', AES_KEY, AES_IV),
        ('bio-key', BIO_AES_KEY, BIO_AES_IV),
    ]
    attempts = []
    last = None

    tcpconnector = aiohttp.TCPConnector(family=socket.AF_INET, ssl=False)
    async with aiohttp.ClientSession(
        connector=tcpconnector,
        timeout=aiohttp.ClientTimeout(total=12),
    ) as clientsession:
        for label, key, iv in keys:
            encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, AES.block_size))
            for version in _http_rel_candidates('OB56', part):
                headers = {
                    'Authorization': f'Bearer {jwt_token}',
                    'X-Unity-Version': '2018.4.12f1',
                    'X-GA': 'v1 1',
                    'X-GA-SV': str(int(time.time())),
                    'ReleaseVersion': version,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                    'Host': part,
                    'Accept': '*/*',
                    'Accept-Encoding': 'deflate, gzip',
                }
                try:
                    async with clientsession.post(url, headers=headers, data=encrypted) as resp:
                        content = await resp.read()
                        body = content.decode('utf-8', errors='ignore')[:80]
                        attempts.append({'key': label, 'version': version, 'status': resp.status, 'body': body})
                        if resp.status == 200:
                            return {
                                'ok': True,
                                'region': region,
                                'url': url,
                                'status_code': 200,
                                'content': content,
                                'used': {'key': label, 'version': version},
                            }
                        last = {'status_code': resp.status, 'content': content}
                except Exception as e:
                    print(f'[BIO][{region}] {type(e).__name__}: {e} -> {url}')
                    return {
                        'ok': False,
                        'region': region,
                        'url': url,
                        'error': f'{type(e).__name__}: {e}',
                        'attempts': attempts,
                    }

    return {
        'ok': False,
        'region': region,
        'url': url,
        'status_code': (last or {}).get('status_code'),
        'content': (last or {}).get('content'),
        'attempts': attempts,
    }


# ---------------------------------------------------------------------------
# Account nickname  (JWT তে nickname না থাকলে গেম সার্ভার থেকে নিজের UID দিয়ে আনে)
# ---------------------------------------------------------------------------
async def get_account_nickname(
    jwt_token: str,
    uid: Optional[int],
    region: Optional[str] = None,
    server_url: Optional[str] = None,
) -> Optional[str]:
    if not uid:
        return None
    try:
        region = str(region or detect_region_from_jwt(jwt_token) or 'BD').upper()
        base = _normalize_server_url(
            server_url or (BIO_REGION_URLS.get(region) if region not in ('BD', 'IND') else None),
            region,
        )
        plain = encode_varint(8) + encode_varint(uid) + encode_varint(16) + encode_varint(1)
        data = await _game_post(jwt_token, base, '/GetPlayerPersonalShow', plain)
        nick = _find_nickname(data, uid) if data else None
        if not nick:
            print(f'[NICKNAME] uid {uid}: nickname পাওয়া যায়নি (response: {"আছে" if data else "নেই"})')
            if data:
                print(f'[NICKNAME] top-level fields: {[(f, w) for f, w, _v in (_pb_parse(data) or [])]}')
        return nick
    except Exception as e:
        print(f'[NICKNAME] {type(e).__name__}: {e}')
    return None


# ---------------------------------------------------------------------------
# GET /update?bio=...&token=...
# ---------------------------------------------------------------------------
async def api_bio_update_get(request: aiohttp.web.Request):
    q = request.query
    bio = str(q.get('bio') or '').strip()
    token = str(q.get('token') or q.get('jwt-token') or q.get('jwt_token') or '').strip()

    if not bio:
        return aiohttp.web.json_response({'ok': False, 'error': "Missing 'bio' query parameter"}, status=400)
    if not token:
        return aiohttp.web.json_response({'ok': False, 'error': "Missing 'token' query parameter"}, status=400)
    if len(bio) > 200:
        return aiohttp.web.json_response({'ok': False, 'error': 'Bio too long (max 200 chars)'}, status=400)
    if token.count('.') != 2:
        return aiohttp.web.json_response({'ok': False, 'error': 'Invalid JWT format'}, status=400)

    claims = decode_jwt_claims(token)
    if not claims:
        return aiohttp.web.json_response({'ok': False, 'error': 'Could not decode JWT payload'}, status=400)

    exp = claims.get('exp')
    if exp and int(exp) < int(time.time()):
        return aiohttp.web.json_response({'ok': False, 'error': 'JWT has expired'}, status=401)

    uid = _uid_from_jwt(token)
    # JWT এর nickname ক্লেইম এনকোড করা থাকে (পড়া যায় না), তাই গেম সার্ভার থেকে আসল নিকনেম আনা হয়
    nickname = await get_account_nickname(token, uid, q.get('region'), q.get('server_url'))

    try:
        result = await update_bio(
            token,
            bio,
            region=q.get('region'),
            server_url=q.get('server_url'),
        )
    except Exception as e:
        return aiohttp.web.json_response(
            {'ok': False, 'error': f'Server error: {type(e).__name__}: {str(e)}'},
            status=500,
        )

    if result.get('ok'):
        return aiohttp.web.json_response({
            'ok': True,
            'message': 'Bio updated successfully',
            'nickname': nickname,
            'uid': uid,
            'bio': bio,
            'region': result['region'],
            'endpoint': result['url'],
            'jwt_region': detect_region_from_jwt(token),
        })

    body_preview = ''
    if result.get('content'):
        try:
            body_preview = result['content'].decode('utf-8', errors='ignore')[:300]
        except Exception:
            body_preview = result['content'].hex()[:300]

    return aiohttp.web.json_response({
        'ok': False,
        'error': result.get('error') or f"HTTP {result.get('status_code')}",
        'nickname': nickname,
        'uid': uid,
        'last_region': result.get('region'),
        'last_endpoint': result.get('url'),
        'status_code': result.get('status_code'),
        'response_preview': body_preview,
        'attempts': result.get('attempts'),
    }, status=502)


# ---------------------------------------------------------------------------
# Gallery showcase  (endpoint: /SetPlayerGalleryShowInfo)
# ---------------------------------------------------------------------------
GALLERY_PATH = '/SetPlayerGalleryShowInfo'


def build_proto(fields: dict) -> bytes:
    def create_field(field_num, value):
        if isinstance(value, dict):
            nested = build_proto(value)
            header = (field_num << 3) | 2
            return encode_varint(header) + encode_varint(len(nested)) + nested
        elif isinstance(value, list):
            return b''.join(create_field(field_num, item) for item in value)
        elif isinstance(value, int):
            header = (field_num << 3) | 0
            return encode_varint(header) + encode_varint(value)
        elif isinstance(value, str):
            header = (field_num << 3) | 2
            encoded = value.encode()
            return encode_varint(header) + encode_varint(len(encoded)) + encoded
        return b''
    result = b''
    for k, v in sorted(fields.items()):
        result += create_field(k, v)
    return result


def build_gallery_request(items: list) -> bytes:
    items_sublist = []
    for i, item_id in enumerate(items):
        if i % 2 == 0:
            item_block = {1: 2, 4: 2, 5: 2, 6: {6: item_id}}
        else:
            item_block = {1: 9, 2: 9, 4: 2, 6: {6: item_id}}
        items_sublist.append(item_block)
    root = {
        1: 1,
        2: [
            {1: 2, 2: {}},
            {1: 5, 2: {4: 1}},
            {1: 1, 2: items_sublist},
        ],
    }
    return build_proto(root)


async def update_gallery(
    jwt_token: str,
    items: list,
    region: Optional[str] = None,
    server_url: Optional[str] = None,
) -> dict:
    plain = build_gallery_request(items)
    region = str(region or detect_region_from_jwt(jwt_token) or 'BD').upper()
    base = _normalize_server_url(
        server_url or (BIO_REGION_URLS.get(region) if region not in ('BD', 'IND') else None),
        region,
    )
    url = base + GALLERY_PATH
    part = base.replace('https://', '').replace('http://', '').split('/')[0]

    # guild key first (same as join/leave), then the old key
    keys = [
        ('guild-key', AES_KEY, AES_IV),
        ('old-key', BIO_AES_KEY, BIO_AES_IV),
    ]
    attempts = []
    last = None

    tcpconnector = aiohttp.TCPConnector(family=socket.AF_INET, ssl=False)
    async with aiohttp.ClientSession(
        connector=tcpconnector,
        timeout=aiohttp.ClientTimeout(total=12),
    ) as clientsession:
        for label, key, iv in keys:
            encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, AES.block_size))
            for version in _http_rel_candidates('OB56', part):
                headers = {
                    'Authorization': f'Bearer {jwt_token}',
                    'X-Unity-Version': '2018.4.12f1',
                    'X-GA': 'v1 1',
                    'X-GA-SV': str(int(time.time())),
                    'ReleaseVersion': version,
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                    'Host': part,
                    'Accept': '*/*',
                    'Accept-Encoding': 'deflate, gzip',
                }
                try:
                    async with clientsession.post(url, headers=headers, data=encrypted) as resp:
                        content = await resp.read()
                        body = content.decode('utf-8', errors='ignore')[:80]
                        attempts.append({'key': label, 'version': version, 'status': resp.status, 'body': body})
                        if resp.status == 200:
                            return {
                                'ok': True,
                                'region': region,
                                'url': url,
                                'status_code': 200,
                                'content': content,
                                'used': {'key': label, 'version': version},
                            }
                        last = {'status_code': resp.status, 'content': content}
                except Exception as e:
                    print(f'[GALLERY][{region}] {type(e).__name__}: {e} -> {url}')
                    return {
                        'ok': False,
                        'region': region,
                        'url': url,
                        'error': f'{type(e).__name__}: {e}',
                        'attempts': attempts,
                    }

    return {
        'ok': False,
        'region': region,
        'url': url,
        'status_code': (last or {}).get('status_code'),
        'content': (last or {}).get('content'),
        'attempts': attempts,
    }


# ---------------------------------------------------------------------------
# GET /profile?item_id=203000573 909000001&token=...
# ---------------------------------------------------------------------------
async def api_gallery_get(request: aiohttp.web.Request):
    q = request.query
    token = str(q.get('token') or q.get('jwt-token') or q.get('jwt_token') or '').strip()
    item_id_raw = str(q.get('item_id') or '').strip()

    if not token:
        return aiohttp.web.json_response(
            {'status': 'error', 'message': "Missing 'token' parameter (JWT required)."}, status=400)
    if not item_id_raw:
        return aiohttp.web.json_response(
            {'status': 'error', 'message': "Missing 'item_id' parameter."}, status=400)

    try:
        cleaned = item_id_raw.replace(',', ' ')
        items = [int(x) for x in cleaned.split() if x.strip()]
        if not items:
            raise ValueError('No valid item IDs found.')
    except ValueError:
        return aiohttp.web.json_response({
            'status': 'error',
            'message': "Invalid 'item_id' - must be numeric ID(s) separated by space or comma.",
        }, status=400)

    uid = _uid_from_jwt(token)
    nickname = await get_account_nickname(token, uid, q.get('region'), q.get('server_url'))

    try:
        result = await update_gallery(
            token,
            items,
            region=q.get('region'),
            server_url=q.get('server_url'),
        )
    except Exception as e:
        return aiohttp.web.json_response(
            {'status': 'error', 'message': f'Server error: {type(e).__name__}: {str(e)}'},
            status=500,
        )

    if result.get('ok'):
        return aiohttp.web.json_response({
            'status': 'success',
            'message': 'Gallery updated successfully!',
            'nickname': nickname,
            'uid': uid,
            'region': result['region'],
            'items_count': len(items),
            'items': items,
            'http_status': 200,
            'response_hex': result['content'].hex() if result.get('content') else '',
        })

    body_preview = ''
    if result.get('content'):
        body_preview = result['content'].decode('utf-8', errors='replace')[:300]

    return aiohttp.web.json_response({
        'status': 'error',
        'message': result.get('error') or 'Failed to update gallery.',
        'nickname': nickname,
        'uid': uid,
        'region': result.get('region'),
        'endpoint': result.get('url'),
        'http_status': result.get('status_code'),
        'response': body_preview,
        'attempts': result.get('attempts'),
    }, status=502)


async def api_health(request: aiohttp.web.Request):
    return aiohttp.web.json_response({'ok': True, 'app': 'GUILD JOIN API'})


def create_app() -> aiohttp.web.Application:
    app = aiohttp.web.Application()
    # GET route (query params)
    app.router.add_get('/guild', api_guild_join_get)
    # leave route
    app.router.add_get('/guild/leave', api_guild_leave_get)
    # bio update route
    app.router.add_get('/update', api_bio_update_get)
    # gallery showcase route
    app.router.add_get('/profile', api_gallery_get)
    # optional: same as POST for backward compatibility
    app.router.add_post('/api/guild/join', api_guild_join_get)
    app.router.add_post('/api/guild/leave', api_guild_leave_get)
    app.router.add_get('/api/health', api_health)
    return app


if __name__ == '__main__':
    print(f'[GUILD API] Starting on http://{WEB_HOST}:{WEB_PORT}')
    print(f'[GUILD API] Example: http://{WEB_HOST}:{WEB_PORT}/guild?id=3101807266&region=BD&jwt-token=YOUR_JWT')
    aiohttp.web.run_app(create_app(), host=WEB_HOST, port=WEB_PORT)
