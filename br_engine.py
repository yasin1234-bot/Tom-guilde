import sys, asyncio, random, json, socket, struct, time, os, uuid, threading
import itertools, secrets, traceback, base64, collections, math, ipaddress
from concurrent.futures import ThreadPoolExecutor
import requests, hmac, string, hashlib
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
if sys.platform == 'win32':
    try:
        if hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
            sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
else:
    try:
        import resource
        _soft_fd, _hard_fd = resource.getrlimit(resource.RLIMIT_NOFILE)
        _target_fd = min(65535, _hard_fd) if _hard_fd and _hard_fd > 0 else 65535
        if _soft_fd < _target_fd:
            resource.setrlimit(resource.RLIMIT_NOFILE, (_target_fd, _hard_fd))
    except Exception:
        pass
    try:
        import uvloop
        uvloop.install()
    except Exception:
        pass
import warnings
warnings.filterwarnings('ignore')
try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass
from google_play_scraper import app as play_scraper
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from protobuf_decoder.protobuf_decoder import Parser
from message_ids import MESSAGE_ID_TO_NAME
try:
    import BLITZTeam_pb2 as BLITZ_XT
    import BLITZFF_pb2 as BLITZ_X
except ImportError:
    BLITZ_XT = None
    BLITZ_X = None
import thunderFF_pb2
try:
    import reqClan_pb2
    _CLAN_PB_AVAILABLE = True
except Exception:
    _CLAN_PB_AVAILABLE = False

class _StubState:

    def __init__(self):
        self.accounts = {}
        self.account_workers = {}
        self.account_credentials = {}
        self.refresh_callbacks = {}
        self.auth_to_game_id = {}
        self.game_to_auth_id = {}
        self.logs = []

    def log(self, *a, **k):
        pass

    def register_account(self, **k):
        pass

    def update_status(self, *a, **k):
        pass

    def update_exp(self, *a, **k):
        pass

    def increment_match(self, *a, **k):
        pass

    def increment_match_started(self, *a, **k):
        pass

    def is_paused(self, *a):
        return False

    def toggle_pause(self, *a):
        return False

    def register_writer(self, *a, **k):
        pass

    def unregister_writer(self, *a, **k):
        pass

    def close_writers_for_account(self, *a, **k):
        pass
bot_state = _StubState()

def set_bot_state(state):
    global bot_state
    bot_state = state

async def start_web_dashboard(*a, **k):
    return None


# ══════════════ GLOBAL DNS RESOLVER · dns.google ══════════════
# Every hostname connection in this script (HTTP/HTTPS APIs, TCP game
# servers, requests, aiohttp, asyncio) resolves through Google DNS.
blitz_DNS_SERVERS = ("8.8.8.8", "8.8.4.4")   # dns.google anycast resolvers
blitz_DNS_PORT    = 53                         # resolver port (53 = standard DNS)
blitz_DNS_TIMEOUT = 3.0                       # seconds per resolver attempt
blitz_DNS_TTL     = 300                       # cache seconds per hostname
_blitz_dns_cache = {}
if getattr(socket.getaddrinfo, "__blitz_dns__", False):
    _blitz_getaddrinfo_orig = socket.getaddrinfo.__blitz_orig__
else:
    _blitz_getaddrinfo_orig = socket.getaddrinfo


def _blitz_dns_query(name, qtype=1):
    """Raw DNS query to dns.google (UDP, TCP fallback) — list of IPv4 strings."""
    try:
        name = str(name).strip().rstrip(".")
    except Exception:
        return []
    if not name or len(name) > 250 or "/" in name or ":" in name:
        return []
    now = time.time()
    hit = _blitz_dns_cache.get(name)
    if hit and hit[0] > now:
        return list(hit[1])
    try:
        labels = []
        for part in name.split("."):
            enc = part.encode("idna") if any(ord(c) > 127 for c in part) else part.encode("ascii")
            if not enc or len(enc) > 63:
                return []
            labels.append(bytes([len(enc)]) + enc)
        qname = b"".join(labels) + b"\x00"
    except Exception:
        return []
    tid = random.randint(0, 65535)
    query = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)
    for srv in blitz_DNS_SERVERS:
        # 1) UDP/53 (normal DNS)
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(blitz_DNS_TIMEOUT)
            sock.sendto(query, (srv, blitz_DNS_PORT))
            data, _ = sock.recvfrom(4096)
        except Exception:
            data = None
        finally:
            try:
                sock.close()
            except Exception:
                pass
        # 2) TCP/53 fallback (networks that block UDP)
        if not data:
            tsock = None
            try:
                tsock = socket.create_connection((srv, blitz_DNS_PORT), timeout=blitz_DNS_TIMEOUT)
                tsock.sendall(struct.pack(">H", len(query)) + query)
                tbuf = b""
                while len(tbuf) < 2:
                    tbuf += tsock.recv(2 - len(tbuf))
                tlen = struct.unpack(">H", tbuf[:2])[0]
                while len(tbuf) - 2 < tlen:
                    chunk = tsock.recv(tlen - (len(tbuf) - 2))
                    if not chunk:
                        break
                    tbuf += chunk
                data = tbuf[2:2 + tlen]
            except Exception:
                data = None
            finally:
                try:
                    tsock.close()
                except Exception:
                    pass
        if not data or len(data) < 12:
            continue
        try:
            rid, _fl, _qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
            if rid != tid or an < 1:
                continue
            i = 12
            while i < len(data) and data[i] != 0:
                if data[i] & 0xC0:
                    i += 2
                    break
                i += data[i] + 1
            else:
                i += 1
            if i >= len(data):
                continue
            i += 4  # QTYPE + QCLASS (null already consumed)
            ips = []
            while i < len(data) and len(ips) < 8:
                if data[i] & 0xC0:
                    i += 2
                else:
                    while i < len(data) and data[i] != 0:
                        i += data[i] + 1
                    i += 1
                if i + 10 > len(data):
                    break
                rtype, _rc, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
                i += 10
                rdata = data[i:i + rdlen]
                i += rdlen
                if rtype == 1 and rdlen == 4:
                    ips.append(socket.inet_ntoa(rdata))
            if ips:
                _blitz_dns_cache[name] = (now + blitz_DNS_TTL, tuple(ips))
                return list(ips)
        except Exception:
            continue
    return []


def _blitz_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    try:
        return _blitz_getaddrinfo_orig(host, port, family, type, proto, flags)
    except socket.gaierror:
        if family in (0, socket.AF_INET) and isinstance(host, str) and host and host not in ("localhost", "127.0.0.1"):
            ips = _blitz_dns_query(host)
            if ips:
                return _blitz_getaddrinfo_orig(ips[0], port, socket.AF_INET, type, proto, flags)
        raise


_blitz_getaddrinfo.__blitz_dns__ = True
_blitz_getaddrinfo.__blitz_orig__ = _blitz_getaddrinfo_orig
if not getattr(socket.getaddrinfo, "__blitz_dns__", False):
    socket.getaddrinfo = _blitz_getaddrinfo
    print("\x1b[38;5;48m[DNS]\x1b[0m All connections resolve via dns.google (8.8.8.8 / 8.8.4.4) \u00b7 system fallback on failure")


HEX_KEY = '2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3'
API_KEY = HEX_KEY.encode()
REGION_LANG = {'ME': 'ar', 'MENA': 'ar', 'IND': 'hi', 'ID': 'id', 'VN': 'vi', 'TH': 'th', 'BD': 'bn', 'PK': 'ur', 'TW': 'zh', 'RU': 'ru', 'SAC': 'es', 'BR': 'pt', 'NA': 'en', 'SG': 'en', 'US': 'en', 'USA': 'en', 'EU': 'en', 'EUROPE': 'en'}
WEB_HOST = '0.0.0.0'
WEB_PORT = 20333
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(CURRENT_DIR, "accounts.json")
ACCOUNTS_TXT_FILE = os.path.join(CURRENT_DIR, "accounts.txt")
TOKEN_CACHE_FILE = os.path.join(CURRENT_DIR, 'token_cache.json')
DEVICES_FILE = os.path.join(CURRENT_DIR, 'devices.json')
# Default only applies to ids imported without a region. Generated ids always
# carry their own region (accounts.json), and the console selection overrides it.
DEFAULT_LOGIN_REGION = str(os.environ.get('blitz_LOGIN_REGION', 'IND') or 'IND').strip().upper() or 'IND'
CLAN_STATE_FILE = os.path.join(CURRENT_DIR, 'clan_state.json')
GLORY_FILE = os.path.join(CURRENT_DIR, 'glory.json')
TEAMS_DIR = os.path.join(CURRENT_DIR, 'teams')
TOKEN_CACHE_TTL = 21600
START_MATCH_INTERVAL = 0.15
NEW_MATCH_DELAY = 0.005
MAX_CONCURRENT_MATCHES = 200
MAX_TOTAL_MATCHES = 800
MAX_MATCH_DURATION = 1500
DEATH_SETTLE_TIMEOUT = 15.0  # death ke baad final results ka wait (fast next match)
MATCH_IDLE_TIMEOUT = 10.0    # match-server silence detect (fast next match)
EXP_REFRESH_INTERVAL = 30.0
EXP_REFRESH_AFTER_MATCH_DELAY = 4.0
MAX_CONSECUTIVE_PARSE_FAILURES = 5
NON_MATCH_RECONNECT_DELAY = 0.1
BR_MODE_ID = 1
BR_MAP_ID = 1
ANTI_AFK_MIN_INTERVAL = 1.8
ANTI_AFK_MAX_INTERVAL = 3.5
MATCH_SEARCH_TIMEOUT = 30.0  # search timeout (fast retry/restart)
MATCH_WATCHDOG_CHECK = 10.0
REGION_ROTATION_LIST = ['ID', 'SG', 'TH', 'MY', 'VN', 'PH']
REGION_ROTATE_EVERY_N = 2
MAX_SEARCH_ATTEMPTS = 12
SAFE_PLAY_MODE = True
BYPASS_TIMING_JITTER = True
BYPASS_PACKET_JITTER = True
BYPASS_HELLO_DELAY = True
BYPASS_KA_JITTER = True
ENABLE_SPEED_MOVEMENT = False
MOVEMENT_SPEED_MIN = 1.0
MOVEMENT_SPEED_MAX = 1.4
MOVEMENT_PATTERN = 'circle'
MOVEMENT_TICK_MS = 240
MOVEMENT_RADIUS = 180
MOVEMENT_UPDATE_SPEED_EVERY = 4.0
MOVEMENT_STATE_IDLE_CHANCE = 0.1
MOVEMENT_STATE_WALK_CHANCE = 0.28
MOVEMENT_STATE_RUN_CHANCE = 0.32
MOVEMENT_STATE_SPRINT_CHANCE = 0.1
MOVEMENT_STATE_JUMP_CHANCE = 0.08
MOVEMENT_STATE_CROUCH_CHANCE = 0.06
MOVEMENT_STATE_PRONE_CHANCE = 0.06

# ── Movement duty cycle, ported from blitzGlory ─────────────────────────
# 15s of one packet per tick, then 10s of the full burst, repeating.
# Keeps the session looking alive to the server without spamming
# continuously. The tick cadence stays at the adaptive interval; only
# how many packets ride each tick changes.
MOVEMENT_DUTY_COOLDOWN_SECONDS = 15.0
MOVEMENT_DUTY_BURST_SECONDS = 10.0
MOVEMENT_DUTY_QUIET_PACKETS = 1
MOVEMENT_DUTY_ENABLED = True
MOVEMENT_PACKETS_PER_TICK = 3500
MOVEMENT_TICK_SECONDS = 1.5
# Position start delay: stay still for the first N seconds of the match
# so the server sees a natural spawn before any movement.
MOVEMENT_POSITION_START_DELAY_SECONDS = 20.0
# Async cap: sends from the event loop (blitzGlory uses a dedicated
# thread), so cap burst packets per tick to avoid starving other
# sessions. 200/tick at the ~0.24s adaptive tick ≈ 833/s.
MOVEMENT_DUTY_BURST_MAX_PER_TICK = 200
ENABLE_HTTP_PING = True
PING_INTERVAL = 20.0
PING_TIMEOUT = 8.0
PING_URL = 'https://loginbp.ppmainecoonghj.com/Ping'
PING_REAL_IP = '103.109.214.211'
FALLBACK_UID = ''
FALLBACK_PASSWORD = ''
TEAM_MODE = True
TEAM_SIZE = 4
TEAM_BOTS = 4
USER_GAME_UID = ''
CLAN_ID = ''
AUTO_JOIN_CLAN = False
TEAM_PEER_WAIT_TIMEOUT = 10.0
TEAM_CREATE_WAIT = 0.2
TEAM_INVITE_CYCLE_WAIT = 0.2
TEAM_INVITE_MAX_TIME = 45.0
TEAM_HEARTBEAT_INTERVAL = 0.8
TEAM_IDLE_ITERS_TEAM = 340
TEAM_MEMBER_START_DELAY = 0.15
TEAM_FINAL_WAIT = 0.1
TEAM_READY_DELAY = 0.1
_accept_friend_request = True
DEBUG_TEAM_PACKETS = False

def bypass_jitter(base, spread=0.35):
    if not (SAFE_PLAY_MODE and BYPASS_TIMING_JITTER):
        return base
    return max(0.02, base + random.uniform(-spread, spread))

def bypass_packet_jitter(base, spread_ratio=0.35):
    if not (SAFE_PLAY_MODE and BYPASS_PACKET_JITTER):
        return base
    return max(0.05, base + random.uniform(-base * spread_ratio, base * spread_ratio))

def bypass_hello_delay():
    if not (SAFE_PLAY_MODE and BYPASS_HELLO_DELAY):
        return 0.0
    return random.uniform(0.005, 0.02)

def bypass_ka_jitter(base=3.0):
    if not (SAFE_PLAY_MODE and BYPASS_KA_JITTER):
        return base
    return max(2.0, base + random.uniform(-0.5, 0.8))

def bypass_human_reconnect_delay(attempt):
    if not (SAFE_PLAY_MODE and BYPASS_TIMING_JITTER):
        return min(attempt * 0.15, 0.5)
    return max(0.05, min(attempt * 0.15, 0.5) + random.uniform(-0.04, 0.08))
# Target: Free Fire MAX 2.136.1 (2019118645), remote 1.135.3, OB56, arm64.
# base.apk MD5: 644e5aca78dc8b9e3fb750c35bb35d17
# Signing certificate MD5: 1ac4b80ecf0478a44203bf8fac6120f5
# assets/android/fileinfo MD5: 522342f04ca0372990b10ac3d5a68310
GEN_uVer = '2018.4.12f1'
GEN_GameVer = '1.135.3'
GEN_AppVer = '2.136.1'
GEN_ReleaseVer = 'OB56'
GEN_ClientVersionCode = '2019118645'
GEN_PackageName = 'com.dts.freefiremax'
GEN_UaUnity = f'UnityPlayer/{GEN_uVer} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)'
GEN_Hkey = '2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3'
GEN_Akey = GEN_Hkey.encode()
GEN_SharedCookie = 'datadome=nmP601L~4DvFBNemgIhE2d3Y~tR68_GHUaV8WhUdKLhjg74S_YsRWpOCnYL8cNtz58Olr_SEm1GSttQImpJO1j15k2AGGY~bFDp0hfrk6p0Dv_JZSGXJUGhhY_QsQ~5H'
GEN_UserAgents = ['GarenaMSDK/4.0.44(Redmi Note 12 Pro;Android 13;bn;BD;app 2.136.1 2019118645;)', 'GarenaMSDK/4.0.44(Samsung SM-M135F;Android 13;bn;BD;app 2.136.1 2019118645;)', 'GarenaMSDK/4.0.44(Realme RMX3630;Android 12;bn;BD;app 2.136.1 2019118645;)', 'GarenaMSDK/4.0.44(Vivo V2149;Android 13;en;BD;app 2.136.1 2019118645;)', 'GarenaMSDK/4.0.44(OnePlus CPH2411;Android 13;en;BD;app 2.136.1 2019118645;)']
GEN_GgreBlob = bytes.fromhex('47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa878bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf71e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8afd66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303dfb846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d06440aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4')
GEN_LoginDataApi = 'http://148.113.25.200:2849/getlogindata'

def _gen_veraddr(region="BD"):
    reg = str(region or "BD").upper()
    lang = "hi" if reg == "IND" else "bn"
    r = requests.get(
        "https://version.ggwhitehawk.com/live/ver.php",
        params={
            "version": "1.135.3",
            "lang": lang,
            "device": "android",
            "channel": "android",
            "appstore": "googleplay",
            "region": reg,
            "whitelist_version": "1.3.0",
            "whitelist_sp_version": "1.0.0",
        },
        timeout=15, verify=False,
    )
    d = r.json()
    Ob = d.get("remote_version") or GEN_GameVer
    Ver = d.get("latest_release_version") or GEN_ReleaseVer
    LoginBp = (d.get("server_url") or region_server(reg)).replace("https://", "").replace("http://", "").rstrip("/")
    return (Ver, Ob, LoginBp)
GEN_NAME_PREFIX = "@ai3bo"
_SUPERSCRIPT_DIGITS = "\u2070\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078\u2079"

def _gen_name():
    return GEN_NAME_PREFIX + ''.join(random.choices(_SUPERSCRIPT_DIGITS, k=6))

def _gen_pwd():
    return ''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', k=64))

def _gen_sig(payload):
    return hmac.new(GEN_Akey, payload.encode(), hashlib.sha256).hexdigest()

def _gen_reg(app_ver):
    Pwd = _gen_pwd()
    UaStr = random.choice(GEN_UserAgents)
    Url = 'https://100067.connect.garena.com/api/v2/oauth/guest:register'
    Data = {'app_id': 100067, 'client_type': 2, 'password': Pwd, 'source': 2}
    Text = json.dumps(Data, separators=(',', ':'))
    Sig = _gen_sig(Text)
    Hdr = {'User-Agent': UaStr, 'Authorization': f'Signature {Sig}', 'Cookie': GEN_SharedCookie, 'Accept': 'application/json', 'Content-Type': 'application/json; charset=utf-8', 'Host': '100067.connect.garena.com', 'Connection': 'Keep-Alive', 'Accept-Encoding': 'gzip'}
    r = requests.post(Url, headers=Hdr, data=Text, verify=False, timeout=25)
    j = r.json()
    if 'data' in j and 'uid' in j['data']:
        return (j['data']['uid'], Pwd, Sig)
    raise Exception(f'Reg failed: {j}')

def _gen_accs(uid, pwd, app_ver):
    UaStr = random.choice(GEN_UserAgents)
    Url = 'https://100067.connect.garena.com/api/v2/oauth/guest/token:grant'
    Hdr = {'User-Agent': UaStr, 'Accept': 'application/json', 'Content-Type': 'application/json; charset=utf-8', 'Host': '100067.connect.garena.com', 'Connection': 'Keep-Alive', 'Accept-Encoding': 'gzip'}
    Prm = {'client_id': 100067, 'client_secret': GEN_Hkey, 'client_type': 2, 'device_id': '', 'password': pwd, 'response_type': 'token', 'uid': uid}
    payload = json.dumps(Prm, separators=(',', ':'))
    r = requests.post(Url, headers=Hdr, data=payload, verify=False, timeout=25)
    j = r.json()
    if 'data' in j and 'access_token' in j['data']:
        return (j['data']['access_token'], j['data']['open_id'])
    raise Exception(f'Token grant failed: {j}')

def _gen_crvr(n):
    if n < 0:
        return b''
    H = []
    while True:
        S = n & 127
        n >>= 7
        if n:
            S |= 128
        H.append(S)
        if not n:
            break
    return bytes(H)

def _gen_f_vint(f, v):
    return _gen_crvr(f << 3 | 0) + _gen_crvr(v)

def _gen_f_str(f, s):
    enc = s.encode() if isinstance(s, str) else s
    return _gen_crvr(f << 3 | 2) + _gen_crvr(len(enc)) + enc

def _gen_f_bytes(f, b):
    return _gen_crvr(f << 3 | 2) + _gen_crvr(len(b)) + b

def _gen_enaes(hex_data):
    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(bytes.fromhex(hex_data), AES.block_size)).hex()

def _gen_encode_open_id(open_id):
    ks = [48, 48, 48, 50, 48, 49, 55, 48, 48, 48, 48, 48, 50, 48, 49, 55, 48, 48, 48, 48, 48, 50, 48, 49, 55, 48, 48, 48, 48, 48, 50, 48]
    return ''.join((chr(ord(c) ^ ks[i % len(ks)]) for i, c in enumerate(open_id))).encode('latin1')

def _gen_majreg(nick, access_tok, open_id, pwd, host, ob):
    Url = f'https://{host}/MajorRegister'
    fields = {1: nick, 2: access_tok, 3: open_id, 5: 102000007, 6: 4, 7: 1, 13: 1, 14: _gen_encode_open_id(open_id), 15: 'hi', 16: 2, 20: GEN_GameVer, 21: 1, 22: GEN_GgreBlob}
    body = b''
    for k, v in fields.items():
        if isinstance(v, int):
            body += _gen_f_vint(k, v)
        elif isinstance(v, bytes):
            body += _gen_f_bytes(k, v)
        else:
            body += _gen_f_str(k, v)
    Payload = bytes.fromhex(_gen_enaes(body.hex()))
    Hdr = {'User-Agent': GEN_UaUnity, 'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip', 'Authorization': 'Bearer', 'X-GA': 'v1 1', 'X-GA-SV': str(int(time.time())), 'ReleaseVersion': GEN_ReleaseVer, 'Content-Type': 'application/x-www-form-urlencoded', 'X-Unity-Version': GEN_uVer, 'Host': host, 'Connection': 'Keep-Alive'}
    return requests.post(Url, headers=Hdr, data=Payload, verify=False, timeout=25)

def _gen_check_active(uid, pwd):
    try:
        r = requests.get(GEN_LoginDataApi, params={'uid': uid, 'pass': pwd}, timeout=20, verify=False)
        return r.json()
    except Exception:
        return {}

def _gen_save_account(uid, pwd, acc=None, region="BD"):
    """Write ids into accounts.json in the exact template format
    (uid, password, region, account_id, nickname, level).
    Blank template rows are dropped, duplicates skipped."""
    uid_s, pwd_s = str(uid).strip(), str(pwd).strip()
    if not uid_s or not pwd_s:
        return
    accounts = []
    if os.path.exists(ACCOUNTS_FILE):
        try:
            with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    accounts = [a for a in data if isinstance(a, dict)]
        except Exception:
            accounts = []
    accounts = [a for a in accounts if str(a.get("uid", "")).strip() and str(a.get("password", "")).strip()]
    if any(str(a.get("uid")) == uid_s for a in accounts):
        return
    acc = acc if isinstance(acc, dict) else {}
    entry = {
        "uid": uid_s,
        "password": pwd_s,
        "region": str(acc.get("region") or region or "BD"),
        "account_id": str(acc.get("account_id") or ""),
        "nickname": str(acc.get("nickname") or ""),
        "level": int(acc.get("level", 2) or 2),
    }
    accounts.append(entry)
    try:
        with open(ACCOUNTS_FILE, "w", encoding="utf-8") as f:
            json.dump(accounts, f, indent=2)
    except Exception as e:
        print(f"  JSON Save error: {e}")

def _gen_one_account(ver, ob, host):
    _NAME_PREFIX = "@ai3bo"
    _SUPERSCRIPTS = "\u2070\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078\u2079"
    Uid, Pwd, Sig = _gen_reg(ver)
    print(f"  1) guest:register -> OK | UID: {Uid}")
    AccessTok, OpenId = _gen_accs(Uid, Pwd, ver)
    print(f"  2) token:grant    -> OK")
    reg_ok = False
    Nick = _NAME_PREFIX
    for _ in range(3):
        need = 6
        cand = _NAME_PREFIX + "".join(random.choice(_SUPERSCRIPTS) for _ in range(need))
        Resp = _gen_majreg(cand, AccessTok, OpenId, Pwd, host, ob)
        if Resp.status_code == 200:
            Nick = cand
            reg_ok = True
            print(f"  3) MajorRegister  -> OK | Name: {cand}")
            break
        try:
            err_txt = Resp.text[:100]
        except Exception:
            err_txt = "<no body>"
        print(f"  3) MajorRegister  -> Rejected ({cand}): {Resp.status_code} | {err_txt}")
        if "DIRTY_NAME" not in err_txt.upper():
            break
    return (Uid, Pwd, Nick, reg_ok)

async def auto_generate_accounts(count=4, region="BD"):
    """Register-only guest generator (blitz_guestgen): UID -> OAuth -> MajorRegister.
    All connections resolve via dns.google. Saves in exact accounts.json format."""
    import blitz_guestgen
    reg = str(region or "BD").upper()
    print_info(f"Generating {count} {reg} accounts (@ai3bo + superscript digits)...")
    loop = asyncio.get_running_loop()

    def _cb(msg):
        print(f"  {msg}")

    blitz_guestgen.set_progress_callback(_cb)
    try:
        results = await loop.run_in_executor(
            None, lambda: blitz_guestgen.generate_batch(int(count), reg, workers=blitz_guestgen.WORKER_COUNT))
    except Exception as e:
        print_error(f"Generation failed: {e}")
        return 0
    finally:
        blitz_guestgen.set_progress_callback(None)
    saved = 0
    for a in results:
        if not isinstance(a, dict) or not a.get("uid") or not a.get("password"):
            continue
        try:
            _gen_save_account(str(a["uid"]), str(a["password"]),
                              acc={"account_id": str(a.get("account_id") or ""),
                                   "nickname": str(a.get("nickname") or ""),
                                   "level": 1,
                                   "region": str(a.get("region") or reg)},
                              region=str(a.get("region") or reg))
            saved += 1
        except Exception as e:
            print_error(f"Save failed for {a.get('uid')}: {e}")
    print_success(f"Account generation complete: {saved}/{count} ({reg}) saved")
    return saved
_FILE_WRITE_LOCK = threading.Lock()
_IS_LOW_CORE_ENV = (os.cpu_count() or 2) <= 2 or os.path.exists('/data/data/com.termux')

def _atomic_write_json_sync(path: str, payload_str: str) -> None:
    with _FILE_WRITE_LOCK:
        try:
            tmp = path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                f.write(payload_str)
            os.replace(tmp, path)
        except Exception:
            pass

def _bg_write_json(path: str, data: Any, indent=None, default=None) -> None:
    try:
        if indent is not None:
            s = json.dumps(data, indent=indent, default=default)
        else:
            s = json.dumps(data, separators=(',', ':'), default=default)
        threading.Thread(target=_atomic_write_json_sync, args=(path, s), daemon=True).start()
    except Exception:
        pass

def _load_glory() -> int:
    try:
        with open(GLORY_FILE, 'r', encoding='utf-8') as f:
            return int(json.load(f).get('glory', 0))
    except Exception:
        return 0

def _save_glory(n: int) -> None:
    _bg_write_json(GLORY_FILE, {'glory': n, 'updated_at': datetime.now().isoformat()})
GLORY_COUNT = _load_glory()
_glory_lock = asyncio.Lock()

async def add_glory(n: int=1) -> int:
    global GLORY_COUNT
    async with _glory_lock:
        GLORY_COUNT = GLORY_COUNT + n
        _save_glory(GLORY_COUNT)
        total = GLORY_COUNT
    print_success(f'GLORY +{n} => TOTAL: {total}')
    return total
_DEVICES_MEMORY_CACHE: Dict[str, dict] = {}
_DEVICES_CACHE_LOADED = False

def _load_devices_cache_once():
    global _DEVICES_MEMORY_CACHE, _DEVICES_CACHE_LOADED
    if _DEVICES_CACHE_LOADED:
        return
    if os.path.exists(DEVICES_FILE):
        try:
            with open(DEVICES_FILE, 'r', encoding='utf-8') as f:
                d = json.load(f)
                if isinstance(d, dict):
                    _DEVICES_MEMORY_CACHE = d
        except Exception:
            _DEVICES_MEMORY_CACHE = {}
    _DEVICES_CACHE_LOADED = True

def get_device_for_account(account_identifier):
    _load_devices_cache_once()
    key = str(account_identifier)
    if key in _DEVICES_MEMORY_CACHE and isinstance(_DEVICES_MEMORY_CACHE[key], dict):
        return _DEVICES_MEMORY_CACHE[key]
    dev_list = [('Samsung', 'SM-E135F', 'Mali-G52', 'Android OS 14 / API-34', 1672, 750, '338', 3702, 'ARM64 FP ASIMD AES | 2002 | 8'), ('Samsung', 'SM-G998B', 'Adreno (TM) 660', 'Android OS 12 / API-31', 2400, 1080, '400', 5602, 'ARM64 FP ASIMD AES | 2840 | 8'), ('Xiaomi', '2201122G', 'Adreno (TM) 730', 'Android OS 13 / API-33', 2400, 1080, '400', 6144, 'ARM64 FP ASIMD AES | 3000 | 8'), ('Realme', 'RMX3700', 'Mali-G710', 'Android OS 14 / API-34', 2412, 1080, '394', 5800, 'ARM64 FP ASIMD AES | 2850 | 8'), ('OnePlus', 'CPH2451', 'Adreno (TM) 740', 'Android OS 13 / API-33', 2340, 1080, '410', 6400, 'ARM64 FP ASIMD AES | 3100 | 8'), ('Vivo', 'V2203', 'Mali-G710', 'Android OS 12 / API-31', 2376, 1080, '398', 5500, 'ARM64 FP ASIMD AES | 2800 | 8'), ('Poco', 'M2102J20SG', 'Adreno (TM) 660', 'Android OS 13 / API-33', 2400, 1080, '395', 5602, 'ARM64 FP ASIMD AES | 2960 | 8')]
    brand, model, gpu, os_ver, sw, sh, dpi, mem, proc = random.choice(dev_list)
    dev = {'unique_device_id': f'Google|{uuid.uuid4()}', 'brand': brand, 'model': model, 'gpu_renderer': gpu, 'system_software': os_ver, 'screen_width': sw, 'screen_height': sh, 'screen_dpi': dpi, 'memory': mem, 'processor_details': proc, 'client_ip': random.choice([f'103.{random.randint(4, 15)}.{random.randint(0, 255)}.{random.randint(1, 254)}', f'27.{random.randint(123, 147)}.{random.randint(0, 255)}.{random.randint(1, 254)}', f'202.{random.randint(134, 140)}.{random.randint(0, 255)}.{random.randint(1, 254)}', f'110.{random.randint(232, 235)}.{random.randint(0, 255)}.{random.randint(1, 254)}'])}
    _DEVICES_MEMORY_CACHE[key] = dev
    _bg_write_json(DEVICES_FILE, dict(_DEVICES_MEMORY_CACHE), indent=2)
    return dev
def _blitz_purge_device(uid):
    """Remove a deleted id's device binding from devices.json."""
    try:
        _load_devices_cache_once()
        k = str(uid)
        if k in _DEVICES_MEMORY_CACHE:
            _DEVICES_MEMORY_CACHE.pop(k, None)
            _bg_write_json(DEVICES_FILE, dict(_DEVICES_MEMORY_CACHE), indent=2)
            return True
    except Exception:
        pass
    return False

_DNS_CACHE: Dict[str, Tuple[str, float]] = {}
_DNS_CACHE_TTL = 300.0

class _ThreadRequestsClient:
    """Drop-in async HTTP client backed by requests.Session in asyncio.to_thread.
    Avoids Python 3.14 + Termux anyio/httpcore TLS handshake hangs & CancelledError."""
    def __init__(self, timeout=15.0):
        self.timeout = timeout
        self._local = threading.local()

    def _sess(self) -> requests.Session:
        s = getattr(self._local, 's', None)
        if s is None:
            s = requests.Session()
            s.verify = False
            adapter = requests.adapters.HTTPAdapter(pool_connections=32, pool_maxsize=64, max_retries=1)
            s.mount('http://', adapter)
            s.mount('https://', adapter)
            self._local.s = s
        return s

    def _sync_req(self, method, url, **kwargs):
        if 'content' in kwargs and 'data' not in kwargs:
            kwargs['data'] = kwargs.pop('content')
        kwargs.setdefault('timeout', self.timeout)
        kwargs['verify'] = False
        return self._sess().request(method, url, **kwargs)

    async def get(self, url, **kwargs):
        return await asyncio.to_thread(self._sync_req, 'GET', url, **kwargs)

    async def post(self, url, **kwargs):
        return await asyncio.to_thread(self._sync_req, 'POST', url, **kwargs)

    async def head(self, url, **kwargs):
        return await asyncio.to_thread(self._sync_req, 'HEAD', url, **kwargs)

client = _ThreadRequestsClient(timeout=15.0)

async def resolve_host_cloudflare(hostname, fallback_tcp: bool=False):
    if not hostname:
        return hostname
    h = str(hostname).strip()
    parts = h.split('.')
    if len(parts) == 4 and all((p.isdigit() and 0 <= int(p) <= 255 for p in parts)):
        return h
    now = time.time()
    cached = _DNS_CACHE.get(h)
    if cached and now < cached[1]:
        return cached[0]
    try:
        loop = asyncio.get_running_loop()
        info = await asyncio.wait_for(loop.getaddrinfo(h, None, family=socket.AF_INET), timeout=2.0)
        if info:
            ip = info[0][4][0]
            _DNS_CACHE[h] = (ip, now + _DNS_CACHE_TTL)
            return ip
    except Exception:
        pass
    for doh_url, doh_hdrs in ((f'https://1.1.1.1/dns-query?name={h}&type=A', {'accept': 'application/dns-json', 'Host': 'cloudflare-dns.com'}), (f'https://8.8.8.8/resolve?name={h}&type=A', {'accept': 'application/json'})):
        try:
            r = await client.get(doh_url, headers=doh_hdrs, timeout=2.5)
            if r.status_code == 200:
                answers = r.json().get('Answer') or []
                ips = [a['data'] for a in answers if a.get('type') == 1 and a.get('data')]
                if ips:
                    ip = ips[0]
                    _DNS_CACHE[h] = (ip, now + _DNS_CACHE_TTL)
                    return ip
        except Exception:
            pass
    return '202.81.106.94' if fallback_tcp else h

def optimize_tcp_socket(sock):
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
    except Exception:
        pass

def optimize_udp_socket(sock):
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
    except Exception:
        pass
headers = {'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)', 'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip', 'Content-Type': 'application/x-www-form-urlencoded', 'X-Unity-Version': '2018.4.12f1', 'X-GA-SV': '1791861029', 'X-GA': 'v1 1', 'ReleaseVersion': 'OB56'}
# HTTP protobuf body cipher (WORKSHOP family: MajorLogin/GetLoginData/
# ChooseRegion/RequestJoinClan...). The key ROTATES server-side: the captured
# Yg&tc pair died 2026-12-16 ~18:30 IST; the live pair is the static_api_crypto
# one. Alternates kept for reference / manual rotation:
#   next-rotation candidate: b'&l87h*%W9j45j$ya' / b'Jh7%$ga$yei*tap#'
#   retired 2026-12-16:      b'Yg&tc%DEuh6%Zc^8' / b'6oyZDr22E3ychjM%'
BODY_KEYS = [
    (b'4>!?DMF*4U+:T$.4', b'tru1*eN!tIC.b}j~'),
    (b'&l87h*%W9j45j$ya', b'Jh7%$ga$yei*tap#'),
    (b'Yg&tc%DEuh6%Zc^8', b'6oyZDr22E3ychjM%'),
]
_ACTIVE_BODY_KEY_IDX = 0
AES_KEY, AES_IV = BODY_KEYS[0]
CRC7_TABLE = bytes([0, 9, 18, 27, 36, 45, 54, 63, 72, 65, 90, 83, 108, 101, 126, 119, 25, 16, 11, 2, 61, 52, 47, 38, 81, 88, 67, 74, 117, 124, 103, 110, 50, 59, 32, 41, 22, 31, 4, 13, 122, 115, 104, 97, 94, 87, 76, 69, 43, 34, 57, 48, 15, 6, 29, 20, 99, 106, 113, 120, 71, 78, 85, 92, 100, 109, 118, 127, 64, 73, 82, 91, 44, 37, 62, 55, 8, 1, 26, 19, 125, 116, 111, 102, 89, 80, 75, 66, 53, 60, 39, 46, 17, 24, 3, 10, 86, 95, 68, 77, 114, 123, 96, 105, 30, 23, 12, 5, 58, 51, 40, 33, 79, 70, 93, 84, 107, 98, 121, 112, 7, 14, 21, 28, 35, 42, 49, 56, 65, 72, 83, 90, 101, 108, 119, 126, 9, 0, 27, 18, 45, 36, 63, 54, 88, 81, 74, 67, 124, 117, 110, 103, 16, 25, 2, 11, 52, 61, 38, 47, 115, 122, 97, 104, 87, 94, 69, 76, 59, 50, 41, 32, 31, 22, 13, 4, 106, 99, 120, 113, 78, 71, 92, 85, 34, 43, 48, 57, 6, 15, 20, 29, 37, 44, 55, 62, 1, 8, 19, 26, 109, 100, 127, 118, 73, 64, 91, 82, 60, 53, 46, 39, 24, 17, 10, 3, 116, 125, 102, 111, 80, 89, 66, 75, 23, 30, 5, 12, 51, 58, 33, 40, 95, 86, 77, 68, 123, 114, 105, 96, 14, 7, 28, 21, 42, 35, 56, 49, 70, 79, 84, 93, 98, 107, 112, 121])
_DELTA = 2654435769
_ROUNDS = 16
_FIELD_SIZES = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}
_FIELD_NAMES = {0: 'sendOption', 1: 'cmd', 2: 'orderId', 3: 'flags', 4: 'length'}

class _NX:
    R = '\x1b[0m'
    B = '\x1b[1m'
    DIM = '\x1b[38;5;240m'
    ICE = '\x1b[38;5;255m'
    SLATE = '\x1b[38;5;245m'

class Colors:
    GREEN = '\x1b[38;5;48m'
    FAIL = '\x1b[38;5;196m'
    WARNING = '\x1b[38;5;214m'
    CYAN = '\x1b[38;5;51m'
    MAGENTA = '\x1b[38;5;199m'
    WHITE = '\x1b[38;5;252m'
    HEADER = '\x1b[38;5;199m'
    ENDC = '\x1b[0m'
    RESET = '\x1b[0m'

_PB_TAGS = {' ✓': ('✔', 'OK'), ' ✗': ('✖', 'ERROR'), ' !': ('⚠', 'WARN'),
            ' i': ('◈', 'INFO'), '': ('◈', 'SYS')}

def _pb(tag, t, color=Colors.WHITE):
    try:
        if not isinstance(bot_state, _StubState):
            return
        glyph, label = _PB_TAGS.get(tag, ('◈', 'SYS'))
        print(f'{_NX.DIM}{datetime.now().strftime("%H:%M:%S")}{_NX.R} '
              f'{color}{_NX.B}▐ {glyph} {label.ljust(5)}▌{_NX.R} '
              f'{_NX.ICE}{t}{_NX.R}', flush=True)
    except Exception:
        pass

def print_colored(t, c=Colors.WHITE):
    _pb('', t, c)
    try:
        bot_state.log(t, 'info')
    except Exception:
        pass

def print_success(t):
    _pb(' ✓', t, Colors.GREEN)
    try:
        bot_state.log(t, 'success')
    except Exception:
        pass

def print_error(t):
    _pb(' ✗', t, Colors.FAIL)
    try:
        bot_state.log(t, 'error')
    except Exception:
        pass

def print_warning(t):
    _pb(' !', t, Colors.WARNING)
    try:
        bot_state.log(t, 'warning')
    except Exception:
        pass

def print_info(t):
    _pb(' i', t, Colors.CYAN)
    try:
        bot_state.log(t, 'info')
    except Exception:
        pass

def get_proto_field(d, key, default=None):
    if not d or not isinstance(d, dict):
        return default
    if key in d:
        v = d[key].get('data')
        return v if v is not None else default
    if str(key) in d:
        v = d[str(key)].get('data')
        return v if v is not None else default
    return default
_match_counters: Dict[str, int] = {}
_match_counter_lock = asyncio.Lock()
_active_match_tasks: Dict[str, set] = {}
_clan_file_lock = threading.Lock()

def register_match_task(uid: Any, task: asyncio.Task):
    k = str(uid)
    s = _active_match_tasks.setdefault(k, set())
    s.add(task)

    def _done(_t):
        try:
            _active_match_tasks.get(k, set()).discard(_t)
        except Exception:
            pass
    task.add_done_callback(_done)

def cancel_matches_for_uid(uid: Any):
    k = str(uid)
    tasks = list(_active_match_tasks.pop(k, set()))
    for t in tasks:
        if t and (not t.done()):
            try:
                t.cancel()
            except Exception:
                pass

async def _inc_match(uid):
    async with _match_counter_lock:
        _match_counters[uid] = _match_counters.get(uid, 0) + 1
        return _match_counters[uid]

async def _dec_match(uid):
    async with _match_counter_lock:
        if uid in _match_counters and _match_counters[uid] > 0:
            _match_counters[uid] -= 1
        return _match_counters.get(uid, 0)

async def _get_match_count(uid):
    async with _match_counter_lock:
        return _match_counters.get(uid, 0)

async def _get_total_match_count():
    async with _match_counter_lock:
        return sum(_match_counters.values())

def _new_team_state():
    return {'peers': {}, 'known_uids': set(), 'fixed_leader': None, 'leader_uid': None, 'team_code': None, 'pk_code': None, 'searching': False, 'search_started_at': None, 'epoch': 0, 'consecutive_search_timeouts': 0, 'members': set(), 'confirmed_members': set(), 'last_accept': {}, 'ready_event': None, 'team_size': 0, 'members_lock': asyncio.Lock(), 'lock': asyncio.Lock()}

async def _trigger_squad_restart(ts: dict, reason: str='Squad restart'):
    async with ts['lock']:
        ts['epoch'] = int(ts.get('epoch', 0)) + 1
        ts['searching'] = False
        ts['search_started_at'] = None
        ts['team_code'] = None
        ts['pk_code'] = None
        ts['last_accept'] = {}
        if ts.get('fixed_leader'):
            ts['leader_uid'] = ts['fixed_leader']
        ev = ts.get('ready_event')
        if ev is not None:
            ev.set()
    await _team_member_reset(keep_leader=False, ts=ts)
    print_warning(f"[SQUAD] {reason} (cycle #{ts['epoch']})")
_team_state = _new_team_state()
_team_states: Dict[str, dict] = {'default': _team_state}

def _get_team_state(group_id: Optional[str]=None) -> dict:
    gid = str(group_id or 'default')
    if gid not in _team_states:
        _team_states[gid] = _new_team_state()
    return _team_states[gid]


def _ts_team_size(ts) -> int:
    """Fixed squad size for this team-state (set at grouping time; 0 = full 4)."""
    try:
        v = int(ts.get('team_size') or 0)
    except Exception:
        v = 0
    return v if 2 <= v < TEAM_SIZE else TEAM_SIZE
async def _team_member_join(uid, ts=None, confirmed: bool=False):
    ts = ts or _team_state
    uid = str(uid)
    async with ts['members_lock']:
        before = len(ts['members'])
        ts['members'].add(uid)
        if confirmed:
            ts.setdefault('confirmed_members', set()).add(uid)
        after = len(ts['members'])
    if confirmed and await _team_member_count(ts=ts) >= _ts_team_size(ts):
        ev = ts.get('ready_event')
        if ev is not None:
            ev.set()
    if after != before:
        print_success(f'[TEAM]  In team ({after}/{_ts_team_size(ts)}) | joined: {uid}')
        try:
            for p_uid in list(ts['peers'].keys()):
                role = 'LEADER' if ts['leader_uid'] == p_uid else 'MEMBER'
                joined = p_uid in ts['members']
                tag = f'IN_TEAM ({after}/{_ts_team_size(ts)}) [{role}]' if joined else f'JOINING ({after}/{_ts_team_size(ts)}) [{role}]'
                bot_state.update_status(p_uid, tag, await _get_match_count(p_uid))
        except Exception:
            pass
    return after

async def _team_member_leave(uid, ts=None):
    ts = ts or _team_state
    async with ts['members_lock']:
        ts['members'].discard(str(uid))
        ts.setdefault('confirmed_members', set()).discard(str(uid))

async def _team_member_count(ts=None):
    ts = ts or _team_state
    async with ts['members_lock']:
        return len(ts['members'])

async def _team_member_reset(keep_leader=True, ts=None):
    ts = ts or _team_state
    async with ts['members_lock']:
        ts['members'].clear()
        ts.setdefault('confirmed_members', set()).clear()
        if keep_leader and ts['leader_uid']:
            ts['members'].add(ts['leader_uid'])
            ts['confirmed_members'].add(ts['leader_uid'])
_token_cache_memo = {}
_token_cache_memo_time = 0.0
_TOKEN_CACHE_MEMO_TTL = 60.0

def _json_serializer(obj):
    if isinstance(obj, (bytes, bytearray)):
        return {'__bytes_hex__': bytes(obj).hex()}
    raise TypeError(f'not serializable: {type(obj)}')

def _json_deserializer(obj):
    if isinstance(obj, dict):
        if '__bytes_hex__' in obj and len(obj) == 1:
            try:
                return bytes.fromhex(obj['__bytes_hex__'])
            except Exception:
                return b''
        return {k: _json_deserializer(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_json_deserializer(x) for x in obj]
    return obj

def _load_token_cache():
    global _token_cache_memo, _token_cache_memo_time
    now = time.time()
    if _token_cache_memo and now - _token_cache_memo_time < _TOKEN_CACHE_MEMO_TTL:
        return _token_cache_memo
    if not os.path.exists(TOKEN_CACHE_FILE):
        return {}
    try:
        with open(TOKEN_CACHE_FILE, 'r', encoding='utf-8') as f:
            content = f.read().strip()
    except OSError as e:
        # Disk/IO trouble reading the cache — keep the file, just run uncached.
        print_error(f'Token cache read error (file kept): {e}')
        return {}
    try:
        if not content:
            return {}
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError('root must be dict')
        parsed = _json_deserializer(data)
        _token_cache_memo = parsed
        _token_cache_memo_time = now
        return parsed
    except Exception as e:
        print_error(f'Token cache corrupt -> delete: {e}')
        try:
            os.remove(TOKEN_CACHE_FILE)
        except Exception:
            pass
        return {}

def _save_token_cache(cache):
    global _token_cache_memo, _token_cache_memo_time
    try:
        snap = dict(cache)
        _token_cache_memo = snap
        _token_cache_memo_time = time.time()
        payload = json.dumps(snap, separators=(',', ':'), default=_json_serializer)
        threading.Thread(target=_atomic_write_json_sync, args=(TOKEN_CACHE_FILE, payload), daemon=True).start()
    except Exception as e:
        print_error(f'Cache save: {e}')

_INVALIDATED_UIDS: set = set()


def _parse_session_key_bytes(val) -> Optional[bytes]:
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
    elif isinstance(val, str) and len(val) == 32:
        try:
            b = bytes.fromhex(val)
        except Exception:
            return None
    elif isinstance(val, dict) and '__bytes_hex__' in val:
        try:
            b = bytes.fromhex(val['__bytes_hex__'])
        except Exception:
            return None
    else:
        return None
    if len(b) != 16:
        return None
    # Reject HTTP body keys masquerading as TCP session keys
    if b in {k for k, _ in BODY_KEYS} or b in {v for _, v in BODY_KEYS}:
        return None
    return b


def cache_get(uid):
    uid_s = str(uid)
    if uid_s in _INVALIDATED_UIDS:
        return None
    cache = _load_token_cache()
    e = cache.get(uid_s)
    if e:
        ca = float(e.get('cached_at') or 0)
        if not e.get('token') or (ca > 0 and time.time() - ca > TOKEN_CACHE_TTL):
            cache_invalidate(uid_s)
            return None
    if not e:
        # Only load from accounts.json/teams/ if entry has REAL 16-byte TCP session keys & functional_addrs
        if os.path.exists(ACCOUNTS_FILE):
            try:
                with open(ACCOUNTS_FILE, 'r', encoding='utf-8') as f:
                    accs = json.load(f)
                    for a in accs:
                        if str(a.get('uid')) == uid_s:
                            jwt = a.get('jwt_token') or a.get('token')
                            ak = _parse_session_key_bytes(a.get('aes_ak'))
                            iv = _parse_session_key_bytes(a.get('iv_i'))
                            fa = str(a.get('functional_addrs') or '').strip()
                            if jwt and ak and iv and ':' in fa:
                                reg_a = _canonical_login_region(a.get('region', 'BD'))
                                e = {'account_id': int(a.get('account_id') or uid), 'nickname': a.get('nickname') or a.get('name') or f'@ai3bo_{uid_s[-4:]}', 'region': reg_a, 'level': int(a.get('level', 2) or 2), 'exp': int(a.get('exp', 48) or 48), 'likes': 0, 'token': jwt, 'server_time': int(a.get('server_time') or time.time()), 'aes_ak': ak, 'iv_i': iv, 'functional_addrs': fa, 'informational_addrs': a.get('informational_addrs') or '', 'release_version': 'OB56', 'client_version': '1.135.3', 'server_url': _normalize_server_url(a.get('server_url'), reg_a), 'login_host': region_server(reg_a), 'login_payload_data': b'', 'auth_type': 'guest', 'auth_uid': uid_s, 'auth_password': a.get('password', ''), 'access_token': a.get('access_token', ''), 'cached_at': time.time()}
                                cache[uid_s] = e
                                break
            except Exception:
                pass
        if not e and os.path.exists(TEAMS_DIR):
            try:
                for tf in os.listdir(TEAMS_DIR):
                    if tf.startswith('group_') and tf.endswith('.json'):
                        try:
                            with open(os.path.join(TEAMS_DIR, tf), 'r', encoding='utf-8') as tfp:
                                tdata = json.load(tfp)
                                if time.time() - float(tdata.get('created_at') or 0) > TOKEN_CACHE_TTL:
                                    continue
                                for a in tdata.get('accounts', []):
                                    if str(a.get('uid')) == uid_s:
                                        jwt = a.get('jwt_token') or a.get('token')
                                        ak = _parse_session_key_bytes(a.get('aes_ak'))
                                        iv = _parse_session_key_bytes(a.get('iv_i'))
                                        fa = str(a.get('functional_addrs') or '').strip()
                                        if jwt and ak and iv and ':' in fa:
                                            reg_t = _canonical_login_region(tdata.get('region', 'BD'))
                                            e = {'account_id': int(a.get('account_id') or uid), 'nickname': a.get('nickname') or a.get('name') or f'@ai3bo_{uid_s[-4:]}', 'region': reg_t, 'level': int(a.get('level', 2) or 2), 'exp': int(a.get('exp', 48) or 48), 'likes': 0, 'token': jwt, 'server_time': int(a.get('server_time') or time.time()), 'aes_ak': ak, 'iv_i': iv, 'functional_addrs': fa, 'informational_addrs': a.get('informational_addrs') or '', 'release_version': 'OB56', 'client_version': '1.135.3', 'server_url': _normalize_server_url(a.get('server_url'), reg_t), 'login_host': region_server(reg_t), 'login_payload_data': b'', 'auth_type': 'guest', 'auth_uid': uid_s, 'auth_password': a.get('password', ''), 'access_token': a.get('access_token', ''), 'cached_at': time.time()}
                                            cache[uid_s] = e
                                            break
                                if e:
                                    break
                        except Exception:
                            pass
            except Exception:
                pass
    if not e or not e.get('token'):
        return None
    ak_valid = _parse_session_key_bytes(e.get('aes_ak'))
    iv_valid = _parse_session_key_bytes(e.get('iv_i'))
    if not ak_valid or not iv_valid:
        cache_invalidate(uid_s)
        return None
    e['aes_ak'] = ak_valid
    e['iv_i'] = iv_valid
    _reg_c = _canonical_login_region(e.get('region'))
    _faddr_c = str(e.get('functional_addrs') or '').strip()
    if ':' not in _faddr_c or (_reg_c == 'IND' and _faddr_c == '202.81.106.94:39699'):
        cache_invalidate(uid_s)
        return None
    e['server_url'] = _normalize_server_url(e.get('server_url'), _reg_c)
    e['login_host'] = region_server(_reg_c)
    if str(e.get('account_id', '')).isdigit():
        e['account_id'] = int(e['account_id'])
    if not isinstance(e.get('login_payload_data'), (bytes, bytearray)):
        if isinstance(e.get('login_payload_data'), str):
            try:
                e['login_payload_data'] = bytes.fromhex(e['login_payload_data'])
            except Exception:
                e['login_payload_data'] = b''
        else:
            e['login_payload_data'] = b''
    return e

def cache_set(uid, data):
    uid_s = str(uid)
    ak_valid = _parse_session_key_bytes(data.get('aes_ak'))
    iv_valid = _parse_session_key_bytes(data.get('iv_i'))
    if not ak_valid or not iv_valid:
        return
    _INVALIDATED_UIDS.discard(uid_s)
    if data.get('account_id'):
        _INVALIDATED_UIDS.discard(str(data['account_id']))
    cache = _load_token_cache()
    e = dict(data)
    e['aes_ak'] = ak_valid
    e['iv_i'] = iv_valid
    jitter = random.uniform(-TOKEN_CACHE_TTL * 0.2, TOKEN_CACHE_TTL * 0.2)
    e['cached_at'] = time.time() + jitter
    cache[uid_s] = e
    _save_token_cache(cache)
    if DEBUG_TEAM_PACKETS:
        print_success(f'[CACHE] Saved UID {uid}')

def cache_invalidate(uid):
    uid_s = str(uid)
    _INVALIDATED_UIDS.add(uid_s)
    cache = _load_token_cache()
    if uid_s in cache:
        del cache[uid_s]
        _save_token_cache(cache)

def _update_cache_profile(data, level, exp):
    try:
        keys = []
        if data.get('auth_uid'):
            keys.append(str(data['auth_uid']))
        if data.get('auth_token'):
            keys.append(f"tok_{data['auth_token'][:20]}")
        if not keys:
            return
        cache = _load_token_cache()
        ch = False
        for k in keys:
            if k in cache and isinstance(cache[k], dict):
                cache[k]['level'] = level
                cache[k]['exp'] = exp
                ch = True
        if ch:
            _save_token_cache(cache)
    except Exception:
        pass

async def aes_encrypt(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, AES.block_size))

async def get_playstore_version():
    loop = asyncio.get_event_loop()
    res = await loop.run_in_executor(None, lambda: play_scraper('com.dts.freefiremax', lang='hi', country='id'))
    return res.get('version')
_VER_CACHE: Dict[str, Tuple[Tuple, float]] = {}
_VER_CACHE_LOCK = asyncio.Lock()
_VERCFG_SIGN_CACHE: Dict[str, str] = {}
_APP_VER_CACHE: Dict[str, Tuple[str, float]] = {}
DEFAULT_VERCFG_SIGN = '1.1686d744a88f55b9'

def version_config_invalidate():
    _VER_CACHE.clear()
    print_warning('[VERSION] Cache invalidated')

async def _get_app_version_async(reg: str) -> str:
    now = time.time()
    cached = _APP_VER_CACHE.get(reg)
    if cached and now - cached[1] < 21600.0:
        return cached[0]
    prof = _get_region_profile(reg)
    try:
        ver = await asyncio.wait_for(asyncio.to_thread(get_app_version, reg), timeout=2.5)
        ver = ver or prof['default_client_version']
    except Exception:
        ver = prof['default_client_version']
    _APP_VER_CACHE[reg] = (ver, now)
    return ver

async def version_config(region='ID'):
    reg = _canonical_login_region(region)
    now = time.time()
    if reg in _VER_CACHE and now - _VER_CACHE[reg][1] < 7200.0:
        return _VER_CACHE[reg][0]
    async with _VER_CACHE_LOCK:
        if reg in _VER_CACHE and time.time() - _VER_CACHE[reg][1] < 7200.0:
            return _VER_CACHE[reg][0]
        app_version = await _get_app_version_async(reg)
        lang = REGION_LANG.get(reg, 'en')
        url = f'https://version.ggwhitehawk.com/live/ver.php?version={app_version}&lang={lang}&device=android&channel=android&appstore=googleplay&region={reg}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0'
        try:
            r = await client.get(url)
            r.raise_for_status()
            d = r.json()
            su = d.get('server_url')
            rv = d.get('remote_version')
            lr = d.get('latest_release_version')
            gops = [u.strip() for u in d.get('gop_url', '').split(';') if u.strip()]
            gop_1 = gops[0] if gops else 'https://ffmconnect.ppmainecoonghj.com'
            if d.get('vercfg_sign'):
                _VERCFG_SIGN_CACHE[reg] = str(d['vercfg_sign'])
            if su:
                res = (lr or 'OB56', rv or '1.135.3', su, gop_1, app_version)
                _VER_CACHE[reg] = (res, time.time())
                return res
        except Exception as e:
            print_error(f'[VERCONFIG] {e}')
        prof = _get_region_profile(reg)
        dflt_cv = str(prof.get('default_client_version') or '1.135.3')
        fallback = ('OB56', dflt_cv, region_server(reg) + '/', 'https://ffmconnect.ppmainecoonghj.com', app_version or dflt_cv)
        _VER_CACHE[reg] = (fallback, time.time())
        return fallback

async def get_access_token(uid, password, region_hint=None):
    reg = _canonical_login_region(region_hint)
    cip = _login_client_ip(reg)
    _BAN_CODES = {1013, 1014, 1015, 10013, 10014, 10015, 4026531857}
    _BAN_WORDS = ('ban', 'suspend', 'frozen', 'freeze', 'terminated', 'blocked', 'disabled', 'restricted')

    url_v1 = 'https://100067.connect.garena.com/oauth/guest/token/grant'
    hdrs_v1 = {
        'Host': '100067.connect.garena.com',
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B Build/SP1A.210812.016)',
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'Keep-Alive',
        'X-Forwarded-For': cip,
    }
    data_v1 = {
        'uid': str(uid), 'password': password, 'response_type': 'token',
        'client_type': '2', 'client_secret': HEX_KEY, 'client_id': '100067',
    }

    url_v2 = 'https://100067.connect.garena.com/api/v2/oauth/guest/token:grant'
    dev_id = '02-' + str(uuid.uuid4())
    payload_v2 = json.dumps({
        'client_id': 100067, 'client_secret': HEX_KEY, 'client_type': 2,
        'device_id': dev_id, 'password': password, 'response_type': 'token', 'uid': int(uid) if str(uid).isdigit() else uid,
    }, separators=(',', ':'))
    sig_v2 = hmac.new(API_KEY, payload_v2.encode(), hashlib.sha256).hexdigest()
    hdrs_v2 = {
        'Host': '100067.connect.garena.com',
        'User-Agent': f'GarenaMSDK/4.0.44(Poco M2102J20SG ;Android 12;en;{reg};app 2.136.1 2019118645;)',
        'Accept': 'application/json',
        'Content-Type': 'application/json; charset=utf-8',
        'Accept-Encoding': 'gzip',
        'Connection': 'Keep-Alive',
        'Authorization': f'Signature {sig_v2}',
        'X-Forwarded-For': cip,
    }

    for attempt in range(5):
        use_v2 = (attempt % 2 == 1)
        try:
            if use_v2:
                r = await client.post(url_v2, headers=hdrs_v2, data=payload_v2, timeout=15.0)
            else:
                r = await client.post(url_v1, headers=hdrs_v1, data=data_v1, timeout=15.0)
            if r.status_code == 403:
                pass  # blitz bypass: ignore HTTP 403 ban response
            if r.status_code == 200:
                j = r.json()
                inner = j.get('data') if isinstance(j.get('data'), dict) else j
                oid = inner.get('open_id') or j.get('open_id')
                at = inner.get('access_token') or j.get('access_token')
                pf = inner.get('platform', j.get('platform', 4))
                if oid and at:
                    return (oid, at, pf)
                ec = j.get('error_code') or j.get('code') or j.get('errno')
                em = str(j.get('error_message') or j.get('msg') or j.get('message') or '').lower()
                # blitz bypass: ignore server-side ban code/message on token grant
            if r.status_code == 429:
                await asyncio.sleep(2.0 * (attempt + 1) + random.uniform(0.5, 1.5))
                continue
        except Exception as e:
            if attempt == 4:
                print_warning(f'[TOKEN] {uid} attempt {attempt+1} err: {e}')
        await asyncio.sleep(random.uniform(0.3, 0.8))
    return None

async def parse_results(parsed):
    out = {}
    for r in parsed:
        fd = {'wire_type': r.wire_type}
        if r.wire_type in ('varint', 'string', 'bytes'):
            fd['data'] = r.data
        elif r.wire_type == 'length_delimited':
            fd['data'] = await parse_results(r.data.results)
        out[r.field] = fd
    return out

async def decode_protobuf(data):
    parsed = Parser().parse(data)
    return json.dumps(await parse_results(parsed))

def _manual_dict_to_pb(d):
    if not isinstance(d, dict):
        return d
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out[str(k)] = {'wire_type': 'length_delimited', 'data': _manual_dict_to_pb(v)}
        elif isinstance(v, int):
            out[str(k)] = {'wire_type': 'varint', 'data': v}
        else:
            out[str(k)] = {'wire_type': 'string', 'data': v}
    return out

def decode_protobuf_dict_safe(data):
    try:
        if isinstance(data, (bytes, bytearray, memoryview)):
            raw = bytes(data)
            hex_s = raw.hex()
        else:
            hex_s = str(data)
            raw = bytes.fromhex(hex_s)
        man = _decode_proto_manual(raw)
        if man:
            return _manual_dict_to_pb(man)
        parsed = Parser().parse(hex_s)
        return _recursive_dict(parsed)
    except Exception:
        try:
            hex_s = data.hex() if isinstance(data, (bytes, bytearray, memoryview)) else str(data)
            parsed = Parser().parse(hex_s)
            return _recursive_dict(parsed)
        except Exception:
            return {}

def _recursive_dict(results):
    out = {}
    for r in results:
        fd = {'wire_type': r.wire_type}
        if r.wire_type in ('varint', 'string', 'bytes'):
            fd['data'] = r.data
        elif r.wire_type == 'length_delimited':
            if hasattr(r.data, 'results'):
                fd['data'] = _recursive_dict(r.data.results)
            elif isinstance(r.data, list):
                fd['data'] = _recursive_dict(r.data)
            else:
                fd['data'] = str(r.data)
        out[str(r.field)] = fd
    return out

def _decode_proto_manual(data):
    result = {}
    offset = 0
    data_len = len(data)
    while offset < data_len:
        header = 0
        shift = 0
        while offset < data_len:
            b = data[offset]
            offset += 1
            header |= (b & 127) << shift
            if not b & 128:
                break
            shift += 7
            if shift > 28:
                break
        if header == 0:
            break
        fn = header >> 3
        wt = header & 7
        if fn == 0:
            break
        if wt == 0:
            v = 0
            shift = 0
            while offset < data_len:
                b = data[offset]
                offset += 1
                v |= (b & 127) << shift
                if not b & 128:
                    break
                shift += 7
                if shift > 63:
                    break
            result[fn] = v
        elif wt == 2:
            length = 0
            shift = 0
            while offset < data_len:
                b = data[offset]
                offset += 1
                length |= (b & 127) << shift
                if not b & 128:
                    break
                shift += 7
                if shift > 28:
                    break
            if length > data_len - offset:
                break
            value = data[offset:offset + length]
            offset += length
            try:
                s = value.decode('utf-8')
                if s and all((31 < ord(c) < 127 or ord(c) in (9, 10, 13) for c in s)):
                    result[fn] = s
                else:
                    nested = _decode_proto_manual(value)
                    result[fn] = nested if nested else value.hex()
            except UnicodeDecodeError:
                nested = _decode_proto_manual(value)
                result[fn] = nested if nested else value.hex()
        elif wt == 5:
            offset += 4
        elif wt == 1:
            offset += 8
        else:
            break
    return result

def encode_varint(n):
    if n < 0:
        return b''
    out = bytearray()
    while True:
        b = n & 127
        n >>= 7
        if n:
            b |= 128
        out.append(b)
        if not n:
            break
    return bytes(out)

def build_proto(fields):
    parts = []
    for k, v in fields.items():
        if isinstance(v, dict):
            nested = build_proto(v)
            parts.append(encode_varint(k << 3 | 2) + encode_varint(len(nested)) + nested)
        elif isinstance(v, int):
            parts.append(encode_varint(k << 3 | 0) + encode_varint(v))
        elif isinstance(v, (str, bytes)):
            ev = v.encode() if isinstance(v, str) else v
            parts.append(encode_varint(k << 3 | 2) + encode_varint(len(ev)) + ev)
    return b''.join(parts)

def encrypt_api(plain_hex):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(bytes.fromhex(plain_hex), AES.block_size)).hex()

def encrypt_api_bytes(plain_bytes):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain_bytes, AES.block_size))
encrypt_aes = encrypt_api

def _pb_varint(fn, val):
    return encode_varint(fn << 3 | 0) + encode_varint(val)

def _pb_length(fn, val):
    enc = val.encode('utf-8') if isinstance(val, str) else val
    return encode_varint(fn << 3 | 2) + encode_varint(len(enc)) + enc

def create_proto(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(field, str):
            field = int(field)
        if isinstance(value, dict):
            packet.extend(_pb_length(field, bytes(create_proto(value))))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    packet.extend(_pb_length(field, bytes(create_proto(item))))
                elif isinstance(item, str):
                    packet.extend(_pb_length(field, item))
                elif isinstance(item, (bytes, bytearray)):
                    packet.extend(_pb_length(field, bytes(item)))
                elif isinstance(item, bool):
                    packet.extend(_pb_varint(field, 1 if item else 0))
                elif isinstance(item, int):
                    packet.extend(_pb_varint(field, item))
        elif isinstance(value, bool):
            packet.extend(_pb_varint(field, 1 if value else 0))
        elif isinstance(value, int):
            packet.extend(_pb_varint(field, value))
        elif isinstance(value, str):
            packet.extend(_pb_length(field, value))
        elif isinstance(value, (bytes, bytearray)):
            packet.extend(_pb_length(field, bytes(value)))
    return bytes(packet)

def create_packet(Pk, N, K, V):
    # N must be the 2-byte frame cmd in hex ('0514' IND / '0519' BD,ID / '0515'
    # else). The wire frame is [cmd 1B][region 1B][u32BE body_len][body]; longer
    # prefixes such as '05140300' shift bytes into the u32BE length field (the
    # server then waits for tens of MB and RSTs after its ~1s read timeout).
    # The lobby message type belongs in proto field 1, NOT in the frame prefix.
    if len(N) > 4:
        raise ValueError(
            f'create_packet: frame prefix N={N!r} must be 4 hex chars (2 bytes), '
            f"e.g. _sq_prefix('05', region) == '0514'/'0519'/'0515' — message "
            f'type goes in proto field 1 (1=create,4=join,9=start,15=ready,72=get)')
    if isinstance(K, str):
        K = bytes.fromhex(K) if len(K) == 32 else K.encode()
    if isinstance(V, str):
        V = bytes.fromhex(V) if len(V) == 32 else V.encode()
    PkEnc = AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(Pk), 16)).hex()
    L = len(PkEnc) // 2
    hexlen = hex(L)[2:]
    if len(hexlen) % 2 != 0:
        hexlen = '0' + hexlen
    pad_len = 12 - len(N) - len(hexlen)
    if pad_len < 0:
        pad_len = 0
    return bytes.fromhex(N + '0' * pad_len + hexlen + PkEnc)

def _sq_prefix(base, region='BD'):
    reg = str(region).upper() if region else 'BD'
    if reg in ('ID', 'BD'):
        return base + '19'
    if reg == 'IND':
        return base + '14'
    return base + '15'
OB56_MAP_RESOURCES = [{1: 3, 2: 394}, {1: 4, 2: 391}, {1: 5, 2: 192}, {1: 29, 2: 204}, {1: 22, 2: 120}, {1: 14, 2: 175}, {1: 21}]

def create_team(key, iv, region='BD', game_version='1.135.3', mode=1, match_mode=1):
    region = str(region).upper() if region else 'BD'
    cmd = _sq_prefix('05', region)
    fields = {1: 1, 2: {2: bytes.fromhex('01'), 3: int(mode), 4: 3, 5: 'en', 8: {1: 'IDC3', 2: 123, 3: region}, 9: 2, 10: bytes.fromhex('01090a0b1219202729'), 11: 1, 13: int(match_mode), 14: {1: '08FBA33B4BABE2790205390333330000009700050092005F72697EB2134DCBB2467625142201040e38e848dc0e748c3f6aa04d81000000ff1113090dcacfa16d', 2: 478, 3: '7e585d55', 4: 'y[Z]', 6: 12, 7: '15686677735a7506101c', 8: str(game_version), 9: 3, 10: 1, 11: '03626253513637754174'}, 19: 329, 21: bytes.fromhex('374f521955'), 24: OB56_MAP_RESOURCES, 27: 'a_6534489873065906362'}}
    return create_packet(create_proto(fields).hex(), cmd, key, iv)

def team_fresh(account_id, key, iv, region='BD'):
    cmd = _sq_prefix('05', region)
    return create_packet(create_proto({1: 72, 2: {1: int(account_id)}}).hex(), cmd, key, iv)

def invite_player_in_team(target_uid, key, iv, region='BD'):
    reg = str(region).upper() if region else 'BD'
    return create_packet(create_proto({1: 2, 2: {1: int(target_uid), 2: reg, 4: 1}}).hex(), _sq_prefix('05', region), key, iv)

def accept_team_invite(target_uid, group_id, key, iv, region='BD', game_version='1.135.3'):
    reg = str(region).upper() if region else 'BD'
    fields = {1: 4, 2: {1: int(target_uid), 3: int(target_uid), 4: bytes.fromhex('0107090a0b120f19202729'), 8: 1, 9: {1: '08FBA33B0522052002041B0222220007000C00010004000547E265AE1080779546762514110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d', 2: 235, 3: {14: 80, 11: 86}, 4: '{Y\\R', 6: 13, 7: {2: 4}, 8: str(game_version or '1.135.3'), 9: 2, 10: 1, 11: '0362625351'}, 10: str(group_id), 11: {'1': 'IDC3', '2': 107, '3': reg}, 13: 'en', 16: '374f5219', 20: {1: 21}, 23: 'a_6534489873065906362', 24: 'https://dl-sg-production.freefiremobile.com/', 27: {1: 2, 2: 4}}}
    return create_packet(create_proto(fields).hex(), _sq_prefix('05', region), key, iv)

def start_match_team(account_id, key, iv, region='BD', mode=1, match_mode=1):
    cmd = _sq_prefix('05', region)
    reg = str(region).upper() if region else 'BD'
    fields = {1: 9, 2: {1: int(account_id), 3: int(mode), 4: 3, 7: {1: 'IDC3', 2: 410, 3: reg}, 8: int(match_mode), 13: int(match_mode), 14: int(match_mode)}}
    return create_packet(create_proto(fields).hex(), cmd, key, iv)

def ready_for_game(uid, key, iv, region='BD'):
    cmd = _sq_prefix('05', region)
    return create_packet(create_proto({1: 15, 2: {1: int(uid), 2: 1}}).hex(), cmd, key, iv)
REGION_PROFILES: Dict[str, Dict[str, Any]] = {'IND': {'pkg_name': 'com.dts.freefiremax', 'apk_hash': '644e5aca78dc8b9e3fb750c35bb35d17', 'app_dir': '/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.dts.freefiremax-_eDk_pQQMiFk1YUeqwJBvQ==', 'lib_arch': 'arm64', 'lib_field_73': 3, 'lib_field_76': 3, 'cpu_arch_field_81': '64', 'cpu_details': 'ARM64 FP ASIMD AES | 2200 | 8', 'screen_w': 2340, 'screen_h': 1080, 'dpi': '295', 'mem_field_16': 5586, 'gpu_renderer': 'Mali-G57 MC2', 'gpu_version': 'OpenGL ES 3.2 v1.r38p1', 'model': 'samsung SM-A155F', 'os_version': 'Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)', 'carrier': 'airtel', 'net_type': 'CarrierDataNetwork', 'net_apn': 'airtel', 'net_gen': '4G', 'city': 'Coimbatore', 'state': 'TN', 'client_version_code': '2019118645', 'memory_sig_94': 'KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSYQhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H', 'storage_95': 111207, 'hotfix_106': 'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|522342f04ca0372990b10ac3d5a68310', 'hotfix_hash_107': '1.763c4ba554933976', 'mem_60': 108009, 'mem_61': 3859, 'mem_62': 5023, 'mem_64': 3987, 'mem_65': 108009, 'mem_66': 3987, 'mem_67': 108009, 'field_70': 4, 'region_code_26': 'IND', 'field_104': 11921, 'default_client_version': '1.135.3', 'play_pkg': 'com.dts.freefiremax'}, 'DEFAULT': {'pkg_name': 'com.dts.freefiremax', 'apk_hash': '644e5aca78dc8b9e3fb750c35bb35d17', 'app_dir': '/data/app/~~yACsV8QOk9OexgajWQP30A==/com.dts.freefiremax-Bi_wPVrrhYM2nYncc29q7Q==', 'lib_arch': 'arm64', 'lib_field_73': 3, 'lib_field_76': 1, 'cpu_arch_field_81': '64', 'cpu_details': 'ARM64 FP ASIMD AES | 2002 | 8', 'screen_w': 1672, 'screen_h': 750, 'dpi': '338', 'mem_field_16': 3702, 'gpu_renderer': 'Mali-G52', 'gpu_version': 'OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8', 'model': 'samsung SM-E135F', 'os_version': 'Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)', 'carrier': 'airtel', 'net_type': 'CarrierDataNetwork', 'net_apn': 'airtel', 'net_gen': 'Cellular', 'city': 'Khulna', 'state': 'D', 'client_version_code': '2019118645', 'memory_sig_94': 'KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG', 'storage_95': 111107, 'hotfix_106': 'https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|522342f04ca0372990b10ac3d5a68310', 'hotfix_hash_107': '1.ca0297f5195a4bdf', 'mem_60': 52037, 'mem_61': 5355, 'mem_62': 3723, 'mem_64': 5483, 'mem_65': 52037, 'mem_66': 5483, 'mem_67': 52037, 'field_70': 2, 'region_code_26': 'ID', 'field_104': 53792, 'default_client_version': '1.135.3', 'play_pkg': 'com.dts.freefiremax'}}

def _get_region_profile(region: str) -> Dict[str, Any]:
    return REGION_PROFILES.get((region or 'ID').upper(), REGION_PROFILES['DEFAULT'])

def get_app_version(region: str='ID') -> str:
    prof = _get_region_profile(region)
    # Keep the build-matched remote version; Play Store and remote versions differ.
    return str(prof['default_client_version'])
_BRR_14_1 = '088B823F5EADA61E020101000000000000130002001100014F7328B60F0000004676251400000000000000000000000000000000000000ff00000000cacfa16d'
_BRR_14_3 = '7e585b531407064e5c060f5c545605510454060e0f565a0855000f5700035a530501545107070f061109074b7d5c47424e1e061e091f1409034b0651787401576e46627e7d644e407464567f730e770f637c047f7f051506447b5a645670557f4279637f76515773704f597657585a5b565764410b115e59594c1e647e1a714642094a606a66470644425348544360134b7f4e400f6f7d705d426a1e410e0a150701447c7d404954417d7c43047e42537d64797c07467f780c5c6e0e797e0b140e4a460f6618536265196d0f7241625c4453437e5d4e1d7819574e44790c14044b1d704a5c70461740565e78586c404f455a5a03070f634e0640517f0a1b084b734f02707b5b4f79080300447a664575624c725b7d5552565b5c02051506004d060f475f4e737f7d5f0c677342414c7066536701705f70615d4c510f1b054b701a0652646507764e1d055e055f600257431957057013771c61070b150644504e7f50407c6e770763610345696871036442551d4b4c007f74720b1404064e49710113505e4479517a405363634a434207004e78014d5f784f700a15024a59444b5f7f5e5f5c774554435f1362705041547c6641190b6c6c4005'
_BRR_14_7 = '1c07444b420505050507161c627f716373697b5f547150535453'
_BRR_14_11 = 'bbSQ68RnTqvPAtV2KyoVlUpGpMXJXdsTiFVIfJ+7BSOgmZQUjUvIfl0abSNF8A1HaobXTtLCKIlke271rUesYIqWs6tBxcqptWSENyp+OpIiHEebgPPkp8mJfTKx7/xyTOd5+r5nUtDiWOsvk4x70kFRzYYsXslFyxgcs7i+Gd8pistEh4oIKBhK/pqObAPonP2MRfykXVlwr2aqYNWaiKvwg160yg5QMrxBhKPEktDUEREOLOOqTn7BgyPCchOSmO3O8665pTjHzZx4wKV+Hz7KcuPNqZMWBrsFwcw8/eACZfvSWDZKhXivvchspGQatFjdQV83z+czsP+ALOPx2Rvf1Yw1LAp5PgOw2clCOQ9hOxyyv8mq4RDK1cJDGOT/L8xrv08eZpExjA7g5P6uf0B8To3U8sKTKHevbdoRAC/lUfWL9PaS6jLp9cN9VLgpe1/xpLkc8dw9X4PpGswKOeeuR2Vm8oX15lhOWj3oLMfzgXssimHxrAQrRG/nHre5Nn4cXhnA/MAG3SrDErspw+lquHeq4ZGjUpxo+fjKk2SymcYgAO2RW0IsyV9b9vJ5j771OZd2PJs05ThGtVgFA/hWg/tAmYv5S0y4y52b1AOiaqtkmp6HNjguqYIaE90v5uOmlBOBeMwMD/Lb3mRs9vQRTZNxN3nsQ/2FZwMbt52n3pUNmSvfLyacmJ1nZy2LDTIXAbRXgk561x4='

def blitz_br_create_team(key, iv, game_version='1.135.3', region='BD'):
    reg = str(region or 'BD').upper()
    fields = {1: 1, 2: {2: bytes.fromhex('01'), 3: 1, 4: 3, 5: 'en', 8: [{1: 'IDC2', 3: reg}, {1: 'IDC3', 3: reg}, {1: 'IDC1', 3: reg}], 9: 2, 10: bytes.fromhex('01090a0b1219202729'), 11: 1, 13: 1, 14: {1: _BRR_14_1, 2: 181, 3: bytes.fromhex(_BRR_14_3), 4: 'vYY]', 6: 12, 7: bytes.fromhex(_BRR_14_7), 8: str(game_version or '1.135.3'), 9: 6, 10: 1, 11: b'\x03' + _BRR_14_11.encode()}, 19: 329, 21: bytes.fromhex('374f521955'), 24: OB56_MAP_RESOURCES}}
    return blitz_br_create_packet(blitz_br_create_proto(fields).hex(), _blitz_br_prefix(reg), key, iv)

def blitz_br_create_proto(fields):
    return create_proto(fields)

def blitz_br_create_packet(hex_data, prefix, key, iv):
    return create_packet(hex_data, prefix, key, iv)

def _blitz_br_prefix(region='BD'):
    reg = str(region).upper() if region else 'BD'
    if reg == 'IND':
        return '0514'
    if reg == 'BD':
        return '0519'
    return '0515'

def blitz_br_join_match(account_id, group_id, key, iv, region='BD', game_version='1.135.3'):
    reg = str(region or 'BD').upper()
    fields = {1: 4, 2: {1: int(account_id), 3: int(account_id), 4: bytes.fromhex('0107090a0b120f19202729'), 8: 1, 9: {1: '08FBA33B0522052002041B0222220007000C00010004000547E265AE1080779546762514110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d', 2: 235, 3: {14: 80, 11: 86}, 4: '{Y\\R', 6: 13, 7: {2: 4}, 8: str(game_version), 9: 2, 10: 1, 11: '0362625351'}, 10: str(group_id), 11: {1: 'IDC3', 2: 107, 3: reg}, 13: 'en', 16: '374f5219', 20: {1: 21}, 23: 'a_6534489873065906362', 24: 'https://dl-sg-production.freefiremobile.com/', 27: {1: 2, 2: 4}}}
    return blitz_br_create_packet(blitz_br_create_proto(fields).hex(), _blitz_br_prefix(reg), key, iv)

def blitz_br_start_match(account_id, key, iv, region='BD'):
    reg = str(region or 'BD').upper()
    fields = {1: 9, 2: {1: int(account_id), 7: {1: 'IDC3', 2: 410, 3: reg}}}
    return blitz_br_create_packet(blitz_br_create_proto(fields).hex(), _blitz_br_prefix(reg), key, iv)

def blitz_br_get_team(account_id, key, iv):
    return blitz_br_create_packet(blitz_br_create_proto({1: 72, 2: {1: int(account_id)}}).hex(), '0515', key, iv)
BLITZ_create_team = blitz_br_create_team
BLITZ_create_proto = blitz_br_create_proto
BLITZ_create_packet = blitz_br_create_packet
_BLITZ_br_prefix = _blitz_br_prefix
BLITZ_join_match = blitz_br_join_match
BLITZ_start_match = blitz_br_start_match
BLITZ_get_team = blitz_br_get_team
_REAL_CLIENT_PROFILE = {8: 'Android OS 11 / API-30 (RP1A.200720.012/P7UH_JDC)', 9: 'Handheld', 12: 1080, 13: 2400, 14: '409', 15: 'ARM64 FP ASIMD AES VMH | 3052 | 10', 16: 4086, 17: 'Adreno (TM) 730', 18: 'OpenGL ES 3.2 v1.r42p1', 24: 'Handheld', 25: 'Poco M2102J20SG', 57: '1ac4b80ecf0478a44203bf8fac6120f5', 60: 84552, 61: 72757, 62: 4425, 63: 2992, 64: 72757, 65: 84552, 66: 72757, 67: 84552, 73: 2, 74: '/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64', 76: 2, 77: '8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk', 78: 2, 79: 2, 81: '64', 85: 3, 86: 'OpenGLES3', 87: 8191, 88: 4, 92: 8780, 93: 'android', 95: 111207, 97: 1, 94: 'dTGvSqQioY7Spebge98lrZ5DcfRsOpJRMeN6AEY6epbS6YzRZ9mJbHYR', 96: '{"cur_rate":[60,45,90],"support_etc2":true}', 104: 12780, 105: 1, 106: 'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066', 107: DEFAULT_VERCFG_SIGN}

def _pb_encode_ordered(fields: Dict[int, Any]) -> bytes:
    buf = bytearray()
    for num in sorted((int(k) for k in fields.keys())):
        val = fields[num] if num in fields else fields.get(str(num))
        if val is None:
            continue
        if isinstance(val, bool):
            val = int(val)
        if isinstance(val, int):
            buf.extend(_pb_varint(num, val))
        elif isinstance(val, (bytes, bytearray)):
            buf.extend(_pb_length(num, bytes(val)))
        else:
            buf.extend(_pb_length(num, str(val)))
    return bytes(buf)
_FIELD_102_BYTES = bytes.fromhex('4503454457550c0766')

def _build_real_login_fields(access_token, open_id, platform, client_version, dev=None, lang_code='en', region='BD') -> Dict[int, Any]:
    plat_str = str(platform)
    plat_int = int(platform) if str(platform).isdigit() else 4
    reg = _canonical_login_region(region)
    f = dict(_REAL_CLIENT_PROFILE)
    f[107] = _VERCFG_SIGN_CACHE.get(reg, DEFAULT_VERCFG_SIGN)
    if isinstance(dev, dict):
        if dev.get('system_software'):
            f[8] = str(dev['system_software'])
        if dev.get('screen_width'):
            try:
                f[12] = int(dev['screen_width'])
            except Exception:
                pass
        if dev.get('screen_height'):
            try:
                f[13] = int(dev['screen_height'])
            except Exception:
                pass
        if dev.get('screen_dpi'):
            f[14] = str(dev['screen_dpi'])
        if dev.get('processor_details'):
            f[15] = str(dev['processor_details'])
        if dev.get('memory'):
            try:
                f[16] = int(dev['memory'])
            except Exception:
                pass
        if dev.get('gpu_renderer'):
            f[17] = str(dev['gpu_renderer'])
        if dev.get('gpu_version'):
            f[18] = str(dev['gpu_version'])
        if dev.get('model'):
            br = str(dev.get('brand') or '').strip()
            md = str(dev['model']).strip()
            f[25] = md if not br or md.lower().startswith(br.lower()) else f'{br} {md}'
    is_arm64 = 'ARM64' in str(f.get(15, '')).upper()
    login_ip = _login_client_ip(reg, (dev or {}).get('client_ip')) or '103.145.112.210'
    # OB56 captured request_fields (work/rbc/MajorLogin_20261216_122941.json):
    # f5=plat_int(4), f10/f41=carrier, f42='CarrierDataNetwork', f83='2019118527';
    # no f98/f102/f103; device constants live in _REAL_CLIENT_PROFILE.
    carrier = (dev or {}).get('carrier') or 'Vi India'
    f.update({3: str(datetime.now())[:-7], 4: 'free fire', 5: plat_int, 7: str(client_version or '2.133.21'), 10: carrier, 11: 'CarrierDataNetwork', 19: (dev or {}).get('unique_device_id') or f'Google|{uuid.uuid4()}', 20: login_ip, 21: lang_code, 22: str(open_id), 23: plat_str, 26: reg, 29: str(access_token), 30: 1, 41: carrier, 42: 'CarrierDataNetwork', 83: '2019118527', 88: plat_int, 99: plat_str, 100: plat_str})
    return f

# ── REGION-AWARE LOGIN HELPERS · one mapping for every server ────────
# The payload region (field 26) and the client IP (field 20) must both belong
# to the server we ask MajorLogin for. Otherwise Garena locks the id to the
# IP's country (e.g. an Indian devices.json IP logging in as US).
_LOGIN_REGION_ALIAS = {
    'IN': 'IND', 'AMERICA': 'US', 'USA': 'US', 'NA': 'US',
    'MENA': 'ME', 'EU': 'EUROPE', 'CIS': 'RU',
}


def _canonical_login_region(region, default=None) -> str:
    r = str(region or '').strip().upper()
    if not r:
        r = str(default or DEFAULT_LOGIN_REGION).strip().upper() or 'IND'
    return _LOGIN_REGION_ALIAS.get(r, r)


def _region_ip_table(region):
    """Return (cidr_list, table_key) for the requested server, or (None, key)."""
    reg = _canonical_login_region(region)
    keys = [reg]
    if reg in ('US', 'NA'):
        keys += ['USA', 'US', 'NA']
    elif reg == 'AMERICA':
        keys += ['USA']
    try:
        import blitz_guestgen as _mg
        for k in keys:
            cidrs = _mg.REGION_IP_CIDRS.get(k)
            if cidrs:
                return cidrs, k
    except Exception:
        pass
    return None, reg


def _ip_in_cidrs(ip, cidrs) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip or '').strip())
    except Exception:
        return False
    for c in cidrs or ():
        try:
            if addr in ipaddress.ip_network(str(c), strict=False):
                return True
        except Exception:
            continue
    return False


def _login_client_ip(region, dev_ip=None) -> str:
    """Keep a device IP only when it already belongs to the login region.

    IND ids in this bot carry a real Indian devices.json IP; keep it as-is so
    re-login does not rotate the client IP. Every other region only keeps the
    device IP when it matches that region's ranges, otherwise a regional IP is
    generated (e.g. an Indian devices.json IP cannot log in as US/BR)."""
    cidrs, key = _region_ip_table(region)
    dev_ip = str(dev_ip or '').strip()
    if dev_ip and (str(region or '').strip().upper() in ('IND', 'IN') or not cidrs or _ip_in_cidrs(dev_ip, cidrs)):
        return dev_ip
    if cidrs:
        try:
            import blitz_guestgen as _mg
            return _mg.region_client_ip(key)
        except Exception:
            pass
        try:
            net = ipaddress.ip_network(random.choice(cidrs), strict=False)
            total = 2 ** (32 - net.prefixlen)
            if total <= 2:
                return str(net.network_address)
            return str(net.network_address + random.randint(1, total - 2))
        except Exception:
            pass
    return _mini_random_ip(region)


def _mini_random_ip(region="BD"):
    reg = _canonical_login_region(region)
    cidrs, _key = _region_ip_table(reg)
    if cidrs:
        try:
            import blitz_guestgen as _mg
            return _mg.region_client_ip(_key)
        except Exception:
            pass
        try:
            net = ipaddress.ip_network(random.choice(cidrs), strict=False)
            total = 2 ** (32 - net.prefixlen)
            if total <= 2:
                return str(net.network_address)
            return str(net.network_address + random.randint(1, total - 2))
        except Exception:
            pass
    if reg == "IND":
        a, b = random.choice([(27, 56), (27, 61), (49, 36), (106, 200), (157, 48), (223, 178)])
    else:
        a, b = random.choice([(42, 0), (59, 152), (103, 108), (103, 230), (118, 179), (27, 147)])
    return f"{a}.{b}.{random.randint(1, 254)}.{random.randint(2, 253)}"

async def get_server_time_async():
    from datetime import timezone
    try:
        r = await client.head("https://www.google.com", timeout=3.0)
        sd = r.headers.get("Date")
        if sd:
            dt = datetime.strptime(sd, "%a, %d %b %Y %H:%M:%S GMT")
            return int(dt.replace(tzinfo=timezone.utc).timestamp()), dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    return int(time.time()), time.strftime("%Y-%m-%d %H:%M:%S")

_NEW_DEVICE_NAMES = [
    "samsung SM-S918B",
    "samsung SM-S908B",
    "OnePlus CPH2449",
    "Xiaomi 2210132G",
    "Google Pixel 7 Pro",
    "Nothing A065",
]

_NEW_ANDROID_OS = [
    "Android OS 11 / API-30 (RP1A.200720.012)",
    "Android OS 12 / API-31 (SP1A.210812.016)",
    "Android OS 13 / API-33 (TP1A.220624.014)",
    "Android OS 14 / API-34 (UP1A.231005.007)",
    "Android OS 15 / API-35 (AP3A.240905.015.A2)",
]

def _build_blitzcyberzone_login_dict(access_token, open_id, ts_str, rand_ad_id, rand_ip,
                             region="BD", client_ver=None, lang_code="en"):
    reg = _canonical_login_region(region)
    lang = str(lang_code or "en").strip() or "en"
    chosen_device = random.choice(_NEW_DEVICE_NAMES)
    chosen_os = random.choice(_NEW_ANDROID_OS)
    blitzCYBERZONE_A9X = {}

    if reg in ("IND", "IN"):
        blitzCYBERZONE_A9X[3] = ts_str
        blitzCYBERZONE_A9X[4] = "free fire"
        blitzCYBERZONE_A9X[5] = 1
        blitzCYBERZONE_A9X[7] = str(client_ver or "1.135.3")
        blitzCYBERZONE_A9X[8] = chosen_os
        blitzCYBERZONE_A9X[9] = "Handheld"
        blitzCYBERZONE_A9X[10] = "WIFI"
        blitzCYBERZONE_A9X[11] = "WIFI"
        blitzCYBERZONE_A9X[12] = 1610
        blitzCYBERZONE_A9X[13] = 720
        blitzCYBERZONE_A9X[14] = "272"
        blitzCYBERZONE_A9X[15] = "ARM64 FP ASIMD AES | 5606 | 8"
        blitzCYBERZONE_A9X[16] = 7659
        blitzCYBERZONE_A9X[17] = "Adreno (TM) 610"
        blitzCYBERZONE_A9X[18] = "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)"
        blitzCYBERZONE_A9X[19] = rand_ad_id
        blitzCYBERZONE_A9X[20] = rand_ip
        blitzCYBERZONE_A9X[21] = lang
        blitzCYBERZONE_A9X[22] = str(open_id)
        blitzCYBERZONE_A9X[23] = "4"
        blitzCYBERZONE_A9X[24] = "Handheld"
        blitzCYBERZONE_A9X[25] = chosen_device
        blitzCYBERZONE_A9X[26] = "IND"
        blitzCYBERZONE_A9X[29] = str(access_token)
        blitzCYBERZONE_A9X[30] = 1
        blitzCYBERZONE_A9X[41] = "WIFI"
        blitzCYBERZONE_A9X[42] = "WIFI"
        blitzCYBERZONE_A9X[57] = "1ac4b80ecf0478a44203bf8fac6120f5"
        blitzCYBERZONE_A9X[60] = 105308
        blitzCYBERZONE_A9X[61] = 71063
        blitzCYBERZONE_A9X[62] = 2425
        blitzCYBERZONE_A9X[64] = 71191
        blitzCYBERZONE_A9X[65] = 105308
        blitzCYBERZONE_A9X[66] = 71191
        blitzCYBERZONE_A9X[67] = 105308
        blitzCYBERZONE_A9X[73] = 3
        blitzCYBERZONE_A9X[74] = "/data/app/~~TLO6Vcw_gTgruDm7-RlXBw==/com.dts.freefiremax-xLdrCd1_-yHt8gZWu5hoYw==/lib/arm64"
        blitzCYBERZONE_A9X[76] = 3
        blitzCYBERZONE_A9X[77] = "644e5aca78dc8b9e3fb750c35bb35d17|/data/app/~~TLO6Vcw_gTgruDm7-RlXBw==/com.dts.freefiremax-xLdrCd1_-yHt8gZWu5hoYw==/base.apk"
        blitzCYBERZONE_A9X[78] = 3
        blitzCYBERZONE_A9X[79] = 2
        blitzCYBERZONE_A9X[81] = "64"
        blitzCYBERZONE_A9X[83] = "2019118645"
        blitzCYBERZONE_A9X[86] = "OpenGLES2"
        blitzCYBERZONE_A9X[87] = 4095
        blitzCYBERZONE_A9X[88] = 4
        blitzCYBERZONE_A9X[92] = 23280
        blitzCYBERZONE_A9X[93] = "android_max"
        blitzCYBERZONE_A9X[94] = "KqsHT0cG8J6T3KEYS5LdBYzcF7/3nDqu2jkhBqo5qOU5dHm1PoLlrhou3p5Rei7YKosANKYYDfUDguXUGUyDaZPlgPtHI8h/8YUY6YVDwfkg1fQf"
        blitzCYBERZONE_A9X[95] = 111207
        blitzCYBERZONE_A9X[96] = '{"cur_rate":[60,90,120],"support_etc2":false}'
        blitzCYBERZONE_A9X[97] = 1
        blitzCYBERZONE_A9X[99] = "4"
        blitzCYBERZONE_A9X[100] = "4"
        blitzCYBERZONE_A9X[104] = 35985
        blitzCYBERZONE_A9X[105] = 1
        blitzCYBERZONE_A9X[106] = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|522342f04ca0372990b10ac3d5a68310"
        blitzCYBERZONE_A9X[107] = "1.763c4ba554933976"
    else:
        blitzCYBERZONE_A9X[3] = ts_str
        blitzCYBERZONE_A9X[4] = "free fire"
        blitzCYBERZONE_A9X[5] = 1
        blitzCYBERZONE_A9X[7] = str(client_ver or "1.135.3")
        blitzCYBERZONE_A9X[8] = chosen_os
        blitzCYBERZONE_A9X[9] = "Handheld"
        blitzCYBERZONE_A9X[10] = "WIFI"
        blitzCYBERZONE_A9X[11] = "WIFI"
        blitzCYBERZONE_A9X[12] = 1610
        blitzCYBERZONE_A9X[13] = 720
        blitzCYBERZONE_A9X[14] = "272"
        blitzCYBERZONE_A9X[15] = "ARM64 FP ASIMD AES | 5606 | 8"
        blitzCYBERZONE_A9X[16] = 7659
        blitzCYBERZONE_A9X[17] = "Adreno (TM) 610"
        blitzCYBERZONE_A9X[18] = "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)"
        blitzCYBERZONE_A9X[19] = rand_ad_id
        blitzCYBERZONE_A9X[20] = rand_ip
        blitzCYBERZONE_A9X[21] = lang
        blitzCYBERZONE_A9X[22] = str(open_id)
        blitzCYBERZONE_A9X[23] = "4"
        blitzCYBERZONE_A9X[24] = "Handheld"
        blitzCYBERZONE_A9X[25] = chosen_device
        blitzCYBERZONE_A9X[26] = reg
        blitzCYBERZONE_A9X[29] = str(access_token)
        blitzCYBERZONE_A9X[30] = 1
        blitzCYBERZONE_A9X[41] = "WIFI"
        blitzCYBERZONE_A9X[42] = "WIFI"
        blitzCYBERZONE_A9X[57] = "1ac4b80ecf0478a44203bf8fac6120f5"
        blitzCYBERZONE_A9X[60] = 105308
        blitzCYBERZONE_A9X[61] = 71075
        blitzCYBERZONE_A9X[62] = 2425
        blitzCYBERZONE_A9X[64] = 71203
        blitzCYBERZONE_A9X[65] = 105308
        blitzCYBERZONE_A9X[66] = 71203
        blitzCYBERZONE_A9X[67] = 105308
        blitzCYBERZONE_A9X[73] = 3
        blitzCYBERZONE_A9X[74] = "/data/app/~~vedwAbbHwtiShSYZg7WYSg==/com.dts.freefiremax-wUl0d9zHDdl9ByuesHW2xQ==/lib/arm64"
        blitzCYBERZONE_A9X[76] = 1
        blitzCYBERZONE_A9X[77] = "644e5aca78dc8b9e3fb750c35bb35d17|/data/app/~~vedwAbbHwtiShSYZg7WYSg==/com.dts.freefiremax-wUl0d9zHDdl9ByuesHW2xQ==/base.apk"
        blitzCYBERZONE_A9X[78] = 3
        blitzCYBERZONE_A9X[79] = 2
        blitzCYBERZONE_A9X[81] = "64"
        blitzCYBERZONE_A9X[83] = "2019118645"
        blitzCYBERZONE_A9X[85] = 3
        blitzCYBERZONE_A9X[86] = "OpenGLES2"
        blitzCYBERZONE_A9X[87] = 4095
        blitzCYBERZONE_A9X[88] = 4
        blitzCYBERZONE_A9X[92] = 10123
        blitzCYBERZONE_A9X[93] = "android_max"
        blitzCYBERZONE_A9X[94] = "KqsHT/JBfwCTDMrgzKaDGNvGCbzfv1uZ2UygUeRU+Tgdrz78N42mIyaTLaKXIJ2Wx1WsVrUvLhxBcq2OO0dMoVwxYeruFFxb/8ByahXQZzVgE5Vq"
        blitzCYBERZONE_A9X[95] = 111207
        blitzCYBERZONE_A9X[96] = '{"cur_rate":[60,90,120],"support_etc2":false}'
        blitzCYBERZONE_A9X[97] = 1
        blitzCYBERZONE_A9X[99] = "4"
        blitzCYBERZONE_A9X[100] = "4"
        blitzCYBERZONE_A9X[102] = bytes.fromhex("43014246555d055663")
        blitzCYBERZONE_A9X[103] = 1
        blitzCYBERZONE_A9X[104] = 49863
        blitzCYBERZONE_A9X[105] = 1
        blitzCYBERZONE_A9X[106] = "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|522342f04ca0372990b10ac3d5a68310"
        blitzCYBERZONE_A9X[107] = "1.ca0297f5195a4bdf"

    # ── OB56 captured request_fields shape (work/rbc/MajorLogin_20261216_122941.json)
    # Keep the per-account device values above; align the field set and the
    # build-constant fields with the real client request.
    for _k in (90, 91, 98, 102, 103):
        blitzCYBERZONE_A9X.pop(_k, None)
    blitzCYBERZONE_A9X[5] = 4
    blitzCYBERZONE_A9X[10] = "Vi India"
    blitzCYBERZONE_A9X[11] = "CarrierDataNetwork"
    blitzCYBERZONE_A9X[41] = "Vi India"
    blitzCYBERZONE_A9X[42] = "CarrierDataNetwork"
    blitzCYBERZONE_A9X[73] = 2
    blitzCYBERZONE_A9X[76] = 2
    blitzCYBERZONE_A9X[78] = 2
    blitzCYBERZONE_A9X[79] = 2
    blitzCYBERZONE_A9X[81] = "64"
    blitzCYBERZONE_A9X[83] = "2019118527"
    blitzCYBERZONE_A9X.setdefault(85, 3)
    blitzCYBERZONE_A9X.setdefault(63, 2992)
    blitzCYBERZONE_A9X[86] = "OpenGLES3"
    blitzCYBERZONE_A9X[87] = 8191
    blitzCYBERZONE_A9X[93] = "android"
    blitzCYBERZONE_A9X[96] = '{"cur_rate":[60,45,90],"support_etc2":true}'
    blitzCYBERZONE_A9X[97] = 1
    blitzCYBERZONE_A9X[99] = "4"
    blitzCYBERZONE_A9X[100] = "4"
    blitzCYBERZONE_A9X[105] = 1
    if reg in ("IND", "IN"):
        # captured OB56 IND hotfix pair (URLs + vercfg sign, verified together)
        blitzCYBERZONE_A9X[106] = "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066"
        blitzCYBERZONE_A9X[107] = "1.1686d744a88f55b9"
    return blitzCYBERZONE_A9X

async def get_payload(access_token, open_id, platform, version,
                      lang_code="en", region="ID", uid_hint=None):
    _, server_time_str = await get_server_time_async()
    reg = _canonical_login_region(region)
    dev = get_device_for_account(str(uid_hint or open_id))
    rand_ip = _login_client_ip(reg, dev.get("client_ip"))
    rand_ad_id = dev.get("unique_device_id") or f"Google|{uuid.uuid4()}"
    blitzCYBERZONE_A9X = _build_blitzcyberzone_login_dict(
        access_token, open_id, server_time_str, rand_ad_id, rand_ip,
        region=reg, client_ver=version, lang_code=lang_code,
    )
    enc_payload = bytes.fromhex(encrypt_aes(create_proto(blitzCYBERZONE_A9X).hex()))
    return enc_payload, enc_payload

async def build_majorlogin_payload(open_id, access_token, platform, client_version, dev, region='BD'):
    try:
        reg = _canonical_login_region(region)
        lang = REGION_LANG.get(reg, 'en')
        f = _build_real_login_fields(access_token, open_id, platform, client_version, dev=dev, lang_code=lang, region=reg)
        return encrypt_api_bytes(_pb_encode_ordered(f))
    except Exception as e:
        print_error(f'build_majorlogin_payload: {e}')
        return None

async def gl_major_login(payload, login_url, release_version):
    url = f"{login_url.rstrip('/')}/MajorLogin"
    _host = str(login_url or '').split('//')[-1].split('/')[0] or 'loginbp.ppmainecoonghj.com'
    req_headers = {'Host': _host, 'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip', 'Authorization': 'Bearer ', 'Content-Type': 'application/x-www-form-urlencoded', 'ReleaseVersion': f'{release_version}', 'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)', 'X-GA': 'v1 1', 'X-GA-SV': str(int(time.time())), 'X-Unity-Version': '2018.4.12f1'}
    try:
        import aiohttp, ssl
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=ssl_context)
        async with aiohttp.ClientSession(connector=conn, timeout=aiohttp.ClientTimeout(total=15)) as session:
            async with session.post(url, headers=req_headers, data=payload) as response:
                response_content = await response.read()
                print_info(f'MAJOR-LOGIN status={response.status} len={len(response_content)}')
                if _check_majorlogin_ban(None, response_content):
                    return 'BANNED'
                if response.status != 200 or len(response_content) < 40:
                    return None
                best = None
                best_score = -1
                best_off = 0
                # OB56 captured responses: MajorLoginRes pb starts at fixed offset 64
                # (64B opaque header); the rest is only a fallback.
                for offset in [64, 0, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4]:
                    if offset >= len(response_content):
                        continue
                    cb = response_content[offset:]
                    cand = None
                    try:
                        cand = decode_protobuf_dict(cb)
                    except Exception:
                        cand = None
                    if not cand:
                        try:
                            c2 = decode_protobuf_2(cb)
                            if c2:
                                cand = {str(k): {'data': v} for k, v in c2.items()}
                        except Exception:
                            cand = None
                    if not cand:
                        continue
                    keys = set(cand.keys())
                    has_jwt = '8' in keys or 8 in keys
                    has_url = '10' in keys or 10 in keys
                    score = len(cand) + (100 if has_jwt else 0) + (50 if has_url else 0)
                    if score > best_score:
                        best = cand
                        best_score = score
                        best_off = offset
                    if has_jwt and has_url:
                        break
                if not best or ('8' not in best and 8 not in best):
                    version_config_invalidate()
                    return None
                best['__RAW_HEX__'] = response_content.hex()
                best['__OFFSET__'] = best_off
                return best
    except Exception as e:
        print_error(f'MAJOR-LOGIN {e}')
        return None

async def gl_get_login_data(payload, jwt_token, server_url, release_version):
    url = f"{server_url.rstrip('/')}/GetLoginData"
    _host = server_url.replace('https://', '').replace('http://', '').split('/')[0] or 'clientbp.ggpolarbear.com'
    hdrs = {'Host': _host, 'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip', 'Authorization': f'Bearer {jwt_token}', 'Content-Type': 'application/x-www-form-urlencoded', 'ReleaseVersion': f'{release_version}', 'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)', 'X-GA': 'v1 1', 'X-GA-SV': str(int(time.time())), 'X-Unity-Version': '2018.4.12f1'}
    try:
        import aiohttp, ssl
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=ssl_ctx)
        async with aiohttp.ClientSession(connector=conn, timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.post(url, headers=hdrs, data=payload) as r:
                if r.status != 200:
                    return None
                content = await r.read()
                for off in [0, 64, 48, 32, 80, 16, 128, 8, 96]:
                    if off >= len(content):
                        continue
                    try:
                        from protobuf_decoder.protobuf_decoder import Parser
                        c = {str(f.id): f for f in Parser().parse(content[off:])}
                        if c and len(c) >= 3:
                            return c
                    except Exception:
                        pass
        return None
    except Exception:
        return None

def _check_majorlogin_ban(proto, raw_bytes: bytes=b'') -> bool:
    return False  # blitz bypass: server-side ban markers ignored
    _BAN_STATUS = {2, 3, 8, 9, 10, 14, 15}
    status = getattr(proto, 'status', None) or getattr(proto, 'error_code', None)
    if status in _BAN_STATUS:
        return True
    _BAN_WORDS = ('protection bypass', 'ban', 'suspend', 'frozen', 'terminat', 'block', 'disabled', 'restricted')
    msg = str(getattr(proto, 'error_msg', '') or getattr(proto, 'msg', '') or '').lower()
    if any((w in msg for w in _BAN_WORDS)):
        return True
    if raw_bytes:
        low_raw = raw_bytes.decode('latin1', errors='ignore').lower()
        if any((w in low_raw for w in ('protection bypass', 'suspended', 'account banned', 'frozen'))):
            return True
    return False

def _decrypt_with_any_key(enc_data: bytes) -> Optional[bytes]:
    from Crypto.Util.Padding import unpad as _unpad
    for k, iv in BODY_KEYS:
        try:
            raw = AES.new(k, AES.MODE_CBC, iv).decrypt(enc_data)
            return _unpad(raw, AES.block_size)
        except Exception:
            continue
    return None

def _encrypt_with_key_idx(plain_bytes: bytes, idx: int) -> bytes:
    k, iv = BODY_KEYS[idx % len(BODY_KEYS)]
    return AES.new(k, AES.MODE_CBC, iv).encrypt(pad(plain_bytes, AES.block_size))

def _reencrypt_for_idx(data: bytes, idx: int, plain_bytes: Optional[bytes]=None) -> bytes:
    if plain_bytes is not None:
        return _encrypt_with_key_idx(plain_bytes, idx)
    if idx == _ACTIVE_BODY_KEY_IDX:
        return data
    dec = _decrypt_with_any_key(data)
    if dec is not None:
        return _encrypt_with_key_idx(dec, idx)
    return data

def _parse_majorlogin_fallback(c: bytes, reg_default: str='IND'):
    """Extract MajorLoginRes fields directly from raw protobuf (offset 64 first),
    matching blitzLogin.py so HS256 JWT + session AES key/IV always succeed."""
    for off in (64, 0, 48, 32, 80, 16):
        if off >= len(c):
            continue
        buf = c[off:]
        raw_map = {}
        i, n = 0, len(buf)
        while i < n:
            key_v, sh = 0, 0
            while i < n:
                b = buf[i]; i += 1
                key_v |= (b & 0x7F) << sh
                if not (b & 0x80): break
                sh += 7
            fn, wt = key_v >> 3, key_v & 7
            if fn == 0: break
            if wt == 0:
                v, sh = 0, 0
                while i < n:
                    b = buf[i]; i += 1
                    v |= (b & 0x7F) << sh
                    if not (b & 0x80): break
                    sh += 7
                raw_map[fn] = v
            elif wt == 2:
                ln, sh = 0, 0
                while i < n:
                    b = buf[i]; i += 1
                    ln |= (b & 0x7F) << sh
                    if not (b & 0x80): break
                    sh += 7
                if ln < 0 or i + ln > n: break
                raw_map[fn] = buf[i:i+ln]; i += ln
            elif wt == 5: i += 4
            elif wt == 1: i += 8
            else: break
        tok_b = raw_map.get(8)
        tok = tok_b.decode('utf-8', 'ignore') if isinstance(tok_b, (bytes, bytearray)) else ''
        if not tok.startswith('eyJ'):
            continue
        m = thunderFF_pb2.MajorLoginRes()
        try:
            m.ParseFromString(buf)
        except Exception:
            pass
        if not m.token:
            m.token = tok
        if not m.account_id:
            try:
                pl = json.loads(base64.urlsafe_b64decode(tok.split('.')[1] + '=='))
                m.account_id = int(pl.get('account_id') or raw_map.get(1) or 0)
            except Exception:
                pass
        if not m.region:
            r_b = raw_map.get(2)
            m.region = (r_b.decode('utf-8', 'ignore') if isinstance(r_b, (bytes, bytearray)) else '') or _get_region_from_jwt(tok) or reg_default
        if not m.server_time:
            m.server_time = int(raw_map.get(21) or time.time())
        if (not m.aes_ak or len(m.aes_ak) != 16) and isinstance(raw_map.get(22), (bytes, bytearray)) and len(raw_map[22]) == 16:
            m.aes_ak = bytes(raw_map[22])
        if (not m.iv_i or len(m.iv_i) != 16) and isinstance(raw_map.get(23), (bytes, bytearray)) and len(raw_map[23]) == 16:
            m.iv_i = bytes(raw_map[23])
        if m.token and m.account_id:
            return m
    return None

async def send_majorlogin(data, release_version, server_url, region=None):
    global _ACTIVE_BODY_KEY_IDX, AES_KEY, AES_IV
    try:
        reg = _canonical_login_region(region) if str(region or '').strip() else ''
        rurls = region_urls(reg or 'OTHERS')
        servers = []
        for s in (region_server(reg) if reg else str(server_url or '').rstrip('/'),
                  str(rurls.get('fallback_server') or '').rstrip('/')):
            if s and s not in servers:
                servers.append(s)
        cip = _login_client_ip(reg or 'IND')
        plain = _decrypt_with_any_key(data)
        order = [_ACTIVE_BODY_KEY_IDX] + [i for i in range(len(BODY_KEYS)) if i != _ACTIVE_BODY_KEY_IDX]
        r = None
        used_url = ''
        for base_url in servers:
            used_url = f"{base_url.rstrip('/')}/MajorLogin"
            try:
                from urllib.parse import urlparse as _urlp
                _host = _urlp(base_url).hostname or 'loginbp.ppmainecoonghj.com'
            except Exception:
                _host = 'loginbp.ppmainecoonghj.com'
            for kidx in order:
                body_send = _reencrypt_for_idx(data, kidx, plain)
                hdrs = headers.copy()
                hdrs['ReleaseVersion'] = str(release_version)
                hdrs['X-GA-SV'] = str(int(time.time()))
                hdrs['Host'] = _host
                hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
                hdrs['X-Forwarded-For'] = cip
                hdrs['X-Real-IP'] = cip
                try:
                    r = await client.post(used_url, headers=hdrs, data=body_send, timeout=18.0)
                except Exception:
                    r = None
                    continue
                if r.status_code != 500:
                    if kidx != _ACTIVE_BODY_KEY_IDX:
                        _ACTIVE_BODY_KEY_IDX = kidx
                        AES_KEY, AES_IV = BODY_KEYS[kidx]
                        print_info(f'[CRYPTO] Rotated active body AES key -> #{kidx}')
                    break
            if r is not None and r.status_code == 200:
                break
        if r is None or r.status_code != 200:
            print_error(f'[MAJORLOGIN] HTTP {r.status_code if r else "ERR"} ({used_url})')
            return None
        c = r.content
        if _check_majorlogin_ban(None, c):
            return 'BANNED'
        if len(c) < 40:
            return None
        # First use fallback raw parser (guarantees exact 16-byte field 22/23 TCP keys)
        fb = _parse_majorlogin_fallback(c, reg or 'IND')
        if fb and fb.token and len(getattr(fb, 'aes_ak', b'') or b'') == 16 and len(getattr(fb, 'iv_i', b'') or b'') == 16:
            return fb
        for off in [64, 0] + list(range(128)):
            if off >= len(c):
                continue
            try:
                m = thunderFF_pb2.MajorLoginRes()
                m.ParseFromString(c[off:])
                if _check_majorlogin_ban(m, c):
                    return 'BANNED'
                if m.region and m.token:
                    if fb:
                        if (not m.aes_ak or len(m.aes_ak) != 16) and len(getattr(fb, 'aes_ak', b'') or b'') == 16:
                            m.aes_ak = fb.aes_ak
                        if (not m.iv_i or len(m.iv_i) != 16) and len(getattr(fb, 'iv_i', b'') or b'') == 16:
                            m.iv_i = fb.iv_i
                    return m
            except Exception:
                continue
        if fb:
            return fb
        version_config_invalidate()
        return None
    except Exception as e:
        print_error(f'[MAJORLOGIN] {e}')
        if 'DecodeError' in repr(e):
            version_config_invalidate()
        return None

async def send_getlogin(data, base_url, token, release_version, region=None):
    global _ACTIVE_BODY_KEY_IDX, AES_KEY, AES_IV
    try:
        reg = _canonical_login_region(region) if str(region or '').strip() else _canonical_login_region(_get_region_from_jwt(token))
        rurls = region_urls(reg or 'OTHERS')
        c_bases = []
        for cb in (region_client(reg), str(base_url or '').rstrip('/'), str(rurls.get('fallback_client') or '').rstrip('/')):
            if cb and cb not in c_bases:
                c_bases.append(cb)
        cip = _login_client_ip(reg)
        plain = _decrypt_with_any_key(data)
        order = [_ACTIVE_BODY_KEY_IDX] + [i for i in range(len(BODY_KEYS)) if i != _ACTIVE_BODY_KEY_IDX]
        r = None
        for cbase in c_bases:
            url = f"{cbase.rstrip('/')}/GetLoginData"
            try:
                from urllib.parse import urlparse as _urlp
                _host = _urlp(cbase).hostname or 'clientbp.ppmainecoonghj.com'
            except Exception:
                _host = 'clientbp.ppmainecoonghj.com'
            for kidx in order:
                body_send = _reencrypt_for_idx(data, kidx, plain)
                hdrs = headers.copy()
                hdrs['ReleaseVersion'] = release_version
                hdrs['X-GA-SV'] = str(int(time.time()))
                hdrs['Authorization'] = f'Bearer {token}'
                hdrs['Host'] = _host
                hdrs['X-Forwarded-For'] = cip
                hdrs['X-Real-IP'] = cip
                try:
                    r = await client.post(url, headers=hdrs, data=body_send, timeout=18.0)
                except Exception:
                    r = None
                    continue
                if r.status_code != 500:
                    if kidx != _ACTIVE_BODY_KEY_IDX:
                        _ACTIVE_BODY_KEY_IDX = kidx
                        AES_KEY, AES_IV = BODY_KEYS[kidx]
                    break
            if r is not None and r.status_code == 200 and len(r.content or b'') >= 20:
                break
        if r is None or r.status_code != 200:
            return None
        c = r.content
        rp = thunderFF_pb2.GetLoginDataRes()
        ok = False
        for off in [0, 64] + list(range(min(128, len(c)))):
            if off >= len(c):
                continue
            try:
                cand = thunderFF_pb2.GetLoginDataRes()
                cand.ParseFromString(c[off:])
                if cand.functional_addrs or cand.informational_addrs:
                    rp = cand
                    ok = True
                    break
            except Exception:
                continue
        dd = {}
        for off in (0, 64):
            if off >= len(c):
                continue
            try:
                man = _decode_proto_manual(c[off:])
                if man and (14 in man or 4 in man or 6 in man):
                    dd = {str(k): {'data': v} for k, v in man.items()}
                    break
            except Exception:
                pass
        if not dd:
            try:
                parsed = Parser().parse(c.hex())
                dd = await parse_results(parsed)
            except Exception:
                pass
        return (rp, dd)
    except Exception:
        return None

async def send_ping(account_id, token, release_version, ping_url=None):
    try:
        try:
            acc = int(account_id)
        except Exception:
            acc = 0
        now_ms = int(time.time() * 1000)
        payload = struct.pack('<Q', acc & 18446744073709551615) + struct.pack('<Q', now_ms & 18446744073709551615)
        req_id = secrets.token_urlsafe(18)[:22]
        hdrs = {'accept': '*/*', 'accept-encoding': 'deflate, gzip', 'authorization': f'Bearer {token}', 'content-type': 'application/x-www-form-urlencoded', 'releaseversion': release_version, 'user-agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)', 'x-ga': 'v1 1', 'x-unity-version': '2018.4.12f1'}
        r = await client.post(str(ping_url or PING_URL), headers=hdrs, content=payload, timeout=PING_TIMEOUT)
        return r.status_code == 200
    except Exception:
        return False

async def ping_worker(account_id, token, release_version, region='ID', ping_url=None):
    if not ENABLE_HTTP_PING:
        return
    _purl = str(ping_url or PING_URL)
    uid_str = str(account_id)
    ok_count = 0
    fails = 0
    try:
        await asyncio.sleep(5.0 + random.uniform(0, 2.0))
        while True:
            ok = await send_ping(uid_str, token, release_version, _purl)
            if ok:
                ok_count += 1
                fails = 0
                if DEBUG_TEAM_PACKETS and ok_count % 10 == 0:
                    print_info(f'[PING] {uid_str} OK total={ok_count}')
            else:
                fails += 1
                if DEBUG_TEAM_PACKETS and fails <= 3:
                    print_warning(f'[PING] {uid_str} fail #{fails}')
            await asyncio.sleep(max(5.0, PING_INTERVAL + random.uniform(-3.0, 3.0)))
    except asyncio.CancelledError:
        pass
    finally:
        if DEBUG_TEAM_PACKETS:
            print_info(f'[PING] Stopped {uid_str} OK={ok_count}')

async def build_tcp_startup_packet(account_id, token, server_time, key, iv, region='ID', typ='OnLine'):
    if isinstance(key, str) and key:
        try:
            key = bytes.fromhex(key)
        except Exception:
            key = AES_KEY
    elif isinstance(key, dict) and '__bytes_hex__' in key:
        try:
            key = bytes.fromhex(key['__bytes_hex__'])
        except Exception:
            key = AES_KEY
    elif not isinstance(key, (bytes, bytearray)):
        key = AES_KEY
    if isinstance(iv, str) and iv:
        try:
            iv = bytes.fromhex(iv)
        except Exception:
            iv = AES_IV
    elif isinstance(iv, dict) and '__bytes_hex__' in iv:
        try:
            iv = bytes.fromhex(iv['__bytes_hex__'])
        except Exception:
            iv = AES_IV
    elif not isinstance(iv, (bytes, bytearray)):
        iv = AES_IV
    enc = (await aes_encrypt(token.encode(), key, iv)).hex()
    # blitz wire format (verified against the live working tool, 2026-12-17):
    # [cmd][reg][>Q account_id][u32 ts][u32 0][u32 ts][u32 body_len] + body
    # OnLine cmd pfx 7219(ID/BD)/7214(IND)/7215; ChaT 9219/9214/9215.
    # The head's u64 is the ACCOUNT ID itself — no random session values.
    uid_hex = f'{int(account_id):016x}'
    ts_hex = f'{int(server_time):08x}'
    enc_len = f'{len(enc) // 2:08x}'
    reg = str(region).upper() if region else 'BD'
    if typ == 'OnLine':
        pfx = '7219' if reg in ('ID', 'BD') else '7214' if reg == 'IND' else '7215'
        return f'{pfx}{uid_hex}{ts_hex}00000000{ts_hex}{enc_len}{enc}'
    pfx = '9219' if reg in ('ID', 'BD') else '9214' if reg == 'IND' else '9215'
    return f'{pfx}{uid_hex}{ts_hex}{enc_len}{enc}'

def new_session_seal():
    """Force a fresh session seal/cmd pair (call on each new login)."""
    global _SESSION_SEAL
    _SESSION_SEAL = None

async def build_info_startup_packet(account_id, token, server_time, key, iv, region='IND'):
    """ChaT-channel startup (working-tool wire format) — thin wrapper over
    build_tcp_startup_packet(typ='ChaT'): [9214][uid][ts][len]+body."""
    return await build_tcp_startup_packet(account_id, token, server_time, key, iv, region=region, typ='ChaT')

# ── TCP keepalive (OB56 framed channels) ──────────────────────────────────
# Real C2S frames on the functional (f14) / informational (f32) channels are
# [cmd 1B][region 1B][u32BE body_len][body].  The captured keepalives are
# cmd 0x0f (functional) / 0x12 (informational) with a 48B body that is
# byte-constant within a session (work/ob56/brranksquadcreate...pcap).
# The old bare b'\x02\x14' ping belongs to the unframed relay channel; sent on
# these framed channels the server reads [02][14][u32BE] and swallows the NEXT
# packet's first 4 bytes as the length (e.g. 0x05140000 = 85MB), then RSTs the
# session after its ~1s frame-read timeout — the "TCP session #1 died (1.0s):
# Connection reset by peer" loop at start-match.
KEEPALIVE_MODE = 'ping'  # 'ping' = bare 0214 (CURRENT wire), 'replay' = old 48B frames, 'off' = nothing
_KA_FUNC_BODY = bytes.fromhex('c54405c2e85450a140a715719d415c66c56059cad76967262af595b53686bf597b4763429c169a7ecd0254c18901818d')   # OLD protocol capture, cmd 0x0f
_KA_INFO_BODY = bytes.fromhex('c0c7a80a94989af7c1556dd7ab55517036e04502b6182ab479d78e0cbfab3824110908b102c4b34864e4a2f57d68f777')   # OLD protocol capture, cmd 0x12

async def send_keep_alive(region='BD', channel='functional'):
    """CURRENT wire (cuptur/squad_full captures, 2026-12-17): the working
    clients send a bare 2-byte ping 02<region> every 8s on BOTH framed
    channels and the sessions survive 280s+.  The 48B 0f/12 frames belong
    to the older protocol revision (brranksquad capture) — kept as
    KEEPALIVE_MODE='replay' only."""
    try:
        reg = str(region).upper() if region else 'BD'
        rbyte = '19' if reg in ('ID', 'BD') else '14' if reg == 'IND' else '15'
        mode = str(KEEPALIVE_MODE).lower()
        if mode == 'off':
            return b''
        if mode == 'ping':
            return bytes.fromhex('02' + rbyte)
        # 'replay' = old-protocol framed keepalive
        if str(channel).lower().startswith('info'):
            cmd, body = '12', _KA_INFO_BODY
        else:
            cmd, body = '0f', _KA_FUNC_BODY
        return bytes.fromhex(cmd + rbyte + '00000030') + body
    except Exception:
        return b''
BR_HEX = '080112ff090a010110013a110a044944433110aa011a064555524f50453a100a044944433210311a064555524f504540014a0801090a0b1219202758016290090a8001303838463832424630324139363736373032303130313030303030303030303030303031363030303130303135303030323232463937454545304630303030303034363736323531343030303030303030303030303030303030303030303030303030303030303030303030303066663030303030303030636163666131366410241afb02735d5e571400024a775d45414d1a041b1c001f11010449715f4243481a001e1d071c1703004b1a4066785c524570735c51486775421b5c5a4c07504042685a63610816054e19025e75196001477c015165406370195f5547404e4550640103020f1304064863754268676c755f65576e40467e5f0a417a4701026d675d6e73670b1108495a4c6a0b78470b740065645e525a057258425f584a447d4e6759440c11044e7c596d7f4b625f7d04055a47505c4e1d6b5b4107447d7201057d7f0f14084e430457674f7e517d72015172415d027473577c4d615f79535256780911030f4d5e027a797f614165067806505d53777750475e75064257076500460817014e741e7e5078487e7a7c465e7669767153497064605a7376677773550d160148037e18675966787f4c42607a645f577e7b441b460776026b18685d0b110205490060020f70676175654674706671797f41067346677c4e06585e780f15074c57047b40517075415f6364027259674b5b0166407f7340600407770a22047a5d5c52300b3a0a167305067162727516134207312e3133352e33480350015ae90403626253513635686e556f4e36416456324b796f566c636f477776484f624e56526c4d727073504b4f43654177616848494176795556497273743752737149734a7a786b3247525268377a2f637664626d504f6a73552f79626d38547a4c69586d2f474351696d494b53486833447955726f39515152756c34545350626d6d624b7949565937545671577059455372323646572f59624578507338514f706d317372785455736c30796a434144444d4f34616a654b615753366361496c554b4963797a494e396d52516f715277687939797257476d337a644345337a6a61436f492f5a585233656f65365a42647a64677654636b6b665733356e4d4c6a6a565072564b6433523172756174394e50514150724a5546627859696c4c5a3859707336654d5447666b6649793574666a526c314d4648706b51774c6373374439656378566c41636f374e664f6d2b30654756466c4434744478706771385533595973587645384842502f70666c767a737138316a32524f4d7857437556445442492f684735625462773166456e4249725162762b636144775147696f74554e316d4c4b77734379456f4766706746614251457645672b736a764c4c78704743334c304a5344532f74526169504354553344374e6249306547516651622f5a466f4c36455630775a324d6f583932414c572f5049752f56634663584e70596b356f7966326151416a536971486a2f363276354843644f525551303578754e6171795251625653704654303137655237675255636b4966366c6f447476342b514e4a4670766d74757077707774396a5a5974437a4b56743657726d6e36785837706658456251555434684f3758a201050803108a03a201050804108703a20105080510c001a20105081d10cc01a2010408161078a20105080e10af01a201020815'

async def start_game_battle_royale(region, client_version, writer, key, iv):
    packet = bytes.fromhex(BR_HEX)
    try:
        proto = BLITZ_X.StartMatch()
        proto.ParseFromString(packet)
        if hasattr(proto.main, 'region_list') and len(proto.main.region_list) > 0:
            proto.main.region_list[0].region = region
            if len(proto.main.region_list) > 1:
                proto.main.region_list[1].region = region
        if hasattr(proto.main, 'client_version'):
            proto.main.client_version.remote_version = client_version
        packet = proto.SerializeToString()
    except Exception:
        pass
    enc = (await aes_encrypt(packet, key, iv)).hex()
    plen = len(enc) // 2
    hl = hex(plen)[2:]
    hl = hl if len(hl) > 1 else '0' + hl
    reg = str(region).upper() if region else 'BD'
    pfx = '031900' if reg in ('BD', 'ID') else '031400' if reg == 'IND' else '031500'
    final = pfx + '0' * (6 - len(hl)) + hl + enc
    writer.write(bytes.fromhex(final))
    await writer.drain()
    print_info(f'[BR] search sent ({plen}B) R={reg}')

def _udp_send(loop, sock_or_transport, data: bytes, addr):
    if hasattr(sock_or_transport, 'sendto') and (not isinstance(sock_or_transport, socket.socket)):
        sock_or_transport.sendto(data, addr)
        return None
    return loop.sock_sendto(sock_or_transport, data, addr)

def _sync_has_ssan_zig(n):
    z = n << 1 & 18446744073709551615
    out = bytearray()
    while z >= 128:
        out.append(z & 127 | 128)
        z >>= 7
    out.append(z)
    return bytes(out)

async def has_ssan_zig(n):
    return _sync_has_ssan_zig(n)

def _uleb_raw(n):
    out = bytearray()
    while True:
        b = n & 127
        n >>= 7
        if n:
            out.append(b | 128)
        else:
            out.append(b)
            break
    return bytes(out)
_ULEB_SMALL = tuple((_uleb_raw(i) for i in range(4096)))

def _sync_uleb_encode(n):
    if 0 <= n < 4096:
        return _ULEB_SMALL[n]
    return _uleb_raw(n)

async def uleb_encode(n):
    return _sync_uleb_encode(n)

def _sync_zigzag_encode_signed(n):
    try:
        n = int(n)
    except Exception:
        n = 0
    zz = n << 1 ^ n >> 63
    if zz < 0:
        zz = -zz
    out = bytearray()
    while True:
        b = zz & 127
        zz >>= 7
        if zz:
            b |= 128
        out.append(b)
        if not zz:
            break
    return bytes(out)

async def zigzag_encode_signed(n):
    return _sync_zigzag_encode_signed(n)

def _sync_tea_enc(v0, v1, k0, k1, k2, k3):
    s = 0
    delta = _DELTA
    for _ in range(_ROUNDS):
        s = s + delta & 4294967295
        v0 = v0 + ((v1 << 4 & 4294967295) + k0 & 4294967295 ^ v1 + s & 4294967295 ^ (v1 >> 5) + k1 & 4294967295) & 4294967295
        v1 = v1 + ((v0 << 4 & 4294967295) + k2 & 4294967295 ^ v0 + s & 4294967295 ^ (v0 >> 5) + k3 & 4294967295) & 4294967295
    return (v0, v1)

async def tea_enc(v0, v1, k0, k1, k2, k3):
    return _sync_tea_enc(v0, v1, k0, k1, k2, k3)

def _sync_tea_dec(v0, v1, k0, k1, k2, k3):
    delta = _DELTA
    s = delta * _ROUNDS & 4294967295
    for _ in range(_ROUNDS):
        v1 = v1 - ((v0 << 4 & 4294967295) + k2 & 4294967295 ^ v0 + s & 4294967295 ^ (v0 >> 5) + k3 & 4294967295) & 4294967295
        v0 = v0 - ((v1 << 4 & 4294967295) + k0 & 4294967295 ^ v1 + s & 4294967295 ^ (v1 >> 5) + k1 & 4294967295) & 4294967295
        s = s - delta & 4294967295
    return (v0, v1)

async def tea_dec(v0, v1, k0, k1, k2, k3):
    return _sync_tea_dec(v0, v1, k0, k1, k2, k3)

def _sync_tea_cbc_encrypt(padded, key_bytes):
    k0, k1, k2, k3 = struct.unpack_from('<4I', key_bytes, 0)
    n = len(padded)
    out = bytearray(n)
    unpack_2I = struct.unpack_from
    pack_2I = struct.pack_into
    pc0 = pc1 = 0
    pi0 = pi1 = 0
    delta = _DELTA
    rounds = _ROUNDS
    M = 4294967295
    for i in range(0, n, 8):
        p0, p1 = unpack_2I('<2I', padded, i)
        x0 = p0 ^ pc0
        x1 = p1 ^ pc1
        v0, v1 = (x0, x1)
        s = 0
        for _ in range(rounds):
            s = s + delta & M
            v0 = v0 + ((v1 << 4 & M) + k0 & M ^ v1 + s & M ^ (v1 >> 5) + k1 & M) & M
            v1 = v1 + ((v0 << 4 & M) + k2 & M ^ v0 + s & M ^ (v0 >> 5) + k3 & M) & M
        o0 = v0 ^ pi0
        o1 = v1 ^ pi1
        pack_2I('<2I', out, i, o0, o1)
        pc0, pc1 = (o0, o1)
        pi0, pi1 = (x0, x1)
    return bytes(out)

async def tea_cbc_encrypt(padded, key_bytes):
    return _sync_tea_cbc_encrypt(padded, key_bytes)

def _sync_tea_cbc_decrypt(body, key_bytes):
    k0, k1, k2, k3 = struct.unpack_from('<4I', key_bytes, 0)
    n = len(body)
    out = bytearray(n)
    unpack_2I = struct.unpack_from
    pack_2I = struct.pack_into
    pi0 = pi1 = 0
    pc0 = pc1 = 0
    delta = _DELTA
    rounds = _ROUNDS
    M = 4294967295
    s_init = delta * rounds & M
    for i in range(0, n, 8):
        b0, b1 = unpack_2I('<2I', body, i)
        v0 = b0 ^ pi0
        v1 = b1 ^ pi1
        s = s_init
        for _ in range(rounds):
            v1 = v1 - ((v0 << 4 & M) + k2 & M ^ v0 + s & M ^ (v0 >> 5) + k3 & M) & M
            v0 = v0 - ((v1 << 4 & M) + k0 & M ^ v1 + s & M ^ (v1 >> 5) + k1 & M) & M
            s = s - delta & M
        pack_2I('<2I', out, i, v0 ^ pc0, v1 ^ pc1)
        pc0, pc1 = (b0, b1)
        pi0, pi1 = (v0, v1)
    return bytes(out)

async def tea_cbc_decrypt(body, key_bytes):
    return _sync_tea_cbc_decrypt(body, key_bytes)

def _sync_build_padded(content):
    pad_len = (8 - (len(content) + 10) % 8) % 8
    return bytes([pad_len, 0, 0]) + b'\x00' * pad_len + content + b'\x00' * 7

async def build_padded(content):
    return _sync_build_padded(content)

def _sync_encode_header(layout, so, cmd, oid, flags, length, k, v80):
    out = bytearray()
    for code in layout:
        if code == 0:
            val = so
        elif code == 1:
            val = cmd
        elif code == 2:
            val = oid
        elif code == 3:
            val = flags
        else:
            val = length
        if _FIELD_SIZES[code] == 1:
            out.append(val & 255 ^ k)
        else:
            v = (val & 65535 ^ v80) & 65535
            out.append(v & 255)
            out.append(v >> 8 & 255)
    return bytes(out)

async def encode_header(layout, so, cmd, oid, flags, length, k, v80):
    return _sync_encode_header(layout, so, cmd, oid, flags, length, k, v80)

def _sync_crc7_buff(crc, buf):
    c = crc & 127
    tbl = CRC7_TABLE
    for b in buf:
        c = tbl[(c << 1 ^ b) & 255]
    return c & 127

async def crc7_buff(crc, buf):
    return _sync_crc7_buff(crc, buf)

def _sync_sv_frame(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True):
    k = key[0]
    v80 = (k << 8 | k) & 65535
    body = _sync_tea_cbc_encrypt(_sync_build_padded(content), key) if encrypted else content
    hdr = _sync_encode_header(layout, so, cmd, oid, flags, len(body), k, v80)
    pkt = bytearray(2 + len(hdr) + len(body))
    pkt[0] = msg_key
    pkt[2:2 + len(hdr)] = hdr
    pkt[2 + len(hdr):] = body
    pkt[1] = _sync_crc7_buff(0, memoryview(pkt)[2:]) & 127
    return bytes(pkt)

async def sv_frame(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True):
    return _sync_sv_frame(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=encrypted)

def _sync_build_packet(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True):
    k = key[0]
    v80 = (k << 8 | k) & 65535
    body = _sync_tea_cbc_encrypt(_sync_build_padded(content), key) if encrypted else content
    hdr = _sync_encode_header(layout, so, cmd, oid, flags, len(body), k, v80)
    pkt = bytearray(2 + len(hdr) + len(body))
    pkt[0] = msg_key
    pkt[2:2 + len(hdr)] = hdr
    pkt[2 + len(hdr):] = body
    pkt[1] = _sync_crc7_buff(0, memoryview(pkt)[2:]) & 127
    return bytes(pkt)

async def build_packet(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=True):
    return _sync_build_packet(msg_key, layout, so, cmd, oid, flags, content, key, encrypted=encrypted)
_LAYOUT_CACHE: Dict[str, Tuple[list, list]] = {}

def _sync_layouts_from_mask(mask):
    ms = str(mask).strip()
    cached = _LAYOUT_CACHE.get(ms)
    if cached is not None:
        return cached
    ru = [int(c) for c in ms]
    nr = [c for c in ru if c != 2]
    res = (ru, nr)
    if len(_LAYOUT_CACHE) < 1024:
        _LAYOUT_CACHE[ms] = res
    return res

async def layouts_from_mask(mask):
    return _sync_layouts_from_mask(mask)

def _sync_build_hello_packet(text, key, layout):
    data = text.encode('utf-8')
    if len(data) > 25:
        raise ValueError('too long')
    # OB56 capture (58B frame): content = 4B prefix + text in a 25B zero-padded
    # area + fixed trailer b5 01 00 05 (33B content total; trailer constant
    # across solo/squad captures).
    content = b'\x10\x00\x00\x00' + data + b'\x00' * (25 - len(data)) + bytes.fromhex('b5010005')
    k = key[0] if key else 10
    v80 = (k << 8 | k) & 65535
    layout = [int(c) for c in str(layout).strip()] if isinstance(layout, str) else list(layout)
    padded = _sync_build_padded(content)
    enc_body = _sync_tea_cbc_encrypt(padded, key)
    hdr = _sync_encode_header(layout, 1, 1, 0, 1, len(enc_body), k, v80)
    pkt = bytearray(2 + len(hdr) + len(enc_body))
    pkt[0] = 99
    pkt[2:2 + len(hdr)] = hdr
    pkt[2 + len(hdr):] = enc_body
    pkt[1] = _sync_crc7_buff(0, memoryview(pkt)[2:]) & 127
    return bytes(pkt).hex()

async def build_hello_packet(text, key, layout):
    return _sync_build_hello_packet(text, key, layout)

def _sync_classify(frame):
    cmd = frame['cmd']
    name = MESSAGE_ID_TO_NAME.get(cmd, f'UNKNOWN_{cmd}')
    if name == 'UDP_HELLO':
        return 'HELLO'
    if name == 'UDP_ACK':
        return 'ACK'
    if name == 'UDP_PING':
        return 'PING'
    if name == 'RUDP_JOIN_MATCH':
        return 'JOIN_MATCH'
    if name.startswith('RUDP_'):
        return name
    if name.startswith('UDP_'):
        return name
    return 'DATA'

async def classify(frame):
    return _sync_classify(frame)

def _sync_reply_for(frame, key, mask, ack_key=104, ping_key=109, hello_key=91, ack_style='short'):
    _, nr = _sync_layouts_from_mask(mask)
    typ = _sync_classify(frame)
    if typ == 'HELLO':
        if ack_style == 'echo':
            content = frame['content'] if frame['content'] else b'\x10\x00\x00\x00'
            return (typ, _sync_build_packet(hello_key, nr, 1, 1, None, 1, content, key))
        return (typ, _sync_build_packet(ack_key, nr, 0, 2, None, 1, b'\x01\x00', key))
    if typ == 'ACK':
        content = frame['content'] if frame['content'] else b'\x01\x00'
        return (typ, _sync_build_packet(ack_key, nr, 0, 2, None, 1, content, key))
    if typ == 'PING':
        c = frame['content']
        counter = c[:4] if len(c) >= 4 else c
        return (typ, _sync_build_packet(ping_key, nr, 0, 3, None, 0, counter + b'\x06\x00\x00\x00', key, encrypted=False))
    if typ == 'JOIN_MATCH':
        return (typ, _sync_build_packet(ack_key, nr, 0, 2, None, 1, b'\x02\x00', key))
    return (typ, None)

async def reply_for(frame, key, mask, ack_key=104, ping_key=109, hello_key=91, ack_style='short'):
    return _sync_reply_for(frame, key, mask, ack_key=ack_key, ping_key=ping_key, hello_key=hello_key, ack_style=ack_style)
_PROC_T0 = time.monotonic()

async def keepalive_ping(sock, ip, port, key_bytes, mask, stop_event):
    nr = _sync_layouts_from_mask(mask)[1]
    ping_keys = [102, 109, 105, 108, 107, 110, 111, 112]
    loop = asyncio.get_running_loop()
    i = 0
    while not stop_event.is_set():
        pk = ping_keys[i % len(ping_keys)]
        counter = int((time.monotonic() - _PROC_T0) * 1000) + 120000 & 4294967295
        # OB56 capture: PING body = u32 LE counter + b'\x06\x00\x00\x00' (8B)
        pkt = _sync_build_packet(pk, nr, 0, 3, None, 0, struct.pack('<I', counter) + b'\x06\x00\x00\x00', key_bytes, encrypted=False)
        try:
            res = _udp_send(loop, sock, pkt, (ip, port))
            if res is not None:
                await res
        except Exception:
            pass
        i += 1
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=bypass_packet_jitter(3.0, 0.4))
        except asyncio.TimeoutError:
            pass

def _sync_try_header(buf, layout, k, v80):
    off = 2
    n = len(buf)
    out = {}
    for code in layout:
        size = _FIELD_SIZES[code]
        if off + size > n:
            return None
        out[_FIELD_NAMES[code]] = buf[off] ^ k if size == 1 else ((buf[off] | buf[off + 1] << 8) ^ v80) & 65535
        off += size
    out['headerLen'] = off
    return out

async def try_header(buf, layout, k, v80):
    return _sync_try_header(buf, layout, k, v80)

def _sync_oicq_unpad(padded):
    if not padded or len(padded) < 8:
        return None
    if padded[-7:] != b'\x00\x00\x00\x00\x00\x00\x00':
        return None
    pad_len = padded[0] & 7
    s = 3 + pad_len
    e = len(padded) - 7
    return padded[s:e] if s < e else b''

async def oicq_unpad(padded):
    return _sync_oicq_unpad(padded)

def _sync_decode_packet(packet, key, mask=None, needed_cmds=None):
    data = bytes(packet) if isinstance(packet, (bytes, bytearray, memoryview)) else bytes.fromhex(packet)
    n = len(data)
    if n < 8:
        return None
    k = key[0]
    v80 = (k << 8 | k) & 65535
    crc_ok = None
    candidates = []
    if mask:
        ru, nr = _sync_layouts_from_mask(mask)
        layouts = (('RUDP', ru), ('nonRUDP', nr))
    else:
        layouts = [('RUDP', list(p)) for p in itertools.permutations([0, 1, 2, 3, 4])]
        layouts += [('nonRUDP', list(p)) for p in itertools.permutations([0, 1, 3, 4])]
    for kind, layout in layouts:
        f = _sync_try_header(data, layout, k, v80)
        if not f:
            continue
        # OB56 wire shows flags up to 20 (0x14 = ack_ext|bit4 on 20000 syncs)
        if f['flags'] > 31 or f['sendOption'] > 31:
            continue
        if f['flags'] & 4:
            if f['headerLen'] + 3 > n:
                continue
            ack_ext = 3 + (data[f['headerLen'] + 2] ^ k)
        else:
            ack_ext = 0
        hdr_len = f['headerLen'] + ack_ext
        if hdr_len + f['length'] != n:
            continue
        cmd = f['cmd']
        if needed_cmds is not None:
            if cmd not in needed_cmds:
                return {'kind': kind, 'layout': layout, 'headerLen': hdr_len, 'msgKey': data[0], 'cmd': cmd, 'flags': f['flags'], 'sendOption': f['sendOption'], 'orderId': f.get('orderId'), 'length': f['length'], 'content': b'', 'crcOk': True, 'score': 2, 'total': n}
            if cmd == MSG_PLAYER_STATE_SYNC and (not f['flags'] & 1):
                flen = f['length']
                if flen < 16 or data[hdr_len] != 0 or data[hdr_len + 1] != 2:
                    return {'kind': kind, 'layout': layout, 'headerLen': hdr_len, 'msgKey': data[0], 'cmd': cmd, 'flags': f['flags'], 'sendOption': f['sendOption'], 'orderId': f.get('orderId'), 'length': flen, 'content': b'', 'crcOk': True, 'score': 2, 'total': n}
        if crc_ok is None:
            crc_ok = data[1] & 127 == _sync_crc7_buff(0, memoryview(data)[2:])
        body = data[hdr_len:hdr_len + f['length']]
        if f['flags'] & 1:
            if needed_cmds is not None and cmd not in needed_cmds:
                content = b''
            else:
                if len(body) < 8 or len(body) % 8 != 0:
                    continue
                padded = _sync_tea_cbc_decrypt(body, key)
                content = _sync_oicq_unpad(padded)
                if content is None:
                    continue
        else:
            content = body
        score = (1 if crc_ok else 0) + (1 if content is not None else 0)
        cand = {'kind': kind, 'layout': layout, 'headerLen': hdr_len, 'msgKey': data[0], 'cmd': cmd, 'flags': f['flags'], 'sendOption': f['sendOption'], 'orderId': f.get('orderId'), 'length': f['length'], 'content': content, 'crcOk': crc_ok, 'score': score, 'total': n}
        if mask and crc_ok:
            return cand
        candidates.append(cand)
    if not candidates:
        return None
    if len(candidates) > 1:
        candidates.sort(key=lambda c: c['score'], reverse=True)
    return candidates[0]

async def decode_packet(packet, key, mask=None):
    return _sync_decode_packet(packet, key, mask=mask)

# OB56 squad-match join capture (work/analysis/brranksquadcreate_team_invite_squad_match_start).
# 447#2 carries a 64-hex account/device string (account-static in captures;
# derivation unknown) + a 376B opaque blob (per-session; codec unknown after a
# 0/52 decode battery — not protobuf/compress/TEA/AES/ChaCha/XOR/hash) ->
# replay captured bytes; override per session via device_hstr/device_blob.
_JOIN2_HSTR = 'd48b0689ea423ad166f586ea946cf910353383c62b7dbe8054411b7c302a2000'
_JOIN2_TAIL_HEX = (
    '9416fea1f372587abcc2a17fac8c4d719daf560efbdf389b1a316ca4d3f1e13d3'
    '6b80b89a5a99922143722d8ae1171559d3b9ccff9ae140f46f838f05a8e978f5'
    'cc6c970bafd018fb44e2c82790d6422e4ca5bda913512bcd0e3308c1ed01e6ea'
    '3c8fccd6dc309ccab463971b5459fca2a33cbfe1e21467200f362b62b0b8fd4f'
    'ee1426fa0a338a35e21afe44f395f6cb78ae0d5c2a84cd85d3738aacf26ff1bf'
    '43046ca6d05e630bda9f557824647e34f51f88e2266c465fc0f62d8d4816c83a'
    '7f61ecb41a66fe750f66c0264841bfe711eff57474ab4617597a281f741c480f'
    '1417b5515048e986c8f5725f61abb6731528e81890a097591c7ff89c1c2eb4fe'
    '8737b6b0dd91eedf49c6b45ddb966c4ab3eb5eaf73cb81c777e45a1725d5b627'
    '058bb1593fd63afdeef8f100439a5ee1a9e3bc36910b198562659909a3d87a0b'
    'd8e4444c4a607d766fc59ce3feb728dfab997b82075c2f878771858876628dfa8'
    '578d01659edd26ee80cae5a2d11b4d4ab176b7cedc1800'
)


async def build_match_startup_packets(token, udp_key, match_code, account_id, block_val, server_ip='', region='IN', client_version='2.136.2', client_version_code='2019118645', access_token='', mode_id=BR_MODE_ID, map_id=BR_MAP_ID, client_launch_ticks=None, teammate_uids=None, device_hstr=None, device_blob=None):
    """Build the 3 OB56 squad-join frames sent back-to-back (no acks between):
    mk 94/91/92, oids 0/1/2, so=2, flags=1 (TEA-CBC body).
      447#1 (664B content): zig(660) + JWT head + trailing 00 00
      447#2 (445B content): 00 + zig(64) + hstr64 + zig(376) + opaque blob
      448  (502B content): byte-mapped squad layout below (region 'IN', ver
             '2.136.2' / code '2019118645' as captured).
    """
    token = token.strip()
    udp_key = bytes.fromhex(udp_key)
    match_code = [int(ch) for ch in str(match_code).strip()]
    jwt_head = token[:660] if len(token) > 660 else token
    jwt_tail = token[660:] if len(token) > 660 else ''
    ehead = jwt_head.encode() if isinstance(jwt_head, str) else jwt_head
    etail = jwt_tail.encode() if isinstance(jwt_tail, str) else jwt_tail
    join1 = _sync_has_ssan_zig(len(ehead)) + ehead + b'\x00\x00'
    hstr = str(device_hstr or _JOIN2_HSTR).encode()
    blob = bytes.fromhex(device_blob) if device_blob else bytes.fromhex(_JOIN2_TAIL_HEX)
    join2 = b'\x00' + _sync_has_ssan_zig(len(hstr)) + hstr + _sync_has_ssan_zig(len(blob)) + blob
    uid = int(account_id)
    blk = int(block_val or 0)
    ver = str(client_version or '2.136.2')
    code = str(client_version_code or '2019118645')
    reg = str(region or 'IN').upper()
    reg2 = 'IN' if reg in ('IND', 'IN') else reg[:2]
    ip = (server_ip or '').split(':')[0] or '103.123.54.198'
    teams = []
    for t in (teammate_uids or []):
        try:
            ti = int(t)
        except Exception:
            continue
        if ti and ti != uid and ti not in teams:
            teams.append(ti)
    b3 = bytearray()
    b3 += _sync_uleb_encode(uid) + _sync_uleb_encode(blk) + b'\x01\x01' + _sync_uleb_encode(blk) + b'\x01'
    b3 += b'\x00\x00\x00\x00\x00\x00\x01\x02\x02\x01\x01'
    b3 += _sync_has_ssan_zig(len(reg2)) + reg2.encode()
    b3 += b'\x00' + bytes([int(mode_id) & 255, int(map_id) & 255]) + b'\x00\x01\x00\x00\x04'
    b3 += _sync_has_ssan_zig(len(ver)) + ver.encode()
    b3 += _sync_has_ssan_zig(len(code)) + code.encode()
    b3 += b'\x00\x00\x00\x07\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    b3 += _sync_has_ssan_zig(len(teams))
    for t in teams:
        b3 += _sync_uleb_encode(t) + b'\x01'
    b3 += b'\x00\x01\x00\x00\x00\x00\x00\x01\x00\x02\x00\x00\x03\x02\x00'
    if client_launch_ticks is None:
        # Wire field is zig-zag of .NET ticks (captured: install date ~11d before
        # the session) — roll a plausible install date per account.
        client_launch_ticks = int((time.time() - random.uniform(5.0, 60.0) * 86400.0) * 10000000) + 621355968000000000
    b3 += _sync_has_ssan_zig(int(client_launch_ticks))
    b3 += b'\x02\x00'
    b3 += _sync_has_ssan_zig(len(ip)) + ip.encode()
    b3 += _sync_has_ssan_zig(len(etail)) + etail
    f1 = _sync_sv_frame(94, match_code, 2, 447, 0, 1, join1, udp_key)
    f2 = _sync_sv_frame(91, match_code, 2, 447, 1, 1, join2, udp_key)
    f3 = _sync_sv_frame(92, match_code, 2, 448, 2, 1, bytes(b3), udp_key)
    return (f1.hex(), f2.hex(), f3.hex())

async def build_movement_packet_20001(key_bytes, msg_key, player_state, x, y, z, tick, counter, move_state, account_uid, room_code, phase='arena'):
    if phase == 'game':
        TAIL = b'\x00' * 7 + b'\x93\xca\xd5\xf9\x0b' + b'\x8e\xfe\xfc\xf7\x0b' + b'\xf4\xe0\xfe\xf7\x03' + b'\x00\x00'
    else:
        TAIL = b'\x00' * 7 + b'\xbd\xb6\xe1\xf3\x03' + b'\x00' + b'\xc4\xb6\xe1\xfb\x0b' + b'\x00\x00'
    body = bytearray()
    body += await uleb_encode(int(account_uid))
    body += await uleb_encode(int(player_state))
    body += await zigzag_encode_signed(int(x))
    body += await zigzag_encode_signed(int(y))
    body += await zigzag_encode_signed(int(z))
    body += b'\x00'
    body += await uleb_encode(int(move_state))
    body += TAIL
    body += await uleb_encode(int(tick))
    body += b'\x00\x00\x00'
    body += await uleb_encode(int(counter))
    body = bytes(body)
    k = key_bytes[0]
    v80 = (k << 8 | k) & 65535
    h = bytearray()
    h.append(msg_key & 255)
    h.append(0)
    h.append(0 ^ k)
    h += ((20001 ^ v80) & 65535).to_bytes(2, 'little')
    h += ((len(body) ^ v80) & 65535).to_bytes(2, 'little')
    h.append(0 ^ k)
    h[1] = await crc7_buff(0, bytes(h[2:]) + body) & 127
    return bytes(h) + body

class MovementTracker:
    PLAYER_STATE = {'idle': 0, 'walk': 1, 'run': 2, 'sprint': 3, 'jump': 4, 'crouch': 5, 'prone': 6}

    def __init__(self, pattern='circle', radius=180):
        self.pattern = pattern
        self.radius = int(radius)
        self.tick = 0
        self.counter = 0
        self.angle = random.uniform(0, 6.2832)
        self.speed_multiplier = 1.0
        self.dir_flip = 1
        self._next_speed_roll = time.time()
        self.state = 'walk'
        self.state_start = time.time()
        self.state_duration = random.uniform(2.0, 4.0)
        self._roll_new_speed()

    def _roll_new_speed(self):
        try:
            lo, hi = (float(MOVEMENT_SPEED_MIN), float(MOVEMENT_SPEED_MAX))
            if hi < lo:
                lo, hi = (hi, lo)
            self.speed_multiplier = round(random.uniform(lo, hi), 2)
        except Exception:
            self.speed_multiplier = 1.0
        self._next_speed_roll = time.time() + MOVEMENT_UPDATE_SPEED_EVERY

    def _pick_next_state(self):
        r = random.random()
        ci = MOVEMENT_STATE_IDLE_CHANCE
        cw = ci + MOVEMENT_STATE_WALK_CHANCE
        cr = cw + MOVEMENT_STATE_RUN_CHANCE
        cs = cr + MOVEMENT_STATE_SPRINT_CHANCE
        cj = cs + MOVEMENT_STATE_JUMP_CHANCE
        cc = cj + MOVEMENT_STATE_CROUCH_CHANCE
        if r < ci:
            return ('idle', random.uniform(0.6, 1.6))
        elif r < cw:
            return ('walk', random.uniform(1.6, 3.0))
        elif r < cr:
            return ('run', random.uniform(2.0, 4.0))
        elif r < cs:
            return ('sprint', random.uniform(1.2, 2.5))
        elif r < cj:
            return ('jump', random.uniform(0.35, 0.65))
        elif r < cc:
            return ('crouch', random.uniform(1.2, 2.5))
        else:
            return ('prone', random.uniform(1.5, 3.5))

    def _generate_movement(self):
        p = (self.pattern or 'circle').lower()
        x = y = z = 0
        ms = 0
        if p == 'circle':
            self.angle += 0.35 * self.dir_flip
            if self.angle > 6.2832:
                self.angle -= 6.2832
            elif self.angle < 0:
                self.angle += 6.2832
            x = int(self.radius * random.uniform(0.9, 1.1) * (1.0 if self.angle % 3.14 < 1.57 else -1.0))
            y = int(self.radius * random.uniform(0.4, 0.6))
            z = int(self.radius * random.uniform(0.9, 1.1) * (1.0 if self.angle % 6.28 < 3.14 else -1.0))
            ms = 15
        else:
            x = random.randint(-self.radius, self.radius)
            y = random.randint(-40, 40)
            z = random.randint(-self.radius, self.radius)
            ms = random.choice([1, 2, 4, 8, 15])
        return (x, y, z, ms)

    def next(self):
        now = time.time()
        if now >= self._next_speed_roll:
            self._roll_new_speed()
        if now - self.state_start > self.state_duration:
            old = self.state
            self.state, self.state_duration = self._pick_next_state()
            self.state_start = now
            if old != self.state:
                print_info(f'[MOVE] {old} -> {self.state} ({self.state_duration:.2f}s)')
        self.tick = self.tick + 1 & 4294967295
        self.counter = self.counter + 1 & 4294967295
        ps = self.PLAYER_STATE.get(self.state, 1)
        if self.state in ('idle', 'crouch', 'prone'):
            x = y = z = 0
            move_state = 0
        else:
            x, y, z, move_state = self._generate_movement()
        return (ps, x, y, z, move_state, self.tick, self.counter, self.speed_multiplier, self.state)

async def movement_worker(sock, ip, port, udp_key_bytes, match_code, account_id, stop_event, match_index):
    loop = asyncio.get_event_loop()
    addr = (ip, port)
    tracker = MovementTracker(pattern=MOVEMENT_PATTERN, radius=MOVEMENT_RADIUS)
    sent = 0
    try:
        await asyncio.sleep(bypass_jitter(3.0, 0.5))
        while not stop_event.is_set():
            try:
                ps, x, y, z, ms, tick, cnt, sm, st = tracker.next()
                pkt = await build_movement_packet_20001(udp_key_bytes, 107, ps, x, y, z, tick, cnt, ms, account_id, match_code, phase='arena')
                await loop.sock_sendto(sock, pkt, addr)
                sent += 1
                if sent % 30 == 0:
                    print_info(f'[MOVE] #{match_index} sent={sent} {st}({ps}) rate={sm}x')
                base = MOVEMENT_TICK_MS / 1000.0
                try:
                    smx = max(0.7, min(float(sm), 1.6))
                except Exception:
                    smx = 1.0
                wait = max(0.1, min(base / smx, 0.4))
                wait = bypass_packet_jitter(wait, 0.2)
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=wait)
                    break
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        pass
    finally:
        print_info(f'[MOVE] #{match_index} stopped sent={sent}')

async def send_anti_afk_fire(sock, addr, udp_key_bytes, match_code, account_id):
    try:
        _, nr = _sync_layouts_from_mask(match_code)
        try:
            pid = int(account_id)
        except Exception:
            pid = 0
        ts = int(time.time() * 1000) & 4294967295
        wid = random.choice([101, 102, 103, 201, 202])
        fire = struct.pack('<IIHB', pid & 4294967295, ts, wid, 1)
        fp = _sync_build_packet(104, nr, 0, 104, None, 0, fire, udp_key_bytes, encrypted=False)
        loop = asyncio.get_running_loop()
        res = _udp_send(loop, sock, fp, addr)
        if res is not None:
            await res
        await asyncio.sleep(bypass_jitter(random.uniform(0.15, 0.3), 0.05))
        stop = struct.pack('<IIHB', pid & 4294967295, ts + 200, wid, 0)
        sp = _sync_build_packet(104, nr, 0, 105, None, 0, stop, udp_key_bytes, encrypted=False)
        res2 = _udp_send(loop, sock, sp, addr)
        if res2 is not None:
            await res2
        return True
    except Exception:
        return False

async def anti_afk_worker(sock, ip, port, udp_key_bytes, match_code, account_id, stop_event, match_index):
    addr = (ip, port)
    fires = 0
    try:
        await asyncio.sleep(bypass_jitter(6.0, 0.8))
        while not stop_event.is_set():
            try:
                if await send_anti_afk_fire(sock, addr, udp_key_bytes, match_code, account_id):
                    fires += 1
                w = random.uniform(ANTI_AFK_MIN_INTERVAL, ANTI_AFK_MAX_INTERVAL)
                w = bypass_packet_jitter(w, 0.25)
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=w)
                    break
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(1.0)
    except asyncio.CancelledError:
        pass
    finally:
        if DEBUG_TEAM_PACKETS and fires > 0:
            print_info(f'[AFK] #{match_index} Fires={fires}')

def read_varint(data: bytes, offset: int) -> Tuple[int, int]:
    r, s = (0, 0)
    while True:
        if offset >= len(data):
            raise IndexError('offset out of bounds')
        b = data[offset]
        offset += 1
        r |= (b & 127) << s
        if not b & 128:
            break
        s += 7
    return (r, offset)
MSG_PLAYER_STATE_SYNC = next((mid for mid, name in MESSAGE_ID_TO_NAME.items() if name == 'UDP_PLAYER_STATE_SYNC'), 20001)
_ZIGZAG_SMALL = tuple((_sync_uleb_encode((i << 1 ^ i >> 63) & 18446744073709551615) for i in range(-2048, 2048)))

def _sync_zigzag_encode(n):
    if -2048 <= n < 2048:
        return _ZIGZAG_SMALL[n + 2048]
    z = (n << 1 ^ n >> 63) & 18446744073709551615
    return _sync_uleb_encode(z)

async def zigzag_encode(n):
    return _sync_zigzag_encode(n)

def zigzag_decode(n):
    return n >> 1 ^ -(n & 1)

def read_varints(buf):
    out = []
    off = 0
    while off < len(buf):
        v, off = read_varint(buf, off)
        out.append(v)
    return out

def float_to_u32(f):
    return struct.unpack('<I', struct.pack('<f', float(f) + 0.0))[0]
AUTO_MOVE_SPAWN_TIMEOUT = 15.0
AUTO_MOVE_TICK_INTERVAL = 0.16
AUTO_MOVE_DEFAULT_RTT = 45
AUTO_MOVE_MSG_KEYS = [100, 101, 102, 103, 104, 105, 106, 107, 108, 109]
AUTO_MOVE_RUN_SPEED = 450.0
AUTO_MOVE_TURN_PER_TICK = 18.0
AUTO_MOVE_RADIUS = 2500.0
ENABLE_LEGACY_ANTI_AFK_FIRE = False

class MoveState:

    def __init__(self):
        self.session_start = time.time()
        self.slot = None
        self.server_pos = None
        self.server_physx_state = None
        self.server_vel_y = 0
        self.server_update_seq = 0
        self.pending_ack = None
        self.rtt_ms = None
        self.ping_sent = {}
        self.cmd_counts = collections.Counter()
        self.undecoded = 0
        self.last_20001_head = None
        self.owner_uid = None
        # OB56 shared sync counter (20001 body head + 20000 body head, +1/packet
        # on the wire; captured bases sit in 0x3c884xxx).
        self.sync_seq = random.randint(0x3c884000, 0x3c884fff)

    def diagnostics(self):
        top = ', '.join((f'{c}x{n}' for c, n in self.cmd_counts.most_common(10))) or 'none'
        return f'cmds[{top}] | undecoded {self.undecoded} | 20001 seq {self.server_update_seq} | slot {self.slot}'

    def on_server_frame(self, frame):
        self.cmd_counts[frame['cmd']] += 1
        if frame.get('kind') == 'RUDP' and frame.get('orderId') is not None:
            oid = frame['orderId']
            if self.pending_ack is None or oid - self.pending_ack & 65535 < 32768:
                self.pending_ack = oid
        if frame['cmd'] == MSG_PLAYER_STATE_SYNC:
            self._on_own_state(frame['content'] or b'')
        elif frame['cmd'] == 3:
            c = frame['content'] or b''
            if len(c) >= 4:
                sent = self.ping_sent.pop(struct.unpack_from('<I', c, 0)[0], None)
                if sent is not None:
                    self.rtt_ms = int((time.time() - sent) * 1000)

    def _on_own_state(self, content):
        if not content or len(content) < 16 or content[0] != 0 or (content[1] != 2):
            return
        try:
            v = read_varints(content)
        except Exception:
            self.last_20001_head = f'unparseable {content[:12].hex()}'
            return
        self.last_20001_head = v[:4]
        if len(v) < 16 or v[0] != 0 or v[1] != 2:
            return
        self.slot = v[2]
        self.server_pos = (zigzag_decode(v[3]), zigzag_decode(v[4]), zigzag_decode(v[5]))
        self.server_vel_y = zigzag_decode(v[12])
        self.server_physx_state = v[14]
        self.server_update_seq += 1
_LIVE_UDP_GAMES = 0
_UDP_NEEDED_CMDS = frozenset((1, 2, 3, 100, 101, 103, 107, MSG_PLAYER_STATE_SYNC))

def _adaptive_move_interval() -> float:
    n = _LIVE_UDP_GAMES
    if _IS_LOW_CORE_ENV:
        if n <= 14:
            return AUTO_MOVE_TICK_INTERVAL
        return min(0.36, AUTO_MOVE_TICK_INTERVAL + (n - 14) * 0.005)
    if n <= 24:
        return AUTO_MOVE_TICK_INTERVAL
    return min(0.32, AUTO_MOVE_TICK_INTERVAL + (n - 24) * 0.004)

def movement_packets_for_tick(elapsed_seconds):
    """Packets to send this tick, from the blitzGlory duty cycle."""
    if not MOVEMENT_DUTY_ENABLED:
        return 1
    period = MOVEMENT_DUTY_COOLDOWN_SECONDS + MOVEMENT_DUTY_BURST_SECONDS
    if period <= 0:
        return 1
    phase = elapsed_seconds % period
    if phase < MOVEMENT_DUTY_COOLDOWN_SECONDS:
        return MOVEMENT_DUTY_QUIET_PACKETS
    return min(MOVEMENT_PACKETS_PER_TICK, MOVEMENT_DUTY_BURST_MAX_PER_TICK)

# OB56 captured 20001 body shape: u32 LE sync counter (0x3c88XXXX, +1/packet)
# + 47-56B opaque tail (codec unresolved after a 0/52+ decode battery: not
# protobuf/compress/TEA/AES/ChaCha/Salsa/XOR/hash). Captured 47B tail samples
# are replayed by default so the wire shape matches the real client.
_20001_TAIL_SAMPLES = (
    bytes.fromhex('4cd99c395501fa9b48569da124eed16099913f5ecb6ebba86176ecfd4e1201af899112b39373df4fa8b948dc4df688'),
    bytes.fromhex('e15dafe91347237d92f69a3e4b3e7b006343d8d913de5384475d539faedbadf7832885753c69f2de16c8bce8990b5e'),
    bytes.fromhex('2814fdef051d2e5bf754b89a0a16ba4e4b56f6e3fa04a761dd227e9b8285a1def91922d3f95a60d609fbc14b3ef880'),
    bytes.fromhex('0f4343ded498a590d5b5a056e1c624105c06af7a9d2956d46fd4285b3d424aaadda30cb9c45c47fd31b416fae11acd'),
    bytes.fromhex('9bde4ef8d022cf540b27aea9033e43b258c5e47e0c7ae1d4652ae8aa2405e4c1430cdaa7496935d9ecbf9e2b578808'),
)
# OB56 captured 20000 body suffix samples (body = u32 LE counter + 5B; 6B
# variants also exist on the wire).
_20000_TAIL_SAMPLES = (
    bytes.fromhex('ba79878298'),
    bytes.fromhex('33efb40f5e'),
)


def _sync_build_player_state_sync_20001(key_bytes, mask, msg_key, slot, pos, stick, move_input, vel, physx_state, physx_pose, facing, net_tick, counter_ms, ack_order=None, body_tail='capture', sync_seq=None):
    """OB56 capture body = u32 LE sync counter + opaque tail.
    body_tail: 'capture' (default) rotates the captured 47B samples; pass bytes
    for an explicit tail (e.g. once the codec is known); 'legacy' keeps the
    pre-OB56 structured body."""
    if body_tail == 'legacy':
        body = bytearray()
        body += _sync_uleb_encode(5 << 24 | int(slot))
        for value in (*pos, *stick, *move_input, *vel):
            body += _sync_zigzag_encode(int(round(value)))
        body += _sync_uleb_encode(int(physx_state))
        body += _sync_uleb_encode(int(physx_pose))
        body += struct.pack('<I', float_to_u32(facing[0]))
        body += struct.pack('<I', float_to_u32(facing[2]))
        body += _sync_uleb_encode(int(net_tick))
        body += b'\x00\x00\x00'
        body += _sync_uleb_encode(int(counter_ms))
        body = bytes(body)
    else:
        tail = random.choice(_20001_TAIL_SAMPLES) if body_tail in (None, 'capture') else bytes(body_tail)
        head = int(sync_seq if sync_seq is not None else counter_ms) & 0xffffffff
        body = struct.pack('<I', head) + tail
    k = key_bytes[0]
    v80 = (k << 8 | k) & 65535
    flags = 4 if ack_order is not None else 0
    nr = _sync_layouts_from_mask(mask)[1]
    hdr = bytearray([msg_key & 255, 0])
    hdr += _sync_encode_header(nr, 0, MSG_PLAYER_STATE_SYNC, None, flags, len(body), k, v80)
    if ack_order is not None:
        a = (int(ack_order) & 65535 ^ v80) & 65535
        hdr += bytes([a & 255, a >> 8, k])
    packet = bytearray(hdr) + body
    packet[1] = _sync_crc7_buff(0, memoryview(packet)[2:]) & 127
    return bytes(packet)

async def build_player_state_sync_20001(key_bytes, mask, msg_key, slot, pos, stick, move_input, vel, physx_state, physx_pose, facing, net_tick, counter_ms, ack_order=None):
    return _sync_build_player_state_sync_20001(key_bytes, mask, msg_key, slot, pos, stick, move_input, vel, physx_state, physx_pose, facing, net_tick, counter_ms, ack_order=ack_order)

async def phase_tick_20000_worker(sock, ip, port, key_bytes, mask, state, stop_event):
    loop = asyncio.get_running_loop()
    nr = _sync_layouts_from_mask(mask)[1]
    tick_val = 60
    prev_physx = None
    try:
        while not stop_event.is_set():
            if state.slot is not None:
                cur_px = state.server_physx_state
                if prev_physx is not None and prev_physx != cur_px and (cur_px in (3, 4)):
                    tick_val = 60
                prev_physx = cur_px
                tick_val += 60
                # OB56 capture: 20000 body = u32 LE sync counter (shared with the
                # 20001 sequence) + 5B opaque (captured samples replayed).
                body = struct.pack('<I', int(getattr(state, 'sync_seq', 0)) & 0xffffffff) + random.choice(_20000_TAIL_SAMPLES)
                ack_ord = None
                if state.pending_ack is not None:
                    ack_ord, state.pending_ack = (state.pending_ack, None)
                flags = 4 if ack_ord is not None else 0
                k = key_bytes[0]
                v80 = (k << 8 | k) & 65535
                hdr = bytearray([random.choice(AUTO_MOVE_MSG_KEYS) & 255, 0])
                hdr += _sync_encode_header(nr, 0, 20000, None, flags, len(body), k, v80)
                if ack_ord is not None:
                    a = (int(ack_ord) & 65535 ^ v80) & 65535
                    hdr += bytes([a & 255, a >> 8, k])
                pkt = bytearray(hdr) + body
                pkt[1] = _sync_crc7_buff(0, memoryview(pkt)[2:]) & 127
                try:
                    res = _udp_send(loop, sock, bytes(pkt), (ip, port))
                    if res is not None:
                        await res
                except Exception:
                    pass
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=bypass_packet_jitter(1.85, 0.15))
                return
            except asyncio.TimeoutError:
                pass
    except asyncio.CancelledError:
        pass

async def auto_move_loop(sock, ip, port, key_bytes, mask, state, stop_event, label=''):
    loop = asyncio.get_running_loop()

    async def wait(seconds):
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=seconds)
            return True
        except asyncio.TimeoutError:
            return False
    next_report = time.time() + AUTO_MOVE_SPAWN_TIMEOUT
    while state.slot is None or state.server_pos is None:
        if time.time() > next_report and DEBUG_TEAM_PACKETS:
            print_warning(f'[MOVE]{label} waiting own-state: {state.diagnostics()}')
            next_report = time.time() + AUTO_MOVE_SPAWN_TIMEOUT
        if await wait(0.15):
            return
    pos = list(state.server_pos)
    seen_seq = state.server_update_seq
    heading = random.uniform(-math.pi, math.pi)
    anchor = list(pos)
    target = None
    target_set_at = 0.0
    last_send = time.time()
    # Position start delay (blitzGlory): stay still for the first N seconds
    # so the server sees a natural spawn before any movement.
    if MOVEMENT_POSITION_START_DELAY_SECONDS > 0:
        if await wait(MOVEMENT_POSITION_START_DELAY_SECONDS):
            return
    duty_anchor = time.time()
    while not stop_event.is_set():
        now = time.time()
        dt_ms = max(10.0, (now - last_send) * 1000.0)
        last_send = now
        if state.server_update_seq != seen_seq and state.server_pos:
            seen_seq = state.server_update_seq
            sx, sy, sz = state.server_pos
            if (state.server_physx_state or 0) != 0 or math.hypot(sx - pos[0], sz - pos[2]) > 800.0 or abs(sy - pos[1]) > 300.0:
                pos = [sx, sy, sz]
                if (state.server_physx_state or 0) == 0:
                    anchor = list(pos)
        px_state = int(state.server_physx_state or 0)
        ux, uz = (math.sin(heading), math.cos(heading))
        stick = (round(ux * 100), 0.0, round(uz * 100))
        if px_state != 0:
            move_input = (-71, 71) if px_state in (2, 4) else (0, 0)
            vel = (0, int(state.server_vel_y or 0), 0)
            pose = 5 if px_state == 4 else 0
            heading += random.uniform(-0.08, 0.08)
        else:
            if target is None or now - target_set_at > 8.0:
                ang = random.uniform(-math.pi, math.pi)
                dist = random.uniform(400.0, AUTO_MOVE_RADIUS)
                target = (anchor[0] + math.sin(ang) * dist, pos[1], anchor[2] + math.cos(ang) * dist)
                target_set_at = now
            dx = target[0] - pos[0]
            dz = target[2] - pos[2]
            if math.hypot(dx, dz) < 120.0:
                target = None
                move_input = (0, 0)
                vel = (0, 0, 0)
                pose = 0
            else:
                want = math.atan2(dx, dz)
                diff = (want - heading + math.pi) % (2 * math.pi) - math.pi
                max_turn = math.radians(AUTO_MOVE_TURN_PER_TICK)
                heading += max(-max_turn, min(max_turn, diff))
                ux, uz = (math.sin(heading), math.cos(heading))
                stick = (ux * 100, 0.0, uz * 100)
                move_input = (stick[0], stick[2])
                speed = AUTO_MOVE_RUN_SPEED * random.uniform(0.85, 1.05)
                step = speed * dt_ms / 100.0
                vel = (ux * speed, 0, uz * speed)
                pose = 2
                pos[0] += ux * step
                pos[2] += uz * step
        facing = (math.sin(heading), 0.0, math.cos(heading))
        rtt = state.rtt_ms if state.rtt_ms is not None else AUTO_MOVE_DEFAULT_RTT
        ack = None
        if state.pending_ack is not None:
            ack, state.pending_ack = (state.pending_ack, None)
        n_packets = movement_packets_for_tick(time.time() - duty_anchor)
        try:
            for burst_i in range(n_packets):
                state.sync_seq = (state.sync_seq + 1) & 0xffffffff
                pkt = _sync_build_player_state_sync_20001(key_bytes, mask, random.choice(AUTO_MOVE_MSG_KEYS), state.slot, pos, stick, move_input, vel, px_state, pose, facing, max(10, min(1000, rtt)), int((now - state.session_start) * 1000) + burst_i, ack_order=ack if burst_i == 0 else None, sync_seq=state.sync_seq)
                res = _udp_send(loop, sock, pkt, (ip, port))
                if res is not None:
                    await res
                if burst_i + 1 < n_packets:
                    await asyncio.sleep(0)
        except Exception as e:
            if DEBUG_TEAM_PACKETS:
                print_warning(f'[MOVE]{label} send err: {e}')
        if await wait(bypass_packet_jitter(_adaptive_move_interval(), 0.2)):
            return

class _MatchUDPProtocol(asyncio.DatagramProtocol):

    def __init__(self, on_pkt, on_err):
        self.on_pkt = on_pkt
        self.on_err = on_err
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.on_pkt(data, addr)

    def error_received(self, exc):
        self.on_err(exc)

async def play_game(server_ip_port, join_frames, udp_key, match_code, account_id, player_region, client_version, key, iv, match_index, on_match_complete=None, bot_uid=None):
    global _LIVE_UDP_GAMES
    _LIVE_UDP_GAMES += 1
    t0 = time.time()
    ping_task = anti_task = move_task = tick_task = None
    transport = None
    ping_stop = asyncio.Event()
    anti_stop = asyncio.Event()
    move_stop = asyncio.Event()
    wake_event = asyncio.Event()
    uid_str = str(account_id)
    stat_uid = str(bot_uid or account_id)
    move_state = MoveState()
    move_state.owner_uid = uid_str
    completed = False
    try:
        ip, port = server_ip_port.split(':')
        port = int(port)
        rip = await resolve_host_cloudflare(ip)
        loop = asyncio.get_running_loop()
        udp_key_bytes = bytes.fromhex(udp_key)
        _, nr_mask = _sync_layouts_from_mask(match_code)
        ack_state = 'waiting_for_hello_reply'
        thunder_sent = False
        join_match_rcv = False
        local_closed = False
        dead_noted = False; dead_at = 0.0; end_reason = 'other'
        send_lock = asyncio.Lock()
        anti_started = False
        last_activity = time.time()
        consecutive_resets = 0
        join_bytes = [bytes.fromhex(x) for x in join_frames]

        def _on_datagram(resp, saddr):
            nonlocal last_activity, consecutive_resets, ack_state, join_match_rcv, completed, local_closed, dead_noted, dead_at, end_reason
            if local_closed or not resp:
                return
            last_activity = time.time()
            consecutive_resets = 0
            frame = _sync_decode_packet(resp, udp_key_bytes, match_code, needed_cmds=_UDP_NEEDED_CMDS)
            if not frame:
                return
            try:
                move_state.on_server_frame(frame)
            except Exception:
                pass
            cmd = frame['cmd']
            if cmd == 103:
                print_success(f'🏁 [MATCH #{match_index}] END cmd=103 | UID: {stat_uid} | ⏱ {int(time.time() - t0)}s')
                completed = True
                local_closed = True
                anti_stop.set()
                move_stop.set()
                ping_stop.set()
                if transport is not None:
                    try:
                        transport.close()
                    except Exception:
                        pass
                wake_event.set()
                end_reason = 'end-103'
                return
            if cmd == 107:
                if not dead_noted:
                    dead_noted = True
                    dead_at = time.time()
                    end_reason = 'dead-107-settled'
                    print_warning(f'💀 [MATCH #{match_index}] UID: {stat_uid} died (cmd=107) @ {int(dead_at - t0)}s — keeping session for final rank results')
                    anti_stop.set()
                    move_stop.set()
                return
            if cmd == 101:
                try:
                    a = _sync_build_packet(104, nr_mask, 0, 2, None, 1, b'\x01\x00', udp_key_bytes)
                    if transport is not None:
                        transport.sendto(a, saddr)
                except Exception:
                    pass
                return
            pt = _sync_classify(frame)
            if pt in ('ACK', 'PING', 'HELLO', 'JOIN_MATCH'):
                if pt == 'HELLO' and ack_state == 'waiting_for_hello_reply':
                    _, r = _sync_reply_for(frame, udp_key_bytes, match_code, ack_style='short')
                    if r and transport is not None:
                        transport.sendto(r, saddr)
                    ack_state = 'ack_sent_waiting'
                elif pt == 'ACK':
                    if ack_state == 'waiting_for_hello_reply':
                        _, r = _sync_reply_for(frame, udp_key_bytes, match_code)
                        if r and transport is not None:
                            transport.sendto(r, saddr)
                        ack_state = 'ready_to_send_thunder'
                        wake_event.set()
                    elif ack_state == 'ack_sent_waiting':
                        ack_state = 'ready_to_send_thunder'
                        wake_event.set()
                    else:
                        _, r = _sync_reply_for(frame, udp_key_bytes, match_code)
                        if r and transport is not None:
                            transport.sendto(r, saddr)
                elif pt == 'PING':
                    _, r = _sync_reply_for(frame, udp_key_bytes, match_code)
                    if r and transport is not None:
                        transport.sendto(r, saddr)
                elif pt == 'JOIN_MATCH' and (not join_match_rcv):
                    _, r = _sync_reply_for(frame, udp_key_bytes, match_code)
                    if r and transport is not None:
                        transport.sendto(r, saddr)
                        join_match_rcv = True

        def _on_udp_err(exc):
            nonlocal consecutive_resets
            is_reset = isinstance(exc, ConnectionResetError) or getattr(exc, 'winerror', 0) in (10054, 10053, 10052) or getattr(exc, 'errno', 0) in (111, 104)
            if is_reset:
                consecutive_resets += 1
                if ack_state == 'thunder_sharma_sent' and consecutive_resets >= 3 and (time.time() - t0 >= 20.0):
                    wake_event.set()
                elif consecutive_resets >= 6 and time.time() - t0 >= 20.0:
                    wake_event.set()
        transport, _ = await loop.create_datagram_endpoint(lambda: _MatchUDPProtocol(_on_datagram, _on_udp_err), local_addr=('0.0.0.0', 0))
        raw_udp_sock = transport.get_extra_info('socket')
        if raw_udp_sock:
            optimize_udp_socket(raw_udp_sock)
        await asyncio.sleep(bypass_hello_delay())
        hello_tag = f'{account_id}_{random.randint(1000, 9999)}'
        hello = _sync_build_hello_packet(hello_tag, udp_key_bytes, match_code)
        transport.sendto(bytes.fromhex(hello), (rip, port))
        ping_task = asyncio.create_task(keepalive_ping(transport, rip, port, udp_key_bytes, match_code, ping_stop))
        last_activity = time.time()
        print_info(f'🚀 [MATCH #{match_index}] UDP Handshake -> {server_ip_port} (region={player_region})')

        async def start_workers():
            nonlocal anti_task, move_task, tick_task, anti_started
            if anti_started:
                return
            anti_started = True
            tick_task = asyncio.create_task(phase_tick_20000_worker(transport, rip, port, udp_key_bytes, match_code, move_state, move_stop))
            move_task = asyncio.create_task(auto_move_loop(transport, rip, port, udp_key_bytes, match_code, move_state, move_stop, label=f' #{match_index}'))
            if ENABLE_LEGACY_ANTI_AFK_FIRE:
                anti_task = asyncio.create_task(anti_afk_worker(transport, rip, port, udp_key_bytes, match_code, account_id, anti_stop, match_index))
                if DEBUG_TEAM_PACKETS:
                    print_success(f'[AFK] Worker #{match_index}')

        async def send_startup():
            nonlocal ack_state, thunder_sent
            if thunder_sent:
                return
            async with send_lock:
                if thunder_sent:
                    return
                try:
                    # OB56 capture: the 3 join frames go back-to-back, NO ack between
                    for jb in join_bytes:
                        transport.sendto(jb, (rip, port))
                    thunder_sent = True
                    ack_state = 'thunder_sharma_sent'
                    print_success(f'[MATCH #{match_index}] Startup delivered ({len(join_bytes)} frames)')
                    await start_workers()
                except Exception as e:
                    print_error(f'[MATCH #{match_index}] startup: {e}')
        while not local_closed:
            now = time.time()
            if now - t0 > MAX_MATCH_DURATION:
                if thunder_sent:
                    completed = True
                    end_reason = 'safety-cap'
                    print_warning(f'⏱ [MATCH #{match_index}] UID: {stat_uid} hit {MAX_MATCH_DURATION}s safety cap — counting as complete')
                break
            if bot_state.is_paused(stat_uid):
                end_reason = 'paused'
                break
            if ack_state == 'ready_to_send_thunder' and (not thunder_sent):
                await start_startup_safe(send_startup)
            elif ack_state == 'waiting_for_hello_reply':
                if now - last_activity > 5.0:
                    try:
                        hp = _sync_build_hello_packet(hello_tag, udp_key_bytes, match_code)
                        transport.sendto(bytes.fromhex(hp), (rip, port))
                    except Exception:
                        pass
                    last_activity = now
                if now - t0 > 25.0:
                    print_warning(f'[MATCH #{match_index}] Handshake timeout | UID: {stat_uid}')
                    end_reason = 'handshake-timeout'
                    break
            elif ack_state == 'thunder_sharma_sent':
                _dead_settled = dead_noted and (now - dead_at) > DEATH_SETTLE_TIMEOUT
                if _dead_settled or (consecutive_resets >= 3 and now - t0 >= 20.0) or (now - last_activity > MATCH_IDLE_TIMEOUT):
                    if _dead_settled:
                        reason = f'results settled {int(now - dead_at)}s after death'
                    else:
                        reason = f'UDP closed {int(now - t0)}s' if consecutive_resets >= 3 else 'UDP idle'
                    if not _dead_settled:
                        end_reason = 'udp-resets' if consecutive_resets >= 3 else 'idle'
                    print_success(f'🏁 [MATCH #{match_index}] Finished ({reason}) | UID: {stat_uid} | ⏱ {int(now - t0)}s')
                    completed = True
                    break
            elif consecutive_resets >= 6 and now - t0 >= 20.0:
                end_reason = 'udp-resets'
                break
            wake_event.clear()
            if local_closed:
                break
            if ack_state == 'ready_to_send_thunder' and (not thunder_sent):
                continue
            try:
                await asyncio.wait_for(wake_event.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                pass
        if completed:
            try:
                await add_glory(1)
            except Exception as _ge:
                print_error(f'GLORY count failed: {_ge}')
        return f'match #{match_index} finished'
    except Exception as e:
        print_error(f'[MATCH #{match_index}] {e}')
        end_reason = 'error'
        return f'match #{match_index} error'
    finally:
        _LIVE_UDP_GAMES = max(0, _LIVE_UDP_GAMES - 1)
        if completed:
            try:
                bot_state.increment_match(stat_uid)
            except Exception:
                pass
            if on_match_complete:
                try:
                    asyncio.create_task(on_match_complete())
                except Exception:
                    pass
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        anti_stop.set()
        move_stop.set()
        ping_stop.set()
        _to_cancel = [t for t in (anti_task, move_task, tick_task, ping_task) if t and (not t.done())]
        for t in _to_cancel:
            t.cancel()
        if _to_cancel:
            try:
                await asyncio.gather(*_to_cancel, return_exceptions=True)
            except Exception:
                pass
        rem = await _dec_match(stat_uid)
        _cap_txt = f'{rem}/{MAX_CONCURRENT_MATCHES}' if MAX_CONCURRENT_MATCHES > 0 else f'{rem} live'
        if completed:
            print_success(f'✅ [MATCH #{match_index}] Complete | UID: {stat_uid} | {end_reason} | ⏱ {int(time.time() - t0)}s | Active: {_cap_txt} · Next slot ready')
        else:
            total = await _get_total_match_count()
            print_success(f'[MATCH #{match_index}] Match Closed | Active: {_cap_txt} | Total Live: {total}')
        try:
            bot_state.update_status(stat_uid, 'IN_MATCH' if rem > 0 else 'ONLINE', rem)
        except Exception:
            pass

async def start_startup_safe(fn):
    try:
        await fn()
    except Exception:
        pass

def _get_region_from_jwt(jwt_token):
    try:
        p = jwt_token.split('.')[1]
        p += '=' * (-len(p) % 4)
        d = json.loads(base64.urlsafe_b64decode(p))
        return _canonical_login_region(d.get('lock_region') or d.get('noti_region') or DEFAULT_LOGIN_REGION)
    except Exception:
        return _canonical_login_region(DEFAULT_LOGIN_REGION)


def _infer_region_from_token_data(data):
    """Region hint from the Garena token-inspect reply or the token itself."""
    if isinstance(data, dict):
        for k in ('lock_region', 'noti_region', 'region', 'country_code'):
            v = data.get(k)
            if v:
                return _canonical_login_region(v)
    return ''

# ══════════════ SERVER URLS · every region ══════════════
REGION_URL_MAP = {
    'BD': 'https://clientbp.ppmainecoonghj.com',
    'PK': 'https://clientbp.ppmainecoonghj.com',
    'MENA': 'https://clientbp.ppmainecoonghj.com',
    'SG': 'https://clientbp.ppmainecoonghj.com',
    'ID': 'https://clientbp.ppmainecoonghj.com',
    'TH': 'https://clientbp.ppmainecoonghj.com',
    'VN': 'https://clientbp.ppmainecoonghj.com',
    'EU': 'https://clientbp.ppmainecoonghj.com',
    'EUROPE': 'https://clientbp.ppmainecoonghj.com',
    'ME': 'https://clientbp.ppmainecoonghj.com',
    'RU': 'https://clientbp.ppmainecoonghj.com',
    'TW': 'https://clientbp.ppmainecoonghj.com',
    'IND': 'https://clientbp.freefireind.in',
    'IN': 'https://clientbp.freefireind.in',
    'BR': 'https://client.us.freefiremobile.com',
    'US': 'https://client.us.freefiremobile.com',
    'USA': 'https://client.us.freefiremobile.com',
    'NA': 'https://client.us.freefiremobile.com',
    'SAC': 'https://client.us.freefiremobile.com',
}
_REGION_DEFAULT_URL = 'https://clientbp.ppmainecoonghj.com'

# ══════════════ REGION URLS · exact user mapping ══════════════
# IND            -> https://clientbp.freefireind.in
# BR/NA/US/SAC   -> https://client.us.freefiremobile.com
# BD & OTHERS    -> https://clientbp.ppmainecoonghj.com
REGION_URLS = {
    "IND": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ggblueshark.com/",
        "client": "https://clientbp.freefireind.in/",
        "fallback_client": "https://client.ind.freefiremobile.com/",
    },
    "AMERICA": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ggpolarbear.com/",
        "client": "https://client.us.freefiremobile.com/",
        "fallback_client": "https://clientbp.ppmainecoonghj.com/",
    },
    "OTHERS": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ggpolarbear.com/",
        "client": "https://clientbp.ppmainecoonghj.com/",
        "fallback_client": "https://clientbp.ggpolarbear.com/",
    },
}
_AMERICA_REGIONS = {"AMERICA", "US", "USA", "NA", "BR", "SAC", "CA", "MX", "LATAM", "AMER"}


def _region_group(region) -> str:
    r = str(region or "").upper()
    if r in ("IND", "IN"):
        return "IND"
    if r in _AMERICA_REGIONS or r == "AMERICA":
        return "AMERICA"
    return "OTHERS"


def region_urls(region) -> dict:
    return REGION_URLS.get(_region_group(region)) or REGION_URLS["OTHERS"]


def region_server(region) -> str:
    return str(region_urls(region).get("server") or "https://loginbp.ppmainecoonghj.com").rstrip("/")


def region_client(region) -> str:
    return str(region_urls(region).get("client") or "https://clientbp.ppmainecoonghj.com").rstrip("/")


def _get_region_url(region):
    r = str(region or '').upper()
    g = _region_group(r)
    entry = REGION_URLS.get(g) or {}
    if str(entry.get('client') or '').strip():
        return str(entry.get('client')).strip().rstrip('/')
    return REGION_URL_MAP.get(r, _REGION_DEFAULT_URL)

def _normalize_server_url(url, region=''):
    r = str(region or '').upper()
    g = _region_group(r)
    if g == 'IND':
        return region_client('IND')
    if g == 'AMERICA':
        return region_client('AMERICA')
    return region_client('OTHERS')

def _create_clan_payload(clan_id, key_idx: Optional[int]=None):
    try:
        cid = int(str(clan_id).strip())
        raw = encode_varint(8) + encode_varint(cid)
        idx = _ACTIVE_BODY_KEY_IDX if key_idx is None else (int(key_idx) % len(BODY_KEYS))
        k, iv = BODY_KEYS[idx]
        return AES.new(k, AES.MODE_CBC, iv).encrypt(pad(raw, AES.block_size))
    except Exception:
        return None

async def join_clan(jwt_token, clan_id, region_hint=None, server_url=None, http_client=None):
    global _ACTIVE_BODY_KEY_IDX, AES_KEY, AES_IV
    try:
        cid_s = str(clan_id or '').strip()
        if not cid_s.isdigit():
            return (False, 'invalid clan_id')
        region = _canonical_login_region(str(region_hint or '').strip() or _get_region_from_jwt(jwt_token))
        base_url = _normalize_server_url(server_url or _get_region_url(region), region)
        host = base_url.replace('https://', '').replace('http://', '').split('/')[0]
        cip = _login_client_ip(region)
        order = [_ACTIVE_BODY_KEY_IDX] + [i for i in range(len(BODY_KEYS)) if i != _ACTIVE_BODY_KEY_IDX]
        r = None
        last_err = ''
        for kidx in order:
            payload = _create_clan_payload(cid_s, key_idx=kidx)
            if not payload:
                return (False, 'payload build failed')
            hdrs = {
                'Authorization': f'Bearer {jwt_token}',
                'X-Unity-Version': '2018.4.12f1',
                'X-GA': 'v1 1',
                'X-GA-SV': str(int(time.time())),
                'ReleaseVersion': 'OB56',
                'Content-Type': 'application/octet-stream',
                'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                'Host': host,
                'Connection': 'Keep-Alive',
                'Accept-Encoding': 'gzip',
                'X-Forwarded-For': cip,
                'X-Real-IP': cip,
            }
            r = await (http_client or client).post(base_url.rstrip('/') + '/RequestJoinClan', headers=hdrs, content=payload, timeout=15.0)
            if r.status_code != 500:
                if kidx != _ACTIVE_BODY_KEY_IDX:
                    _ACTIVE_BODY_KEY_IDX = kidx
                    AES_KEY, AES_IV = BODY_KEYS[kidx]
                    print_info(f'[CLAN] Rotated active body AES key -> #{kidx}')
                break
            last_err = (r.text or '').strip()[:120]
        if r is None:
            return (False, last_err or 'no response')
        body_txt = (r.text or '').strip()[:140]
        print_info(f'[CLAN] Join status: {r.status_code} | Clan: {cid_s} | Region: {region} | Host: {base_url}')
        if r.status_code == 200:
            print_success(f'[CLAN] Join request sent for clan {cid_s}')
            return (True, '')
        low = body_txt.upper()
        if any(k in low for k in ('ALREADY_IN', 'IN_CLAN', 'ALREADY_APPLIED', 'APPLY_EXIST', 'REPEAT')):
            print_info(f'[CLAN] Account already in/applied to clan {cid_s}: {body_txt}')
            return (True, body_txt)
        return (False, f'HTTP {r.status_code}: {body_txt}')
    except Exception as e:
        print_error(f'[CLAN] Join error: {e}')
        return (False, str(e))

def _guild_join_sync_worker(ad, clan_id, barrier):
    global _ACTIVE_BODY_KEY_IDX, AES_KEY, AES_IV
    released = False
    try:
        token = ad.get('token') or ad.get('jwt_token') or ''
        if not token:
            raise ValueError('missing jwt token')
        cid_s = str(clan_id or '').strip()
        region = _canonical_login_region(ad.get('region') or _get_region_from_jwt(token))
        base_url = _normalize_server_url(ad.get('server_url') or _get_region_url(region), region)
        host = base_url.replace('https://', '').replace('http://', '').split('/')[0]
        cip = _login_client_ip(region)
        order = [_ACTIVE_BODY_KEY_IDX] + [i for i in range(len(BODY_KEYS)) if i != _ACTIVE_BODY_KEY_IDX]
        payload0 = _create_clan_payload(cid_s, key_idx=order[0])
        if not payload0:
            raise ValueError('payload build failed')
        hdrs = {
            'Authorization': f'Bearer {token}',
            'X-Unity-Version': '2018.4.12f1',
            'X-GA': 'v1 1',
            'X-GA-SV': str(int(time.time())),
            'ReleaseVersion': 'OB56',
            'Content-Type': 'application/octet-stream',
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Host': host,
            'Connection': 'Keep-Alive',
            'Accept-Encoding': 'gzip',
            'X-Forwarded-For': cip,
            'X-Real-IP': cip,
        }
        with requests.Session() as sess:
            sess.verify = False
            req = requests.Request('POST', base_url.rstrip('/') + '/RequestJoinClan', headers=hdrs, data=payload0)
            prep = sess.prepare_request(req)
            if barrier is not None:
                try:
                    barrier.wait(timeout=20)
                except Exception:
                    pass
            released = True
            resp = sess.send(prep, timeout=15, verify=False)
            if resp.status_code == 500 and len(order) > 1:
                for kidx in order[1:]:
                    pl_alt = _create_clan_payload(cid_s, key_idx=kidx)
                    if not pl_alt:
                        continue
                    hdrs['X-GA-SV'] = str(int(time.time()))
                    resp = sess.post(base_url.rstrip('/') + '/RequestJoinClan', headers=hdrs, data=pl_alt, timeout=15, verify=False)
                    if resp.status_code != 500:
                        _ACTIVE_BODY_KEY_IDX = kidx
                        AES_KEY, AES_IV = BODY_KEYS[kidx]
                        break
            txt = (resp.text or '').strip()[:140]
            if resp.status_code == 200 or any(k in txt.upper() for k in ('ALREADY_IN', 'IN_CLAN', 'ALREADY_APPLIED', 'APPLY_EXIST', 'REPEAT')):
                return (True, '')
            return (False, f'HTTP {resp.status_code}: {txt}')
    except Exception as e:
        if not released and barrier is not None:
            try:
                barrier.abort()
            except Exception:
                pass
        return (False, str(e) or 'guild join error')

async def join_clan_batch(accounts_data: List[dict], clan_id: str) -> Dict[str, Any]:
    """Synchronized barrier-based guild join for a squad (ported from app_4.py)."""
    cid_s = str(clan_id or '').strip()
    ready = [ad for ad in (accounts_data or []) if isinstance(ad, dict) and (ad.get('token') or ad.get('jwt_token'))]
    stats = {'ok': 0, 'fail': max(0, len(accounts_data or []) - len(ready)), 'results': []}
    if not cid_s.isdigit() or not ready:
        return stats
    print_info(f'[CLAN] Synchronized guild join -> {len(ready)} bot(s) for clan {cid_s}')
    barrier = threading.Barrier(len(ready)) if len(ready) > 1 else None
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=len(ready), thread_name_prefix='guild-join') as pool:
        futs = [loop.run_in_executor(pool, _guild_join_sync_worker, ad, cid_s, barrier) for ad in ready]
        results = await asyncio.gather(*futs, return_exceptions=True)
    joined_keys = []
    for ad, res in zip(ready, results):
        auid = str(ad.get('auth_uid') or ad.get('uid') or ad.get('account_id') or '')
        nick = str(ad.get('nickname') or ad.get('name') or auid)
        if isinstance(res, BaseException):
            ok, err = False, str(res)
        else:
            ok, err = res
        if ok:
            stats['ok'] += 1
            if auid:
                joined_keys.append(f'{auid}:{cid_s}')
            print_success(f'[CLAN] {nick} ({auid}) -> joined/requested clan {cid_s}')
        else:
            stats['fail'] += 1
            print_warning(f'[CLAN] {nick} ({auid}) -> join failed: {err}')
        stats['results'].append({'uid': auid, 'nickname': nick, 'ok': ok, 'error': err})
    if joined_keys:
        with _clan_file_lock:
            _done = set()
            if os.path.exists(CLAN_STATE_FILE):
                try:
                    with open(CLAN_STATE_FILE, 'r', encoding='utf-8') as _cf:
                        _done = set(json.load(_cf))
                except Exception:
                    _done = set()
            _done.update(joined_keys)
            try:
                with open(CLAN_STATE_FILE, 'w', encoding='utf-8') as _cf:
                    json.dump(sorted(_done), _cf)
            except Exception:
                pass
    return stats

async def _process_social_packet(raw_bytes, account_data, tag='MAIN'):
    try:
        hex_data = raw_bytes.hex()
        candidates = []
        if len(raw_bytes) >= 6:
            plen = raw_bytes[4]
            if 0 < plen <= len(raw_bytes) - 5:
                try:
                    inner = bytes(raw_bytes[5:5 + plen])
                    d0 = decode_protobuf_dict_safe(inner) or _wrap_manual(inner)
                    if d0:
                        candidates.append((5, d0))
                except Exception:
                    pass
        for off in [5, 6, 10, 8, 12, 4, 0]:
            if off >= len(hex_data):
                continue
            try:
                inner = bytes.fromhex(hex_data[off:])
            except Exception:
                continue
            decoded = decode_protobuf_dict_safe(inner) or _wrap_manual(inner)
            if decoded:
                candidates.append((off, decoded))
        if not candidates:
            return
        candidates.sort(key=lambda x: len(x[1]) if isinstance(x[1], dict) else 0, reverse=True)
        best_off, decoded = candidates[0]

        def _v(c, k):
            if not isinstance(c, dict):
                return None
            v = c.get(k) if k in c else c.get(str(k))
            if isinstance(v, dict) and 'data' in v:
                return v['data']
            return v
        f5w = decoded.get('5') or decoded.get(5) if isinstance(decoded, dict) else None
        f5 = f5w['data'] if isinstance(f5w, dict) and 'data' in f5w else f5w
        target = None
        if isinstance(f5, dict):
            for fk in [1, 2, 3, 4, 6]:
                c = _v(f5, fk)
                if c and str(c).isdigit() and (6 <= len(str(c)) <= 15):
                    target = str(c)
                    break
        if not target:
            return
        own = str(account_data.get('account_id', '')) if account_data else ''
        if own and target == own:
            return
        if not _accept_friend_request or not account_data:
            return
        jwt = account_data.get('token')
        srv = account_data.get('server_url')
        rel = account_data.get('release_version')
        own_id = account_data.get('account_id')
        if not (jwt and srv and rel and own_id):
            return
        url = f"{srv.rstrip('/')}/ConfirmFriendRequest"
        fields = {'1': int(target), '2': int(own_id)}
        try:
            payload = bytes.fromhex(encrypt_api(create_proto(fields).hex()))
            hdrs = {'authorization': f'Bearer {jwt}', 'host': srv.replace('https://', '').replace('http://', '').split('/')[0], 'x-ga': 'v1 1', 'content-type': 'application/x-www-form-urlencoded', 'accept-encoding': 'deflate, gzip', 'releaseversion': f'{rel}', 'user-agent': 'UnityPlayer/2022.3.47f1', 'accept': '*/*', 'x-unity-version': '2022.3.47f1'}
            r = await client.post(url, headers=hdrs, content=payload, timeout=8.0)
            if r.status_code == 200 and len(r.content) > 0:
                print_success(f'[FRIEND-{tag}]  {target}')
        except Exception:
            pass
    except Exception:
        pass

def _wrap_manual(inner):
    try:
        alt = _decode_proto_manual(inner)
        if alt and len(alt) > 0:
            return {str(k): {'data': v} for k, v in alt.items()}
    except Exception:
        pass
    return None

def _raw_fields_multi(data: bytes) -> dict:
    out = {}
    offset = 0
    data_len = len(data)
    while offset < data_len:
        header = 0
        shift = 0
        while offset < data_len:
            b = data[offset]
            offset += 1
            header |= (b & 127) << shift
            if not b & 128:
                break
            shift += 7
            if shift > 28:
                break
        if header == 0:
            break
        fn = header >> 3
        wt = header & 7
        if wt == 0:
            v = 0
            shift = 0
            while offset < data_len:
                b = data[offset]
                offset += 1
                v |= (b & 127) << shift
                if not b & 128:
                    break
                shift += 7
        elif wt == 2:
            ln = 0
            shift = 0
            while offset < data_len:
                b = data[offset]
                offset += 1
                ln |= (b & 127) << shift
                if not b & 128:
                    break
                shift += 7
            if ln > data_len - offset:
                break
            v = bytes(data[offset:offset + ln])
            offset += ln
        elif wt == 5:
            v = bytes(data[offset:offset + 4])
            offset += 4
        elif wt == 1:
            v = bytes(data[offset:offset + 8])
            offset += 8
        else:
            break
        out.setdefault(fn, []).append(v)
    return out

def _parse_team_roster(inner: bytes):
    team_code = None
    uids = set()
    try:
        top = _raw_fields_multi(inner)
        subcmd = top.get(4, [None])[0]
        team_objs = []
        for f5 in top.get(5, []):
            if not isinstance(f5, (bytes, bytearray)):
                continue
            mf = _raw_fields_multi(bytes(f5))
            team_objs.append(mf)
            for f1 in mf.get(1, []):
                if isinstance(f1, (bytes, bytearray)):
                    sub_f1 = _raw_fields_multi(bytes(f1))
                    if subcmd == 12:
                        for v in sub_f1.get(1, []):
                            if isinstance(v, int) and v > 100000:
                                uids.add(str(v))
                    else:
                        team_objs.append(sub_f1)
        for obj in team_objs:
            for code_b in obj.get(11, []):
                if isinstance(code_b, (bytes, bytearray)):
                    s = bytes(code_b).decode('utf-8', 'ignore').strip()
                    if s.isdigit() and len(s) == 7:
                        team_code = s
            for m in obj.get(6, []):
                if isinstance(m, (bytes, bytearray)):
                    mm = _raw_fields_multi(bytes(m))
                    for v in mm.get(1, []):
                        if isinstance(v, int) and v > 100000:
                            uids.add(str(v))
                            break
    except Exception:
        pass
    return (team_code, uids)

async def _handle_team_invite(hex_data, pl, uid_str, current_account_data, current_key, current_iv, writer, ts=None):
    ts = ts or _team_state
    try:
        if DEBUG_TEAM_PACKETS:
            print_info(f'[TEAM-IN {uid_str}] len={pl} hex={hex_data[:80]}')
        try:
            for _roff in (10, 8, 6):
                if len(hex_data) <= _roff + 8:
                    continue
                try:
                    _tc, _uids = _parse_team_roster(bytes.fromhex(hex_data[_roff:]))
                except Exception:
                    continue
                if _tc:
                    async with ts['lock']:
                        if not ts.get('team_code'):
                            ts['team_code'] = _tc
                for _u in _uids:
                    await _team_member_join(_u, ts=ts, confirmed=True)
                if _tc or _uids:
                    break
        except Exception:
            pass
        candidates = []
        for off in [10, 8, 6, 12, 14, 4, 16, 0, 20, 2]:
            if off >= len(hex_data) or len(hex_data) - off < 4:
                continue
            try:
                inner = bytes.fromhex(hex_data[off:])
            except Exception:
                continue
            alt = _decode_proto_manual(inner)
            if alt and len(alt) >= 2:
                candidates.append((off, 'manual', {str(k): {'data': v} for k, v in alt.items()}))
                break
            dec = decode_protobuf_dict_safe(inner)
            if dec and isinstance(dec, dict) and (len(dec) > 0):
                candidates.append((off, 'parser', dec))
                if len(dec) >= 2:
                    break
        if not candidates:
            return False
        candidates.sort(key=lambda x: len(x[2]) if isinstance(x[2], dict) else 0, reverse=True)
        best_off, decoder, dec = candidates[0]
        if DEBUG_TEAM_PACKETS:
            print_info(f'[TEAM-IN {uid_str}] decoded@{best_off}/{decoder} fields={list(dec.keys())[:20]}')

        def _unwrap(d, keys):
            if not isinstance(d, dict):
                return None
            for k in keys:
                v = d.get(k) if k in d else d.get(str(k))
                if isinstance(v, dict) and 'data' in v:
                    return v['data']
                if isinstance(v, dict):
                    return v
            return None
        target_dict = None
        for kp in [['5'], ['4'], ['6'], ['2'], ['1']]:
            u = _unwrap(dec, kp)
            if isinstance(u, dict) and len(u) >= 3:
                target_dict = u
                if DEBUG_TEAM_PACKETS:
                    print_info(f'[TEAM-IN {uid_str}] nested@{kp[0]}')
                break
        if target_dict is None:
            target_dict = dec

        def _g(d, k):
            if not isinstance(d, dict):
                return None
            v = d.get(k) if k in d else d.get(str(k))
            if isinstance(v, dict) and 'data' in v:
                return v['data']
            if isinstance(v, dict):
                for kk in ['1', '2', '3', '4', '5', '6', '7', '8']:
                    vv = v.get(kk) if kk in v else v.get(int(kk))
                    if isinstance(vv, dict) and 'data' in vv:
                        return vv['data']
            return v
        async with ts['members_lock']:
            confirmed_in_team = uid_str in ts.get('confirmed_members', set())

        def _is_valid_group_id(val):
            if not isinstance(val, str):
                return False
            s = val.strip()
            if not 16 <= len(s) <= 48:
                return False
            if s.startswith(('a_', 'http', 'OB', 'IDC', 'com.')):
                return False
            return True
        group_id = None
        for k in list(target_dict.keys()):
            c = _g(target_dict, k)
            if _is_valid_group_id(c):
                group_id = c
                if DEBUG_TEAM_PACKETS or not confirmed_in_team:
                    print_success(f'[TEAM-IN {uid_str}]  group_id@f{k}: {c[:24]}...')
                break
        if not group_id:
            for k in list(dec.keys()):
                c = _g(dec, k)
                if _is_valid_group_id(c):
                    group_id = c
                    if DEBUG_TEAM_PACKETS or not confirmed_in_team:
                        print_success(f'[TEAM-IN {uid_str}]  group_id@root.f{k}: {c[:24]}...')
                    break
        all_f = list(target_dict.keys()) + list(dec.keys())
        tc = None
        for k in all_f:
            c = _g(target_dict, k) or _g(dec, k)
            if c and str(c).isdigit() and (len(str(c)) == 7):
                tc = str(c)
                break
        if tc:
            async with ts['lock']:
                prev_tc = ts.get('team_code')
                ts['team_code'] = tc
            if prev_tc != tc or DEBUG_TEAM_PACKETS:
                print_success(f'[TEAM-IN {uid_str}]  Team Code: {tc}')
        own_acc = str(current_account_data.get('account_id')) if current_account_data else None
        async with ts['lock']:
            known_peers = set(ts.get('peers', {}).keys()) | set(ts.get('known_uids', set()))
            ldr_uid = ts.get('leader_uid')
        inviter = None
        candidates_uid = []
        for k in all_f:
            c = _g(target_dict, k) or _g(dec, k)
            cs = str(c) if c is not None else ''
            if cs.isdigit() and 8 <= len(cs) <= 15 and (cs != uid_str) and (cs != own_acc) and (cs != tc):
                candidates_uid.append(cs)
        if ldr_uid and ldr_uid in candidates_uid:
            inviter = ldr_uid
        else:
            for cs in candidates_uid:
                if cs in known_peers:
                    inviter = cs
                    break
        if not inviter and ldr_uid and (ldr_uid != uid_str):
            inviter = ldr_uid
        elif not inviter and candidates_uid:
            inviter = candidates_uid[0]
        is_member = ldr_uid != uid_str
        if inviter and group_id and is_member:
            if confirmed_in_team:
                return True
            cur_ep = int(ts.get('epoch', 0))
            last_map = ts.setdefault('last_accept', {})
            prev_ts = last_map.get((uid_str, cur_ep, group_id), 0.0)
            if time.time() - prev_ts < 2.5:
                return True
            last_map[uid_str, cur_ep, group_id] = time.time()
            print_success(f'[TEAM-IN {uid_str}]  ACCEPT: inviter={inviter} group={group_id[:16]}...')
            accepted = False
            _reg = str(current_account_data.get('region', 'BD')) if isinstance(current_account_data, dict) else 'BD'
            _gv = str(current_account_data.get('client_version', '1.135.3')) if isinstance(current_account_data, dict) else '1.135.3'
            for attempt in range(3):
                try:
                    acc = accept_team_invite(int(inviter), group_id, current_key, current_iv, region=_reg, game_version=_gv)
                    if writer and (not writer.is_closing()):
                        writer.write(acc)
                        await writer.drain()
                        try:
                            own_id = current_account_data.get('account_id', uid_str) if isinstance(current_account_data, dict) else uid_str
                            rdy = ready_for_game(int(own_id), current_key, current_iv, region=_reg)
                            writer.write(rdy)
                            await writer.drain()
                        except Exception:
                            pass
                        print_success(f'[SQUAD] {uid_str} accepted invite')
                        accepted = True
                        break
                except Exception as e:
                    print_warning(f'[SQUAD] {uid_str} accept err #{attempt + 1}: {e}')
                await asyncio.sleep(0.1)
            if accepted:
                await _team_member_join(uid_str, ts=ts, confirmed=False)
            return True
        return False
    except Exception as e:
        print_warning(f'[TEAM-IN {uid_str}] error: {e}')
        return False

async def _close_writer_fast(writer):
    if not writer:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.35)
    except Exception:
        pass

async def functional_battle_royale(addrs, starter_packet, account_region, client_version, key, iv, account_id='', account_data=None, account_level=2, max_reconnects=10, group_id=None):
    ts = _get_team_state(group_id)
    reconnects = 0
    if not addrs or ':' not in str(addrs):
        addrs = '202.81.106.94:39699'
    ip, port = addrs.split(':')
    play_matches: List[asyncio.Task] = []
    no_response_count = 0
    search_attempts = 0
    last_start_time = 0.0
    uid_str = str(account_id)
    current_level = int(account_level or 2)
    consecutive_parse_failures = 0
    current_token = starter_packet
    current_key = key
    current_iv = iv
    current_account_data = account_data
    reconnect_count_total = 0
    region_index = 0
    current_search_region = _canonical_login_region(account_region)
    _writer_ref = {'w': None}
    _team_active = {'flag': True}
    _search_started_at = {'t': None}
    session_loaded_at = time.time()
    instant_drops = 0
    conn_opened_at = 0.0
    _tcp_pkt_cache = None
    _tcp_pkt_bytes = bytes.fromhex(current_token) if current_token else b''
    _last_pm_refresh = {'t': 0.0}

    async def trigger_post_match_refresh():
        try:
            now_r = time.time()
            if now_r - _last_pm_refresh['t'] < 15.0:
                return
            _last_pm_refresh['t'] = now_r
            await asyncio.sleep(4.0)
            cd = bot_state.account_credentials.get(uid_str)
            if cd:
                await refresh_account_profile(cd)
            cb = getattr(bot_state, 'on_match_complete_cb', None)
            if cb:
                try:
                    await cb(uid_str)
                except Exception:
                    pass
        except Exception:
            pass

    async def _team_coordinator(my_epoch: int):
        try:
            wait_log_at = time.time()
            try:
                _own_id = int((current_account_data or {}).get('account_id') or uid_str or 0)
            except Exception:
                _own_id = 0
            _member_beat = {'t': 0.0}
            while _team_active['flag']:
                if bot_state.is_paused(uid_str) or ts.get('epoch') != my_epoch:
                    return
                async with ts['lock']:
                    n = len(ts['peers'])
                    is_leader = ts['leader_uid'] == uid_str
                needed = _ts_team_size(ts)
                if not is_leader and _own_id > 0 and time.time() - _member_beat['t'] >= 2.0:
                    _member_beat['t'] = time.time()
                    try:
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            _writer_ref['w'].write(team_fresh(_own_id, current_key, current_iv, region=account_region))
                            await _writer_ref['w'].drain()
                    except Exception:
                        pass
                if is_leader and n >= needed:
                    await asyncio.sleep(0.1)
                    async with ts['lock']:
                        n = len(ts['peers'])
                        is_leader = ts['leader_uid'] == uid_str
                    if is_leader and n >= needed:
                        break
                elif is_leader and time.time() - wait_log_at >= 15.0:
                    print_info(f'[SQUAD] Waiting for full squad ({n}/{needed} online) before creating team...')
                    wait_log_at = time.time()
                await asyncio.sleep(0.05 if is_leader else 0.1)
            if not _team_active['flag'] or ts.get('epoch') != my_epoch:
                return
            hold_logged = False
            while MAX_CONCURRENT_MATCHES > 0 and _team_active['flag'] and (ts.get('epoch') == my_epoch):
                if bot_state.is_paused(uid_str):
                    return
                async with ts['lock']:
                    is_leader = ts['leader_uid'] == uid_str
                if not is_leader:
                    await asyncio.sleep(1.5)
                    continue
                _am = await _get_match_count(uid_str)
                if _am < MAX_CONCURRENT_MATCHES:
                    sync_wait_end = time.time() + 4.0
                    while _team_active['flag'] and ts.get('epoch') == my_epoch and (time.time() < sync_wait_end):
                        async with ts['lock']:
                            peer_ids = [p for p in ts['peers'].keys() if p != uid_str]
                        if not peer_ids:
                            break
                        all_peers_ready = True
                        for _p in peer_ids:
                            if await _get_match_count(_p) >= MAX_CONCURRENT_MATCHES:
                                all_peers_ready = False
                                break
                        if all_peers_ready:
                            break
                        await asyncio.sleep(0.4)
                    break
                if not hold_logged:
                    print_info(f'[SQUAD] {uid_str} holding at {_am}/{MAX_CONCURRENT_MATCHES} live matches')
                    hold_logged = True
                await asyncio.sleep(2.0)
            if not _team_active['flag'] or ts.get('epoch') != my_epoch:
                return
            async with ts['lock']:
                n = len(ts['peers'])
                if ts['leader_uid'] != uid_str or n < _ts_team_size(ts):
                    return
            await asyncio.sleep(TEAM_READY_DELAY)
            print_info(f'[SQUAD] Forming team ({n}/{_ts_team_size(ts)} online) · Leader: {uid_str}')
            async with ts['lock']:
                ts['team_code'] = None
                ts['pk_code'] = None
                ts['searching'] = False
                ts['search_started_at'] = None
                ts['last_accept'] = {}
            own_id_num = None
            if current_account_data:
                own_id_num = current_account_data.get('account_id')
            if not own_id_num:
                try:
                    own_id_num = int(uid_str)
                except Exception:
                    own_id_num = 0
            try:
                pkt = create_team(current_key, current_iv, region=account_region, game_version=client_version)
                if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                    _writer_ref['w'].write(pkt)
                    await _writer_ref['w'].drain()
                    await _team_member_reset(keep_leader=False, ts=ts)
                    await _team_member_join(uid_str, ts=ts, confirmed=True)
            except Exception as e:
                print_error(f'[SQUAD] create_team error: {e}')
            _cw_deadline = time.time() + 1.0
            await asyncio.sleep(0.15)
            while time.time() < _cw_deadline:
                if not _team_active['flag'] or ts.get('epoch') != my_epoch:
                    break
                async with ts['lock']:
                    if ts.get('team_code'):
                        break
                await asyncio.sleep(0.05)
            heartbeat_stop = asyncio.Event()
            ready_ev = asyncio.Event()
            ts['ready_event'] = ready_ev

            async def heartbeat_loop():
                while not heartbeat_stop.is_set():
                    try:
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            pkt = team_fresh(int(own_id_num), current_key, current_iv, region=account_region)
                            _writer_ref['w'].write(pkt)
                            await _writer_ref['w'].drain()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(heartbeat_stop.wait(), timeout=TEAM_HEARTBEAT_INTERVAL)
                    except asyncio.TimeoutError:
                        pass
            hb_task = asyncio.create_task(heartbeat_loop())
            invite_start = time.time()
            cycle = 0
            while time.time() - invite_start < TEAM_INVITE_MAX_TIME:
                if not _team_active['flag'] or ts.get('epoch') != my_epoch or bot_state.is_paused(uid_str):
                    break
                cnt = await _team_member_count(ts=ts)
                if cnt >= _ts_team_size(ts):
                    ts['failed_windows'] = 0
                    print_success(f'[SQUAD] Full team ({cnt}/{_ts_team_size(ts)}) ready!')
                    break
                async with ts['lock']:
                    live_peers = dict(ts['peers'])
                invite_targets = []
                for peer_uid, info in live_peers.items():
                    if peer_uid == uid_str:
                        continue
                    pa = None
                    try:
                        pa = info['data'].get('account_id')
                    except Exception:
                        pass
                    invite_targets.append(int(pa or peer_uid))
                if USER_GAME_UID:
                    invite_targets.append(int(USER_GAME_UID))
                cycle += 1
                if cnt <= 1 and not ts.get('team_code') and cycle % 10 == 0:
                    try:
                        _rcp = create_team(current_key, current_iv, region=account_region, game_version=client_version)
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            _writer_ref['w'].write(_rcp)
                            await _writer_ref['w'].drain()
                            if cycle == 10:
                                print_info('[SQUAD] No team ack yet - re-sending team create ...')
                    except Exception:
                        pass
                sent_any = False
                for tuid in invite_targets:
                    async with ts['members_lock']:
                        joined = str(tuid) in ts.get('confirmed_members', set()) or (str(tuid) in ts['members'] and cycle == 1)
                    if joined:
                        continue
                    try:
                        inv = invite_player_in_team(tuid, current_key, current_iv, region=account_region)
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            _writer_ref['w'].write(inv)
                            await _writer_ref['w'].drain()
                            sent_any = True
                    except Exception as e:
                        if DEBUG_TEAM_PACKETS:
                            print_warning(f'[SQUAD] invite err: {e}')
                    await asyncio.sleep(0.02)
                if sent_any and (cycle == 1 or cycle % 4 == 0):
                    print_info(f'[SQUAD] Sent invites -> {cnt}/{TEAM_SIZE} joined (cycle #{cycle})')
                try:
                    await asyncio.wait_for(ready_ev.wait(), timeout=TEAM_INVITE_CYCLE_WAIT)
                except asyncio.TimeoutError:
                    pass
                if heartbeat_stop.is_set():
                    break
            final_cnt = await _team_member_count(ts=ts)
            heartbeat_stop.set()
            try:
                hb_task.cancel()
                await asyncio.gather(hb_task, return_exceptions=True)
            except Exception:
                pass
            if final_cnt < _ts_team_size(ts):
                if _team_active['flag'] and ts.get('epoch') == my_epoch:
                    try:
                        ts['failed_windows'] = int(ts.get('failed_windows', 0)) + 1
                    except Exception:
                        ts['failed_windows'] = 1
                    _peers = [p for p in list(ts.get('peers', {}).keys()) if p != uid_str]
                    if ts['failed_windows'] >= 2 and _peers:
                        _next = _peers[int(ts['failed_windows']) % len(_peers)]
                        ts['fixed_leader'] = _next
                        await _trigger_squad_restart(ts, f'Incomplete squad ({final_cnt}/{_ts_team_size(ts)}) -> rotating leader to {_next}')
                    else:
                        await _trigger_squad_restart(ts, f'Incomplete squad ({final_cnt}/{_ts_team_size(ts)}) -> auto-rebuilding team')
                return
            await asyncio.sleep(TEAM_FINAL_WAIT)
            search_logged = False
            incomplete_since = None
            last_start_sent_at = 0.0
            while _team_active['flag'] and ts.get('epoch') == my_epoch:
                try:
                    if bot_state.is_paused(uid_str):
                        break
                    if MAX_CONCURRENT_MATCHES > 0 and (await _get_match_count(uid_str) >= MAX_CONCURRENT_MATCHES or (MAX_TOTAL_MATCHES > 0 and await _get_total_match_count() >= MAX_TOTAL_MATCHES)):
                        _search_started_at['t'] = None
                        search_logged = False
                        last_start_sent_at = 0.0
                        await asyncio.sleep(1.0)
                        continue
                    async with ts['lock']:
                        if ts['leader_uid'] != uid_str:
                            break
                    _tcnt = await _team_member_count(ts=ts)
                    if _tcnt < _ts_team_size(ts):
                        if incomplete_since is None:
                            incomplete_since = time.time()
                        elif time.time() - incomplete_since >= 2.0:
                            await _trigger_squad_restart(ts, f'Member dropped ({_tcnt}/{_ts_team_size(ts)}) -> auto-rebuilding team')
                            break
                        await asyncio.sleep(0.5)
                        continue
                    incomplete_since = None
                    now_t = time.time()
                    if not ts.get('searching') or now_t - last_start_sent_at >= 12.0:
                        oid = current_account_data.get('account_id', own_id_num) if current_account_data else own_id_num
                        try:
                            rdy = ready_for_game(int(oid), current_key, current_iv, region=account_region)
                            if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                                _writer_ref['w'].write(rdy)
                                await _writer_ref['w'].drain()
                        except Exception as e:
                            if DEBUG_TEAM_PACKETS:
                                print_warning(f'[SQUAD] ready err: {e}')
                        await asyncio.sleep(0.15)
                        if (ts.get('epoch') != my_epoch or not _team_active['flag']
                                or ts.get('leader_uid') != uid_str
                                or await _team_member_count(ts=ts) < _ts_team_size(ts)):
                            continue
                        sm = start_match_team(int(oid), current_key, current_iv, region=account_region)
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            _writer_ref['w'].write(sm)
                            await _writer_ref['w'].drain()
                            last_start_sent_at = time.time()
                            now_s = asyncio.get_running_loop().time()
                            if _search_started_at['t'] is None:
                                _search_started_at['t'] = now_s
                            async with ts['lock']:
                                ts['searching'] = True
                                if ts.get('search_started_at') is None:
                                    ts['search_started_at'] = now_s
                            if not search_logged:
                                print_info(f'[SEARCH] Searching BR Ranked match ({current_search_region}, {_ts_team_size(ts)}/{_ts_team_size(ts)} squad, {int(MATCH_SEARCH_TIMEOUT)}s timeout)...')
                                search_logged = True
                            try:
                                for _puid in list(ts['peers'].keys()):
                                    _pam = await _get_match_count(_puid)
                                    if MAX_CONCURRENT_MATCHES <= 0 or _pam < MAX_CONCURRENT_MATCHES:
                                        bot_state.update_status(_puid, 'SEARCHING', _pam)
                            except Exception:
                                pass
                except Exception as e:
                    if DEBUG_TEAM_PACKETS:
                        print_warning(f'[SQUAD] start err: {e}')
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print_error(f'[SQUAD] coordinator error: {e}')

    async def _member_match_trigger(my_epoch: int):
        try:
            await asyncio.sleep(TEAM_READY_DELAY + TEAM_MEMBER_START_DELAY)
            while _team_active['flag'] and ts.get('epoch') == my_epoch:
                async with ts['lock']:
                    is_ldr = ts['leader_uid'] == uid_str
                _am = await _get_match_count(uid_str)
                if not is_ldr and (MAX_CONCURRENT_MATCHES <= 0 or _am < MAX_CONCURRENT_MATCHES):
                    break
                await asyncio.sleep(0.2 if is_ldr else 0.3)
            if not _team_active['flag'] or ts.get('epoch') != my_epoch:
                return
            my_id = current_account_data.get('account_id', uid_str) if current_account_data else uid_str
            last_ready_sent_at = 0.0
            while _team_active['flag'] and ts.get('epoch') == my_epoch:
                try:
                    if bot_state.is_paused(uid_str):
                        break
                    async with ts['lock']:
                        if ts['leader_uid'] == uid_str:
                            await asyncio.sleep(0.5)
                            continue
                    if MAX_CONCURRENT_MATCHES > 0 and (await _get_match_count(uid_str) >= MAX_CONCURRENT_MATCHES or (MAX_TOTAL_MATCHES > 0 and await _get_total_match_count() >= MAX_TOTAL_MATCHES)):
                        _search_started_at['t'] = None
                        last_ready_sent_at = 0.0
                        await asyncio.sleep(0.5)
                        continue
                    if await _team_member_count(ts=ts) < _ts_team_size(ts):
                        last_ready_sent_at = 0.0
                        await asyncio.sleep(0.25)
                        continue
                    now_m = time.time()
                    if not ts.get('searching') and last_ready_sent_at == 0.0 or now_m - last_ready_sent_at >= 12.0:
                        if _writer_ref['w'] and (not _writer_ref['w'].is_closing()):
                            try:
                                rdy = ready_for_game(int(my_id), current_key, current_iv, region=account_region)
                                _writer_ref['w'].write(rdy)
                                await _writer_ref['w'].drain()
                                last_ready_sent_at = now_m
                                if ts.get('searching') and ts.get('search_started_at'):
                                    _search_started_at['t'] = ts.get('search_started_at')
                                try:
                                    bot_state.update_status(uid_str, 'SEARCHING', await _get_match_count(uid_str))
                                except Exception:
                                    pass
                            except Exception as e:
                                if DEBUG_TEAM_PACKETS:
                                    print_warning(f'[SQUAD] member ready err: {e}')
                except Exception:
                    pass
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
    try:
        while True:
            writer = None
            gateway_ping_task = None
            team_coord_task = None
            member_trigger_task = None
            try:
                if bot_state.is_paused(uid_str):
                    try:
                        bot_state.update_status(uid_str, 'PAUSED', await _get_match_count(uid_str))
                    except Exception:
                        pass
                    await asyncio.sleep(2.0)
                    continue
                if current_account_data:
                    fresh = None
                    lookup_uid = str(current_account_data.get('auth_uid') or current_account_data.get('uid') or '')
                    if lookup_uid:
                        fresh = cache_get(lookup_uid)
                    if not fresh and current_account_data.get('auth_token'):
                        fresh = cache_get(f"tok_{current_account_data['auth_token'][:20]}")
                    if not fresh and current_account_data.get('account_id'):
                        fresh = cache_get(str(current_account_data['account_id']))
                    if fresh:
                        if time.time() - session_loaded_at >= TOKEN_CACHE_TTL:
                            print_warning(f'[FUNC] Session age >{TOKEN_CACHE_TTL}s for {uid_str} -> forcing fresh MajorLogin')
                            try:
                                if current_account_data.get('auth_uid'):
                                    cache_invalidate(str(current_account_data['auth_uid']))
                                if current_account_data.get('auth_token'):
                                    cache_invalidate(f"tok_{current_account_data['auth_token'][:20]}")
                                if current_account_data.get('account_id'):
                                    cache_invalidate(str(current_account_data['account_id']))
                            except Exception:
                                pass
                            raise ConnectionError('Cache expired')
                        current_account_data = fresh
                        if fresh.get('functional_addrs') and ':' in str(fresh['functional_addrs']):
                            ip, port = str(fresh['functional_addrs']).split(':', 1)
                        current_key = fresh['aes_ak']
                        current_iv = fresh['iv_i']
                        _pkt_k = (str(fresh['account_id']), str(fresh['token']), int(fresh['server_time']), bytes(current_key), bytes(current_iv), str(fresh.get('region', account_region)))
                        if _tcp_pkt_cache and _tcp_pkt_cache[0] == _pkt_k:
                            current_token = _tcp_pkt_cache[1]
                            _tcp_pkt_bytes = _tcp_pkt_cache[2]
                        else:
                            current_token = await build_tcp_startup_packet(fresh['account_id'], fresh['token'], fresh['server_time'], current_key, current_iv, region=fresh.get('region', account_region), typ='OnLine')
                            _tcp_pkt_bytes = bytes.fromhex(current_token)
                            _tcp_pkt_cache = (_pkt_k, current_token, _tcp_pkt_bytes)
                        # blitz wire: the startup frame is STABLE across
                        # reconnects (working tool replays it verbatim —
                        # field 5 = session server_time, never re-stamped).
                        session_loaded_at = time.time()
                        try:
                            lv = int(fresh.get('level', current_level) or current_level)
                            if lv != current_level:
                                current_level = lv
                        except Exception:
                            pass
                    elif not current_token or (reconnect_count_total > 0 and time.time() - session_loaded_at >= TOKEN_CACHE_TTL):
                        print_warning(f'[FUNC] Cache miss/expired {uid_str} -> re-login')
                        try:
                            if current_account_data.get('auth_uid'):
                                cache_invalidate(str(current_account_data['auth_uid']))
                            if current_account_data.get('auth_token'):
                                cache_invalidate(f"tok_{current_account_data['auth_token'][:20]}")
                        except Exception:
                            pass
                        raise ConnectionError('Cache expired')
                try:
                    if uid_str in bot_state.accounts:
                        ll = int(bot_state.accounts[uid_str].get('level', current_level) or current_level)
                        if ll != current_level:
                            print_info(f'[LEVEL] {uid_str}: {current_level} -> {ll}')
                            current_level = ll
                except Exception:
                    pass
                rip = await resolve_host_cloudflare(ip, fallback_tcp=True)
                reader, writer = await asyncio.wait_for(asyncio.open_connection(rip, int(port), family=socket.AF_INET), timeout=8.0)
                conn_opened_at = time.time()
                _writer_ref['w'] = writer
                raw_sock = writer.get_extra_info('socket')
                if raw_sock:
                    optimize_tcp_socket(raw_sock)
                await asyncio.sleep(bypass_hello_delay())
                # blitz wire: startup frame is stable across reconnects —
                # never re-stamp (field 5 = session server_time).
                writer.write(_tcp_pkt_bytes or bytes.fromhex(current_token))
                await writer.drain()
                try:
                    ka = await send_keep_alive(account_region)
                    if ka and (not writer.is_closing()):
                        writer.write(ka)
                        await asyncio.wait_for(writer.drain(), timeout=3)
                except Exception:
                    pass

                async def func_gateway_keepalive():
                    ka_bytes = await send_keep_alive(account_region)
                    while True:
                        await asyncio.sleep(bypass_ka_jitter(3.0))
                        try:
                            if writer and (not writer.is_closing()):
                                writer.write(ka_bytes)
                                await writer.drain()
                        except Exception:
                            break
                gateway_ping_task = asyncio.create_task(func_gateway_keepalive())
                connection_start_time = asyncio.get_running_loop().time()
                last_watchdog_check = connection_start_time
                _search_started_at['t'] = None
                search_attempts = 0
                if account_region:
                    current_search_region = str(account_region).upper()
                elif reconnect_count_total > 0 and reconnect_count_total % REGION_ROTATE_EVERY_N == 0:
                    region_index = (region_index + 1) % len(REGION_ROTATION_LIST)
                    current_search_region = REGION_ROTATION_LIST[region_index]
                    print_warning(f'[REGION ROTATE] {uid_str} -> {current_search_region}')
                else:
                    current_search_region = REGION_ROTATION_LIST[region_index]
                async with ts['lock']:
                    my_epoch = int(ts.get('epoch', 0))
                    ts['peers'][uid_str] = {'writer': writer, 'data': current_account_data, 'key': current_key, 'iv': current_iv}
                    ts.setdefault('known_uids', set()).add(uid_str)
                    if len(ts['known_uids']) >= _ts_team_size(ts):
                        ts['fixed_leader'] = min(ts['known_uids'])
                        ts['leader_uid'] = ts['fixed_leader']
                    elif ts.get('fixed_leader'):
                        ts['leader_uid'] = ts['fixed_leader']
                    elif ts['leader_uid'] is None or uid_str < str(ts['leader_uid']):
                        ts['leader_uid'] = uid_str
                print_success(f'[ONLINE] {uid_str} connected (Lv.{current_level} · {current_search_region})')
                if TEAM_MODE:
                    team_coord_task = asyncio.create_task(_team_coordinator(my_epoch))
                    member_trigger_task = asyncio.create_task(_member_match_trigger(my_epoch))
                else:
                    await start_game_battle_royale(current_search_region, client_version, writer, current_key, current_iv)
                    _search_started_at['t'] = asyncio.get_running_loop().time()
                    print_info(f'[SEARCH] Solo BR Ranked searching ({current_search_region})...')
                recv_buf = bytearray()

                async def _read_next_frame():
                    while True:
                        if len(recv_buf) >= 5:
                            if recv_buf[1] == 0:
                                flen = int.from_bytes(recv_buf[2:5], 'big')
                                total_len = 5 + flen
                                if 0 < flen <= 65536:
                                    while len(recv_buf) < total_len:
                                        more = await asyncio.wait_for(reader.read(8192), timeout=2.0)
                                        if not more:
                                            raise ConnectionError('closed')
                                        recv_buf.extend(more)
                                    frame = bytes(recv_buf[:total_len])
                                    del recv_buf[:total_len]
                                    return frame
                            frame = bytes(recv_buf)
                            recv_buf.clear()
                            return frame
                        if recv_buf:
                            try:
                                more = await asyncio.wait_for(reader.read(8192), timeout=0.15)
                                if not more:
                                    raise ConnectionError('closed')
                                recv_buf.extend(more)
                                continue
                            except asyncio.TimeoutError:
                                frame = bytes(recv_buf)
                                recv_buf.clear()
                                return frame
                        chunk = await asyncio.wait_for(reader.read(8192), timeout=1.0)
                        if not chunk:
                            raise ConnectionError('closed')
                        recv_buf.extend(chunk)
                while True:
                    if TEAM_MODE and int(ts.get('epoch', 0)) != my_epoch:
                        raise ConnectionError('Squad cycle restart')
                    play_matches[:] = [m for m in play_matches if not m.done()]
                    active = await _get_match_count(uid_str)
                    if bot_state.is_paused(uid_str):
                        try:
                            bot_state.update_status(uid_str, 'PAUSED', active)
                        except Exception:
                            pass
                        await asyncio.sleep(1.0)
                        last_watchdog_check = asyncio.get_running_loop().time()
                        no_response_count = 0
                        continue
                    holding_max = MAX_CONCURRENT_MATCHES > 0 and active >= MAX_CONCURRENT_MATCHES
                    forming_team = TEAM_MODE and await _team_member_count(ts=ts) < _ts_team_size(ts)
                    if TEAM_MODE and (not forming_team) and ts.get('searching') and (_search_started_at['t'] is None):
                        _search_started_at['t'] = ts.get('search_started_at') or asyncio.get_running_loop().time()
                    if holding_max:
                        st_label = 'IN_MATCH'
                    elif _search_started_at['t'] is not None or (TEAM_MODE and ts.get('searching') and (not forming_team)):
                        st_label = 'SEARCHING'
                    elif active > 0:
                        st_label = 'IN_MATCH'
                    elif TEAM_MODE and forming_team:
                        st_label = 'IN_TEAM'
                    else:
                        st_label = 'ONLINE'
                    try:
                        bot_state.update_status(uid_str, st_label, active)
                    except Exception:
                        pass
                    now = asyncio.get_running_loop().time()
                    any_peer_holding = False
                    if MAX_CONCURRENT_MATCHES > 0 and TEAM_MODE and (forming_team or _search_started_at['t'] is None) and (not holding_max):
                        try:
                            async with ts['lock']:
                                _pids = list(ts['peers'].keys())
                            for _pid in _pids:
                                if await _get_match_count(_pid) >= MAX_CONCURRENT_MATCHES:
                                    any_peer_holding = True
                                    break
                        except Exception:
                            pass
                    waiting_peers = TEAM_MODE and len(ts['peers']) < _ts_team_size(ts)
                    if holding_max or any_peer_holding or waiting_peers:
                        connection_start_time = now
                        last_watchdog_check = now
                        no_response_count = 0
                    elif forming_team or _search_started_at['t'] is None:
                        no_response_count = 0
                        if now - connection_start_time >= MATCH_SEARCH_TIMEOUT + 30.0:
                            await _trigger_squad_restart(ts, f'Team wait >{int(MATCH_SEARCH_TIMEOUT + 30)}s -> restarting squad')
                            raise ConnectionError('Team wait restart')
                    elif now - last_watchdog_check >= MATCH_WATCHDOG_CHECK:
                        last_watchdog_check = now
                        search_attempts += 1
                        s_start = ts.get('search_started_at') if TEAM_MODE and ts.get('searching') else _search_started_at['t']
                        sd = now - s_start if s_start is not None else 0.0
                        is_leader_now = not TEAM_MODE or ts.get('leader_uid') == uid_str
                        if sd >= MATCH_SEARCH_TIMEOUT and is_leader_now:
                            print_info(f'[SEARCH] Still searching {int(sd)}s / {int(MATCH_SEARCH_TIMEOUT)}s...')
                        if is_leader_now and (sd >= MATCH_SEARCH_TIMEOUT or search_attempts >= MAX_SEARCH_ATTEMPTS) or (not is_leader_now and sd >= MATCH_SEARCH_TIMEOUT + 15.0):
                            async with ts['lock']:
                                ts['consecutive_search_timeouts'] = int(ts.get('consecutive_search_timeouts', 0)) + 1
                                c_timeouts = ts['consecutive_search_timeouts']
                            if c_timeouts >= 2:
                                print_warning(f'[SEARCH] {c_timeouts}x search timeouts -> refreshing login session for squad')
                                async with ts['lock']:
                                    ts['consecutive_search_timeouts'] = 0
                                    for _pinfo in ts['peers'].values():
                                        _pd = _pinfo.get('data') or {}
                                        for _ck in (_pd.get('auth_uid'), _pd.get('account_id')):
                                            if _ck:
                                                cache_invalidate(str(_ck))
                                if current_account_data:
                                    for _ck in (current_account_data.get('auth_uid'), current_account_data.get('account_id')):
                                        if _ck:
                                            cache_invalidate(str(_ck))
                                await _trigger_squad_restart(ts, f'No match in {int(MATCH_SEARCH_TIMEOUT)}s x{c_timeouts} -> refreshing session')
                                raise ConnectionError('Cache expired')
                            await _trigger_squad_restart(ts, f'No match in {int(MATCH_SEARCH_TIMEOUT)}s -> restarting search')
                            raise ConnectionError('Search timeout 90s - restart')
                    try:
                        data = await _read_next_frame()
                    except asyncio.TimeoutError:
                        if not holding_max and (not forming_team) and (_search_started_at['t'] is not None):
                            no_response_count += 1
                            if TEAM_MODE:
                                if no_response_count > max(30, int(TEAM_IDLE_ITERS_TEAM * 0.3)):
                                    raise ConnectionError('Team idle timeout')
                            elif no_response_count > 36:
                                raise ConnectionError('idle')
                        continue
                    if not data:
                        raise ConnectionError('closed')
                    hex_data = data.hex()
                    pl = len(data)
                    no_response_count = 0
                    if DEBUG_TEAM_PACKETS and (not hex_data.startswith('0300')) and (not hex_data.startswith('0600')):
                        print_info(f'[RAW-IN {uid_str}] len={pl} prefix={hex_data[:24]}')
                    if hex_data.startswith('0600') and pl > 20:
                        await _process_social_packet(data, current_account_data, tag='MAIN')
                        continue
                    if hex_data.startswith('05') and pl > 10:
                        await _handle_team_invite(hex_data, pl, uid_str, current_account_data, current_key, current_iv, writer, ts=ts)
                        continue
                    if hex_data.startswith('0300') and 10 < pl < 30:
                        continue
                    if hex_data.startswith('0300') and pl >= 150:
                        print_success(f'[MATCH FOUND] {uid_str} ({current_search_region}) -> connecting UDP...')
                        async with ts['lock']:
                            ts['searching'] = False
                            ts['search_started_at'] = None
                            ts['consecutive_search_timeouts'] = 0
                        _search_started_at['t'] = None
                        for tk in (team_coord_task, member_trigger_task):
                            if tk and (not tk.done()):
                                tk.cancel()
                        team_coord_task = None
                        member_trigger_task = None
                        _team_active['flag'] = False
                        try:
                            res = {}
                            try:
                                res = decode_protobuf_dict_safe(hex_data[10:])
                            except Exception:
                                res = {}
                            if not isinstance(res, dict) or ('5' not in res and '42' not in res):
                                for _moff in (10, 8, 6, 12, 4, 0):
                                    if _moff >= len(hex_data):
                                        continue
                                    try:
                                        _cand = decode_protobuf_dict_safe(hex_data[_moff:])
                                        if not (isinstance(_cand, dict) and ('5' in _cand or '42' in _cand)):
                                            _cand = _recursive_dict(Parser().parse(hex_data[_moff:]))
                                        if isinstance(_cand, dict) and ('5' in _cand or '42' in _cand):
                                            res = _cand
                                            break
                                    except Exception:
                                        pass
                            token = udp_key = match_code = server_ip_port = None
                            match_account_id = block_val = None
                            if '42' in res and 'data' in res['42']:
                                match_code = res['42']['data']
                            if '5' in res and 'data' in res['5']:
                                r5 = res['5']['data']
                                server_ip_port = r5.get('2', {}).get('data')
                                udp_key = r5.get('3', {}).get('data')
                                token = r5.get('4', {}).get('data')
                                if '42' in r5:
                                    match_code = r5['42']['data']
                            if '1' in res and 'data' in res['1']:
                                match_account_id = res['1']['data']
                            if '5' in res and 'data' in res['5']:
                                block_val = res['5']['data'].get('1', {}).get('data')
                            effective = match_account_id or account_id or 'BD_BOT'
                            if token and udp_key and match_code and server_ip_port:
                                try:
                                    async with ts['lock']:
                                        ts['pk_code'] = str(match_code)
                                        ts['team_code'] = str(match_code)
                                    if DEBUG_TEAM_PACKETS:
                                        print_colored(f'[PK] Room={match_code} Server={server_ip_port} Key={udp_key}', Colors.MAGENTA)
                                except Exception:
                                    pass
                                acc_tok = current_account_data.get('access_token', '') if current_account_data else ''
                                mid, mp = (BR_MODE_ID, BR_MAP_ID)
                                tag = 'BATTLE_ROYALE'
                                team_uids = []
                                try:
                                    async with ts['lock']:
                                        _cand = set(str(k) for k in (ts.get('peers') or {})) | set(str(k) for k in (ts.get('known_uids') or {}))
                                    team_uids = [int(k) for k in _cand if str(k).isdigit() and int(k) != int(effective)]
                                except Exception:
                                    team_uids = []
                                join_frames = await build_match_startup_packets(token, udp_key, match_code, effective, block_val or 0, server_ip=server_ip_port, region=account_region, access_token=acc_tok, mode_id=mid, map_id=mp, teammate_uids=team_uids)
                                match_index = await _inc_match(uid_str)
                                try:
                                    bot_state.increment_match_started()
                                except Exception:
                                    pass
                                new_match = asyncio.create_task(play_game(server_ip_port, join_frames, udp_key, match_code, effective, current_search_region, client_version, current_key, current_iv, match_index=match_index, on_match_complete=trigger_post_match_refresh, bot_uid=uid_str))
                                register_match_task(uid_str, new_match)
                                if current_account_data and current_account_data.get('auth_uid'):
                                    register_match_task(str(current_account_data['auth_uid']), new_match)
                                play_matches.append(new_match)
                                consecutive_parse_failures = 0
                                active_now = match_index
                                try:
                                    bot_state.update_status(uid_str, 'IN_MATCH', active_now)
                                except Exception:
                                    pass
                                _mcap = f'{active_now}/{MAX_CONCURRENT_MATCHES}' if MAX_CONCURRENT_MATCHES > 0 else f'{active_now} live'
                                print_success(f'[MATCH FOUND] {uid_str} ({current_search_region}) -> {server_ip_port} | Match #{match_index} ({_mcap}) · Instant reconnect')
                                async with ts['lock']:
                                    ts['peers'].pop(uid_str, None)
                                await _team_member_leave(uid_str, ts=ts)
                                await _close_writer_fast(writer)
                                await asyncio.sleep(NEW_MATCH_DELAY)
                                reconnects = 0
                                reconnect_count_total += 1
                                break
                            else:
                                consecutive_parse_failures += 1
                                print_warning(f'[FUNC] Non-match big pkt #{consecutive_parse_failures}')
                                if consecutive_parse_failures >= MAX_CONSECUTIVE_PARSE_FAILURES:
                                    consecutive_parse_failures = 0
                                await _close_writer_fast(writer)
                                await asyncio.sleep(NON_MATCH_RECONNECT_DELAY)
                                break
                        except Exception as e:
                            print_error(f'[FUNC] Match parse: {e}')
                            consecutive_parse_failures += 1
                            await _close_writer_fast(writer)
                            await asyncio.sleep(NON_MATCH_RECONNECT_DELAY)
                            break
                    if 30 <= pl <= 40:
                        continue
            except asyncio.CancelledError:
                print_warning(f'[FUNC] Cancelled — cancel {len(play_matches)} UDP')
                for m in play_matches:
                    if not m.done():
                        m.cancel()
                if play_matches:
                    await asyncio.gather(*play_matches, return_exceptions=True)
                play_matches.clear()
                if gateway_ping_task:
                    gateway_ping_task.cancel()
                async with ts['lock']:
                    ts['peers'].pop(uid_str, None)
                    if not ts.get('fixed_leader') and ts['leader_uid'] == uid_str:
                        ts['leader_uid'] = min(ts['peers'].keys()) if ts['peers'] else None
                        if DEBUG_TEAM_PACKETS and ts['leader_uid']:
                            print_info(f"[TEAM] new leader: {ts['leader_uid']}")
                await _team_member_leave(uid_str, ts=ts)
                raise
            except Exception as e:
                if gateway_ping_task:
                    gateway_ping_task.cancel()
                err_s = str(e)
                is_clean_restart = 'restart' in err_s.lower() or 'search timeout' in err_s.lower()
                if not is_clean_restart:
                    print_warning(f'[RECONNECT] {uid_str}: {err_s}')
                play_matches[:] = [m for m in play_matches if not m.done()]
                await _close_writer_fast(writer)
                if 'Cache expired' in err_s:
                    print_warning(f'[LOGIN] Refreshing session for {uid_str}')
                    break
                if conn_opened_at and time.time() - conn_opened_at < 4.0 and (not is_clean_restart):
                    instant_drops += 1
                    if instant_drops >= 3:
                        print_warning(f'[LOGIN] {uid_str} dropped immediately {instant_drops}x -> invalidating cache & re-logging in')
                        try:
                            if current_account_data:
                                for ck in (current_account_data.get('auth_uid'), current_account_data.get('account_id')):
                                    if ck:
                                        cache_invalidate(str(ck))
                        except Exception:
                            pass
                        break
                elif conn_opened_at and time.time() - conn_opened_at >= 10.0:
                    instant_drops = 0
                if is_clean_restart:
                    reconnects = 0
                    await asyncio.sleep(0.1)
                    continue
                reconnect_count_total += 1
                reconnects += 1
                if reconnects > max_reconnects:
                    reconnects = 0
                    await asyncio.sleep(0.5)
                    continue
                await asyncio.sleep(bypass_human_reconnect_delay(reconnects))
            finally:
                _team_active['flag'] = False
                for tk in (team_coord_task, member_trigger_task):
                    if tk and (not tk.done()):
                        tk.cancel()
                        try:
                            await tk
                        except (asyncio.CancelledError, Exception):
                            pass
                if gateway_ping_task:
                    gateway_ping_task.cancel()
                await _close_writer_fast(writer)
                async with ts['lock']:
                    ts['peers'].pop(uid_str, None)
                    if not ts.get('fixed_leader') and ts['leader_uid'] == uid_str:
                        ts['leader_uid'] = min(ts['peers'].keys()) if ts['peers'] else None
                        if DEBUG_TEAM_PACKETS and ts['leader_uid']:
                            print_info(f"[TEAM] new leader: {ts['leader_uid']}")
                await _team_member_leave(uid_str, ts=ts)
                _team_active['flag'] = True
    except asyncio.CancelledError:
        for m in play_matches:
            if not m.done():
                m.cancel()
        if play_matches:
            await asyncio.gather(*play_matches, return_exceptions=True)
        play_matches.clear()
        raise

async def informational(addrs, starter_packet, key, iv, region='ID', max_reconnects=3):
    reconnects = 0
    if not addrs or ':' not in str(addrs):
        return
    ip, port = addrs.split(':')
    if str(port) == '39699':
        return
    while True:
        writer = None
        ping_task = None
        try:
            rip = await resolve_host_cloudflare(ip, fallback_tcp=True)
            reader, writer = await asyncio.wait_for(asyncio.open_connection(rip, int(port), family=socket.AF_INET), timeout=8.0)
            rs = writer.get_extra_info('socket')
            if rs:
                optimize_tcp_socket(rs)
            # Info startup header is 18B ([cmd][reg][>4I]) with NO packet-time
            # field — the body is the functional body echo. Do not re-stamp
            # anything here (bytes 18:22 are body, not header).
            try:
                writer.write(bytes.fromhex(starter_packet))
            except Exception:
                writer.write(starter_packet)
            await writer.drain()
            reconnects = 0
            try:
                ka = await send_keep_alive(region, channel='informational')
                if ka and (not writer.is_closing()):
                    writer.write(ka)
                    await asyncio.wait_for(writer.drain(), timeout=3)
            except Exception:
                pass

            async def info_ka():
                ka = await send_keep_alive(region, channel='informational')
                while True:
                    await asyncio.sleep(bypass_ka_jitter(8.0))
                    try:
                        if writer and (not writer.is_closing()):
                            writer.write(ka)
                            await writer.drain()
                    except Exception:
                        break
            ping_task = asyncio.create_task(info_ka())
            while True:
                data = await reader.read(8192)
                if not data:
                    raise ConnectionError('closed')
        except asyncio.CancelledError:
            if ping_task:
                ping_task.cancel()
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            raise
        except Exception:
            if ping_task:
                ping_task.cancel()
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            reconnects += 1
            if reconnects > max_reconnects:
                await asyncio.sleep(3)
                reconnects = 0
            else:
                await asyncio.sleep(1)

def _register_credentials(ad):
    try:
        acc_id = str(ad['account_id'])
        bot_state.account_credentials[acc_id] = ad
        if ad.get('auth_uid'):
            bot_state.account_credentials[str(ad['auth_uid'])] = ad
        if ad.get('auth_token'):
            bot_state.account_credentials[f"tok_{ad['auth_token'][:20]}"] = ad
    except Exception:
        pass

async def refresh_account_profile(ad_or_uid):
    try:
        if isinstance(ad_or_uid, str):
            uid = str(ad_or_uid)
            ad = bot_state.account_credentials.get(uid)
        else:
            ad = ad_or_uid
            uid = str(ad.get('account_id')) if ad else '?'
        if not ad:
            return
        url = ad.get('server_url')
        token = ad.get('token')
        rel = ad.get('release_version')
        payload = ad.get('login_payload_data')
        if not (url and token and rel and payload):
            return
        res = await send_getlogin(payload, url, token, rel)
        if not res:
            return
        rp, dd = res

        def _si(v, d):
            try:
                if v is None or v == '':
                    return d
                return int(v)
            except Exception:
                return d
        level = _si(get_proto_field(dd, 6, None), None)
        exp = _si(get_proto_field(dd, 7, None), None)
        likes = _si(get_proto_field(dd, 8, None), None)
        try:
            nick = rp.nickname or get_proto_field(dd, 4, '') or ''
        except Exception:
            nick = ''
        if level is None and exp is None:
            return
        level = level if level is not None else 1
        exp = exp if exp is not None else 0
        likes = likes if likes is not None else 0
        acc_id = str(ad['account_id'])
        old_lv = 0
        old_ex = 0
        try:
            if acc_id in bot_state.accounts:
                old_lv = int(bot_state.accounts[acc_id].get('level', 0) or 0)
                old_ex = int(bot_state.accounts[acc_id].get('exp', 0) or 0)
        except Exception:
            pass
        try:
            bot_state.update_exp(acc_id, exp, level)
        except Exception:
            pass
        if likes > 0 and acc_id in bot_state.accounts:
            bot_state.accounts[acc_id]['likes'] = likes
        if nick and acc_id in bot_state.accounts:
            bot_state.accounts[acc_id]['nickname'] = nick
        _update_cache_profile(ad, level, exp)
        ad['level'] = level
        ad['exp'] = exp
        if likes > 0:
            ad['likes'] = likes
        if nick:
            ad['nickname'] = nick
        pass
    except Exception:
        pass

async def process_account_uid_pass(uid, password, region_hint=None, quiet=False):
    cached = cache_get(uid)
    if cached and cached.get('token') and cached.get('access_token'):
        if DEBUG_TEAM_PACKETS:
            print_success(f'[CACHE] {uid} loaded')
        acc_id = str(cached['account_id'])
        bot_state.register_account(uid=acc_id, nickname=cached.get('nickname', f'Player_{acc_id}'), region=cached.get('region', DEFAULT_LOGIN_REGION), level=cached.get('level', 1), exp=cached.get('exp', 0), likes=cached.get('likes', 0), token=cached.get('token'), auth_uid=str(uid))
        _register_credentials(cached)
        return cached
    if not quiet:
        print_info(f'[LOGIN] UID {uid}...')
    try:
        region_hint = _canonical_login_region(region_hint)
        lang_hint = REGION_LANG.get(region_hint, 'en')
        vc = await version_config(region_hint)
        if not vc:
            return None
        rel, cv, su, _gop_1, _app_ver = vc
        tg = await get_access_token(uid, password, region_hint=region_hint)
        if tg == 'BANNED':
            return 'BANNED'
        if not tg:
            return None
        oid, at, pf = tg
        dev = get_device_for_account(uid)
        lpd_gl = None
        try:
            ml_payload, gl_payload = await get_payload(at, oid, str(pf), cv, lang_code=lang_hint, region=region_hint, uid_hint=uid)
            lpd = ml_payload
            lpd_gl = gl_payload
        except Exception:
            lpd = await build_majorlogin_payload(oid, at, pf, cv, dev, region=region_hint)
        if not lpd:
            return None
        used_gg_prof = None
        mresp = await send_majorlogin(lpd, rel, region_server(region_hint), region=region_hint)
        if mresp is None:
            # Fallback to verified OB56 profiles in guest_generator.py (avoids HTTP 400 ABNORMAL_GAME_CLIENT)
            try:
                import guest_generator as _gg
                _prof_order = ['max_profile', 'v3_th', 'v2_th'] if region_hint == 'IND' else ['v3_th', 'v2_th', 'max_profile']
                _cip = _login_client_ip(region_hint, dev.get('client_ip'))
                _did = dev.get('unique_device_id') or f'Google|{uuid.uuid4()}'
                for _pf in _prof_order:
                    _alt_lpd = _gg._build_login_fields_for_profile(_pf, oid, at, lang_hint, region_hint, _cip, _did, False)
                    if not _alt_lpd:
                        continue
                    mresp = await send_majorlogin(_alt_lpd, rel, region_server(region_hint), region=region_hint)
                    if mresp == 'BANNED':
                        return 'BANNED'
                    if mresp is not None:
                        used_gg_prof = _pf
                        lpd = _alt_lpd
                        lpd_gl = _gg._build_login_fields_for_profile(_pf, oid, mresp.token, lang_hint, region_hint, _cip, _did, True) or _alt_lpd
                        break
            except Exception:
                pass
        if mresp == 'BANNED':
            return 'BANNED'
        if mresp is None:
            return None
        eff_region = _canonical_login_region(mresp.region or region_hint)
        gl = await send_getlogin(lpd_gl or lpd, region_client(eff_region), mresp.token, rel, region=eff_region)
        if gl is None:
            try:
                import guest_generator as _gg
                _cip = _login_client_ip(eff_region, dev.get('client_ip'))
                _did = dev.get('unique_device_id') or f'Google|{uuid.uuid4()}'
                _pf = used_gg_prof or ('max_profile' if eff_region == 'IND' else 'v3_th')
                _jwt_gl = _gg._build_login_fields_for_profile(_pf, oid, mresp.token, lang_hint, eff_region, _cip, _did, True)
                if _jwt_gl:
                    gl = await send_getlogin(_jwt_gl, region_client(eff_region), mresp.token, rel, region=eff_region)
                    if gl is not None:
                        lpd_gl = _jwt_gl
            except Exception:
                pass
        if gl is None:
            return None
        rp, dd = gl
        acc_id = str(mresp.account_id)
        level = int(get_proto_field(dd, 6, 1) or 1)
        exp = int(get_proto_field(dd, 7, 0) or 0)
        likes = int(get_proto_field(dd, 8, 0) or 0)
        nick = rp.nickname or get_proto_field(dd, 4, f'Player_{acc_id}')
        region = _canonical_login_region(mresp.region or get_proto_field(dd, 3, region_hint) or region_hint)
        eff_srv_url = region_client(region)
        bot_state.register_account(uid=acc_id, nickname=nick, region=region, level=level, exp=exp, likes=likes, token=mresp.token, auth_uid=str(uid))
        if not quiet:
            print_success(f'[OK] {acc_id} | {nick} | Lvl{level} | BATTLE ROYALE')
        ad = {'account_id': mresp.account_id, 'nickname': nick, 'region': region, 'level': level, 'exp': exp, 'likes': likes, 'open_id': oid, 'access_token': at, 'platform': str(pf), 'token': mresp.token, 'server_time': mresp.server_time, 'aes_ak': mresp.aes_ak, 'iv_i': mresp.iv_i, 'functional_addrs': rp.functional_addrs or get_proto_field(dd, 14), 'informational_addrs': rp.informational_addrs or get_proto_field(dd, 32), 'release_version': rel, 'client_version': cv, 'server_url': eff_srv_url, 'login_host': region_server(region), 'login_payload_data': lpd_gl or lpd, 'auth_type': 'guest', 'auth_uid': uid, 'auth_password': password}
        _register_credentials(ad)
        cache_set(uid, ad)
        return ad
    except Exception as e:
        print_error(f'process_account_uid_pass: {e}')
        traceback.print_exc()
        return None

async def process_account_token(access_token, region=None):
    cache_key = f'tok_{access_token[:20]}'
    cached = cache_get(cache_key)
    if cached:
        acc_id = str(cached['account_id'])
        bot_state.register_account(uid=acc_id, nickname=cached.get('nickname', f'Player_{acc_id}'), region=cached.get('region', DEFAULT_LOGIN_REGION), level=cached.get('level', 1), exp=cached.get('exp', 0), likes=cached.get('likes', 0))
        _register_credentials(cached)
        return cached
    print_info('[LOGIN] Token...')
    try:
        import requests
        url = f'https://100067.connect.garena.com/oauth/token/inspect?token={access_token}'
        hdrs = {'User-Agent': 'GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)'}
        resp = await asyncio.to_thread(requests.get, url, headers=hdrs, timeout=10)
        d = resp.json()
        if 'error' in d:
            return None
        oid = d.get('open_id')
        pf = d.get('platform', 4)
        if not oid:
            return None
        region = _canonical_login_region(region or _infer_region_from_token_data(d) or _get_region_from_jwt(access_token))
        vc = await version_config(region)
        if not vc:
            return None
        rel, cv, su, _gop_1, _app_ver = vc
        dev = get_device_for_account(oid)
        lpd, lpd_gl = await get_payload(access_token, oid, str(pf), cv, region=region, uid_hint=oid)
        if not lpd:
            return None
        mresp = await send_majorlogin(lpd, rel, region_server(region), region=region)
        if mresp == 'BANNED':
            return 'BANNED'
        if mresp is None:
            return None
        eff_region = _canonical_login_region(mresp.region or region)
        gl = await send_getlogin(lpd_gl or lpd, region_client(eff_region), mresp.token, rel, region=eff_region)
        if gl is None:
            return None
        rp, dd = gl
        acc_id = str(mresp.account_id)
        level = int(get_proto_field(dd, 6, 1) or 1)
        exp = int(get_proto_field(dd, 7, 0) or 0)
        likes = int(get_proto_field(dd, 8, 0) or 0)
        nick = rp.nickname or get_proto_field(dd, 4, f'Player_{acc_id}')
        region = _canonical_login_region(mresp.region or get_proto_field(dd, 3, region) or region)
        eff_srv_url = region_client(region)
        bot_state.register_account(uid=acc_id, nickname=nick, region=region, level=level, exp=exp, likes=likes, token=mresp.token)
        ad = {'account_id': mresp.account_id, 'nickname': nick, 'region': region, 'level': level, 'exp': exp, 'likes': likes, 'open_id': oid, 'access_token': access_token, 'platform': str(pf), 'token': mresp.token, 'server_time': mresp.server_time, 'aes_ak': mresp.aes_ak, 'iv_i': mresp.iv_i, 'functional_addrs': rp.functional_addrs or get_proto_field(dd, 14), 'informational_addrs': rp.informational_addrs or get_proto_field(dd, 32), 'release_version': rel, 'client_version': cv, 'server_url': eff_srv_url, 'login_host': region_server(region), 'login_payload_data': lpd_gl or lpd, 'auth_type': 'token', 'auth_token': access_token}
        _register_credentials(ad)
        cache_set(cache_key, ad)
        return ad
    except Exception as e:
        print_error(f'process_account_token: {e}')
        return None

async def run_account_worker(ad, label, group_id=None, clan_id=None):
    acc_id = str(ad['account_id'])
    info_task = None
    exp_task = None
    ping_task = None
    cap_task = None
    clan_task = None
    if not ad.get('token'):
        print_warning(f'[CACHE] {label} missing JWT token -> re-login')
        cache_invalidate(str(ad.get('auth_uid') or label))
        return
    try:
        reg = ad.get('region', 'ID')
        ad['server_url'] = _normalize_server_url(ad.get('server_url'), reg)
        tcp_online = await build_tcp_startup_packet(ad['account_id'], ad['token'], ad['server_time'], ad['aes_ak'], ad['iv_i'], region=reg, typ='OnLine')
        tcp_chat = await build_tcp_startup_packet(ad['account_id'], ad['token'], ad['server_time'], ad['aes_ak'], ad['iv_i'], region=reg, typ='ChaT')
        _target_clan = str(clan_id or CLAN_ID or '').strip()
        if (AUTO_JOIN_CLAN or bool(clan_id)) and _target_clan and _target_clan.isdigit():
            _auid = str(ad.get('auth_uid') or acc_id)
            _state_key = f'{_auid}:{_target_clan}'
            with _clan_file_lock:
                _done = set()
                if os.path.exists(CLAN_STATE_FILE):
                    try:
                        with open(CLAN_STATE_FILE, 'r', encoding='utf-8') as _cf:
                            _done = set(json.load(_cf))
                    except Exception:
                        _done = set()
            if _state_key not in _done:
                async def _auto_join_clan_bg():
                    _okj = False
                    for _ct in range(3):
                        try:
                            await asyncio.sleep(0.6 if _ct == 0 else (5.0 * _ct))
                            _okj, _errj = await join_clan(ad['token'], _target_clan, region_hint=reg, server_url=ad.get('server_url'))
                            if _okj:
                                break
                            if '401' in str(_errj):
                                break
                        except asyncio.CancelledError:
                            return
                        except Exception:
                            pass
                    if _okj:
                        with _clan_file_lock:
                            _done2 = set()
                            if os.path.exists(CLAN_STATE_FILE):
                                try:
                                    with open(CLAN_STATE_FILE, 'r', encoding='utf-8') as _cf:
                                        _done2 = set(json.load(_cf))
                                except Exception:
                                    _done2 = set()
                            _done2.add(_state_key)
                            try:
                                with open(CLAN_STATE_FILE, 'w', encoding='utf-8') as _cf:
                                    json.dump(sorted(_done2), _cf)
                            except Exception:
                                pass
                        cb = getattr(bot_state, 'on_match_complete_cb', None)
                        if cb:
                            try:
                                await cb(acc_id)
                            except Exception:
                                pass
                clan_task = asyncio.create_task(_auto_join_clan_bg())
        if USER_GAME_UID:

            async def _cap_friend_loop():
                while True:
                    await asyncio.sleep(20)
                    try:
                        _url = f"{ad['server_url'].rstrip('/')}/ConfirmFriendRequest"
                        _pl = bytes.fromhex(encrypt_api(create_proto({'1': int(USER_GAME_UID), '2': int(acc_id)}).hex()))
                        _hd = {'authorization': f"Bearer {ad['token']}", 'host': ad['server_url'].replace('https://', '').split('/')[0], 'x-ga': 'v1 1', 'content-type': 'application/x-www-form-urlencoded', 'accept-encoding': 'deflate, gzip', 'releaseversion': str(ad.get('release_version', 'OB56')), 'user-agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)', 'accept': '*/*', 'x-unity-version': '2018.4.12f1'}
                        await client.post(_url, headers=_hd, content=_pl, timeout=8.0)
                    except Exception:
                        pass
            cap_task = asyncio.create_task(_cap_friend_loop())
        info_task = None
        if ad.get('informational_addrs') and ad['informational_addrs'] != ad.get('functional_addrs'):
            try:
                info_task = asyncio.create_task(informational(ad['informational_addrs'], tcp_chat, ad['aes_ak'], ad['iv_i'], region=reg))
            except Exception:
                info_task = None
        if ENABLE_HTTP_PING:
            _phost = str(ad.get('login_host') or PING_URL).rstrip('/')
            _purl = _phost if _phost.endswith('/Ping') else _phost + '/Ping'
            ping_task = asyncio.create_task(ping_worker(acc_id, ad['token'], ad.get('release_version', 'OB56'), region=reg, ping_url=_purl))
            if DEBUG_TEAM_PACKETS:
                print_success(f'[PING] Started {acc_id}')

        async def exp_refresher():
            try:
                f = bot_state.account_credentials.get(acc_id)
                if f:
                    await refresh_account_profile(f)
            except Exception:
                pass
            while True:
                await asyncio.sleep(EXP_REFRESH_INTERVAL + random.uniform(-3.0, 3.0))
                try:
                    f = bot_state.account_credentials.get(acc_id)
                    if f:
                        await refresh_account_profile(f)
                except Exception:
                    pass
        exp_task = asyncio.create_task(exp_refresher())
        await functional_battle_royale(ad['functional_addrs'], tcp_online, ad.get('region', 'BD'), ad.get('client_version', '1.135.3'), ad['aes_ak'], ad['iv_i'], account_id=acc_id, account_data=ad, account_level=int(ad.get('level', 2) or 2), group_id=group_id)
    except asyncio.CancelledError:
        raise
    except Exception as e:
        print_error(f'run_account_worker {label}: {e}')
    finally:
        for t in (info_task, exp_task, ping_task, cap_task, clan_task):
            if t and (not t.done()):
                t.cancel()
        for t in (info_task, exp_task, ping_task, cap_task, clan_task):
            if t:
                try:
                    await t
                except asyncio.CancelledError:
                    if getattr(asyncio.current_task(), 'cancelling', lambda: 0)():
                        raise
                except Exception:
                    pass

async def account_loop_guest(uid, password, region_override=None, clan_override=None, group_id=None):
    while True:
        try:
            print_info(f'[LOGIN] Guest {uid}...')
            try:
                bot_state.update_status(str(uid), 'CONNECTING', None)
            except Exception:
                pass
            ad = await process_account_uid_pass(uid, password, region_hint=region_override)
            if ad == 'BANNED':
                print_error(f'[BANNED] Account {uid} permanently banned — stopping worker')
                try:
                    bot_state.update_status(str(uid), 'ERROR')
                except Exception:
                    pass
                break
            if not ad:
                print_error(f'Login failed {uid}, retry 2s')
                try:
                    bot_state.update_status(str(uid), 'ERROR')
                except Exception:
                    pass
                await asyncio.sleep(2)
                continue
            if region_override:
                ad['region'] = region_override
            if ad.get('account_id'):
                bot_state.register_account(uid=str(ad['account_id']), nickname=ad.get('nickname', f"Player_{ad['account_id']}"), region=ad.get('region', DEFAULT_LOGIN_REGION), level=ad.get('level', 1), exp=ad.get('exp', 0), likes=ad.get('likes', 0), token=ad.get('token'), auth_uid=str(uid))
            await run_account_worker(ad, uid, group_id=group_id, clan_id=clan_override)
            print_warning(f'Session end {uid}, reconnect 0.15s')
            await asyncio.sleep(0.15)
        except asyncio.CancelledError:
            print_warning(f'Worker {uid} stopped')
            cancel_matches_for_uid(uid)
            try:
                bot_state.update_status(str(uid), 'OFFLINE', 0)
            except Exception:
                pass
            break
        except Exception as e:
            print_error(f'Error {uid}: {e}, retry 1.5s')
            await asyncio.sleep(1.5)

async def account_loop_token(token):
    label = token[:10]
    while True:
        try:
            ad = await process_account_token(token)
            if not ad:
                print_error('Login token fail, retry 2s')
                await asyncio.sleep(2)
                continue
            acc_id = str(ad['account_id'])
            await run_account_worker(ad, acc_id)
            await asyncio.sleep(0.15)
        except asyncio.CancelledError:
            print_warning(f'Token {label} stopped')
            break
        except Exception as e:
            print_error(f'Token error: {e}, retry 1.5s')
            await asyncio.sleep(1.5)

def _parse_accounts_txt(filepath: str) -> List[Dict[str, str]]:
    accounts = []
    seen = set()
    if not os.path.exists(filepath):
        return accounts
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                uid, pwd = "", ""
                for sep in (":", "|", ","):
                    if sep in line:
                        parts = line.split(sep, 1)
                        uid, pwd = parts[0].strip(), parts[1].strip()
                        break
                if not uid:
                    parts = line.split()
                    if len(parts) >= 2:
                        uid, pwd = parts[0].strip(), parts[1].strip()
                if uid and pwd and uid not in seen:
                    seen.add(uid)
                    accounts.append({"uid": uid, "password": pwd})
    except Exception as e:
        print_error(f"accounts.txt load error: {e}")
    return accounts

def load_accounts():
    accounts = []
    if os.path.exists(ACCOUNTS_FILE):
        try:
            with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    accounts = [
                        a for a in data
                        if isinstance(a, dict) and str(a.get("uid", "")).strip() and str(a.get("password", "")).strip()
                    ]
        except Exception as e:
            print_error(f"load: {e}")
    if not accounts:
        accounts = _parse_accounts_txt(ACCOUNTS_TXT_FILE)
    if not accounts and FALLBACK_UID and FALLBACK_PASSWORD:
        accounts.append({"uid": FALLBACK_UID, "password": FALLBACK_PASSWORD})
    return accounts

