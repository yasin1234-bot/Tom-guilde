# -*- coding: utf-8 -*-
"""
SPIDER BR RANK GLORY — Full Compatible SPIDER Guest Generator + Bio & 7-Step Equip
- 100% backward-compatible with SPIDER app.py (all original Config, helper
  functions, and GarenaClient methods preserved)
- Exact Region Client URLs:
    * IND / IN               -> https://clientbp.freefireind.in
    * BR / NA / US / SAC     -> https://client.us.freefiremobile.com
    * BD & Others            -> https://clientbp.ppmainecoonghj.com
- SPIDER Gen Core : 2-step OB56 MajorRegister + MajorLogin + ChooseRegion + GetLoginData
- 3rd Code Bio  : [b]IG:[FF3333]@Spideryt_1m.[00BFFF]TG:@SHAHNILRAZA
- 3rd Code Equip: ChooseEmote -> GiveAccountNewbieRoles -> ClaimAvatarProficiencyAward
                  -> ChooseHeadPic -> SelectPresetLoadout -> ClaimFreshSigninRewards
                  -> ChooseGameBagShow
"""

import os
import sys
import re
import json
import time
import uuid
import hmac
import struct
import socket
import base64
import random
import string
import hashlib
import ipaddress
import threading
import traceback
from datetime import datetime
from typing import Dict, Optional, List, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import urllib3.util.connection as _u3_conn
    _u3_conn.allowed_gai_family = lambda: socket.AF_INET
except Exception:
    pass

# ==================== PATHS & LOCKS ====================
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(CURRENT_DIR, "accounts.json")
DEVICES_FILE = os.path.join(CURRENT_DIR, "devices.json")
_FILE_LOCK = threading.Lock()
_PRINT_LOCK = threading.Lock()
REQ_TIMEOUT = (5, 10)  # (connect_timeout, read_timeout) — never freezes


# ==================== CONFIG (100% BACKWARD COMPATIBLE) ====================
class Config:
    ACCOUNTS_FILE = ACCOUNTS_FILE
    DEVICES_FILE = DEVICES_FILE

    API_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    API_HEX_KEY = API_KEY
    API_SECRET_KEY = API_KEY
    CLIENT_SECRET = API_KEY
    APP_ID = 100067
    API_BASE = "https://100067.connect.garena.com"
    API_FALLBACK_BASE = "http://ffmconnect.live.gop.garenanow.com"

    # Live OB56 AES Key & IV
    REGISTER_AES_KEY = b'4>!?DMF*4U+:T$.4'
    REGISTER_AES_IV = b'tru1*eN!tIC.b}j~'
    AES_KEY = REGISTER_AES_KEY
    AES_IV = REGISTER_AES_IV

    # Legacy decrypt fallback
    DEFAULT_AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    DEFAULT_AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

    APP_VERSION = "2.136.1"
    CLIENT_VERSION = "1.135.3"
    CLIENT_VERSION_CODE = "2019118645"
    RELEASE_VER = "OB56"
    RELEASE_VERSION = "OB56"
    GAME_VERSION = "1.135.2"
    GAME_VERSION_CODE = "2019121489"
    GA_SV = "1794926872"
    UNITY_VERSION = "2018.4.12f1"
    UNITY_UA = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

    EQUIP_UNITY_VERSION = "2022.3.47f1"
    EQUIP_UA = "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
    EQUIP_CBP_URL = "https://clientbp.ppmainecoonghj.com"

    URL_GUEST_REGISTER = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    URL_TOKEN_GRANT = "https://100067.connect.garena.com/oauth/guest/token/grant"
    URL_MAJOR_LOGIN = "https://loginbp.ppmainecoonghj.com/MajorLogin"
    URL_MAJOR_REGISTER = "https://loginbp.ppmainecoonghj.com/MajorRegister"
    URL_NEWBIE_CHOICE = "https://loginbp.ppmainecoonghj.com/ChooseNewbieChoice"
    URL_GETLOGIN_IND = "https://clientbp.freefireind.in/GetLoginData"

    REGION_LANG = {
        "BD": "bn", "IND": "hi", "IN": "hi", "PK": "ur", "SG": "en", "ID": "id",
        "ME": "ar", "MENA": "ar", "CIS": "ru", "RU": "ru", "TH": "th", "EU": "en",
        "EUROPE": "en", "US": "en", "USA": "en", "SAC": "es", "LK": "en",
        "VN": "vi", "BR": "pt", "NA": "en", "TW": "zh",
    }

    BRAND = "BOT•_"
    PASSWORD_PREFIX = "82AC32F41B03A307C9659A67BCBA1CAD84B1DEBDF7752456A781FC72BB00E440"
    PASSWORD_TOTAL_LEN = 16
    NICK_PREFIX = "BOT•_"

    # Bio & 7-Step Equip defaults (BOT•_ branded)
    BIO_TEXT = "[b]IG:[FF3333]@freefire_ob56.[00BFFF]TG:@free_like_bot1"
    BIO_FALLBACKS = ["YASIN•", "Free Fire"]
    EMOTE_ID = 909000001
    NEWBIE_ROLE_ID = 3
    PROFICIENCY_AVATAR_ID = 102000007
    AVATAR_ID = 902000030
    CHARACTER_ID = 102000037


BRAND_NAME = Config.BRAND
API_KEY = Config.API_KEY
APP_ID = Config.APP_ID
API_BASE = Config.API_BASE
REGISTER_AES_KEY = Config.REGISTER_AES_KEY
REGISTER_AES_IV = Config.REGISTER_AES_IV
DEFAULT_AES_KEY = Config.DEFAULT_AES_KEY
DEFAULT_AES_IV = Config.DEFAULT_AES_IV
APP_VERSION = Config.APP_VERSION
CLIENT_VERSION = Config.CLIENT_VERSION
CLIENT_VERSION_CODE = Config.CLIENT_VERSION_CODE
UNITY_VERSION = Config.UNITY_VERSION
RELEASE_VERSION = Config.RELEASE_VERSION
PASSWORD_PREFIX = Config.PASSWORD_PREFIX
PASSWORD_TOTAL_LEN = Config.PASSWORD_TOTAL_LEN
WORKER_COUNT = 100
MAX_RETRIES = 3

class _NeonFlowUI:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    CYAN = "\033[38;2;0;229;255m"
    BLUE = "\033[38;2;56;189;248m"
    VIOLET = "\033[38;2;192;132;252m"
    PINK = "\033[38;2;244;114;182m"
    GREEN = "\033[38;2;52;211;153m"
    GOLD = "\033[38;2;251;191;36m"
    DIM = "\033[38;2;100;116;139m"
    FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    STEPS = ["GUEST", "OAUTH", "LOGIN", "EQUIP"]

    def __init__(self):
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.total = 0
        self.done = 0
        self.region = "BD"
        self.workers = WORKER_COUNT
        self.tick = 0
        self.step_idx = 0
        self.active_label = "Booting Engine"
        self.cards = []

    def start(self, total: int, region: str, workers: int):
        with self._lock:
            self.total = max(1, int(total))
            self.done = 0
            self.region = str(region or "BD").upper()
            self.workers = int(workers)
            self.cards = []
            self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def set_flow(self, step_idx: int, label: str):
        with self._lock:
            self.step_idx = max(0, min(len(self.STEPS) - 1, int(step_idx)))
            self.active_label = str(label)

    def push_ok(self, acc: dict):
        with self._lock:
            self.done += 1
            self.cards.append((
                str(acc.get("uid", "")),
                str(acc.get("account_id", "")),
                str(acc.get("name", "")),
                str(acc.get("region", self.region)),
            ))
            if len(self.cards) > 4:
                self.cards = self.cards[-4:]

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=0.6)
        with self._lock:
            self._render_locked(final=True)
            sys.stdout.write("\n")
            sys.stdout.flush()

    def _flow_bar_locked(self) -> str:
        f = self.FRAMES[self.tick % len(self.FRAMES)]
        parts = []
        for i, st in enumerate(self.STEPS):
            if i < self.step_idx:
                parts.append(f"{self.GREEN}✔ {st}{self.RESET}")
            elif i == self.step_idx:
                parts.append(f"{self.GOLD}{f} {st}{self.RESET}")
            else:
                parts.append(f"{self.DIM}◦ {st}{self.RESET}")
        return f" {self.VIOLET}FLOW{self.RESET}  " + f" {self.CYAN}━━▶{self.RESET} ".join(parts)

    def _render_locked(self, final: bool = False):
        pct = min(1.0, self.done / max(1, self.total))
        bar_w = 28
        fill = int(pct * bar_w)
        bar = f"{self.CYAN}{'━' * fill}{self.PINK}{'╸' if fill < bar_w else ''}{self.DIM}{'─' * max(0, bar_w - fill - (1 if fill < bar_w else 0))}{self.RESET}"
        spin = f"{self.GREEN}✦{self.RESET}" if final else f"{self.CYAN}{self.FRAMES[self.tick % len(self.FRAMES)]}{self.RESET}"
        status = f"{self.GREEN}COMPLETED{self.RESET}" if final else f"{self.BLUE}{self.active_label}{self.RESET}"

        lines = [
            f"{self.VIOLET}╔══════════════════════════════════════════════════════════════════════╗{self.RESET}",
            f"{self.VIOLET}║{self.RESET} {spin} {self.BOLD}{self.CYAN}AGS NEON GEN FLOW{self.RESET}  {self.DIM}|{self.RESET}  REG:{self.GOLD}{self.region}{self.RESET}  {self.DIM}|{self.RESET}  WORKERS:{self.PINK}{self.workers}{self.RESET}  {self.DIM}|{self.RESET}  {status}",
            f"{self.VIOLET}╠══════════════════════════════════════════════════════════════════════╣{self.RESET}",
            f"{self.VIOLET}║{self.RESET}{self._flow_bar_locked()}",
            f"{self.VIOLET}║{self.RESET} {self.BLUE}GEN{self.RESET}   [{bar}] {self.BOLD}{self.GREEN}{self.done}/{self.total}{self.RESET} ({int(pct*100)}%)",
        ]
        for uid, aid, nick, reg in self.cards:
            lines.append(
                f"{self.VIOLET}║{self.RESET} {self.GREEN}●{self.RESET} {self.CYAN}UID:{self.RESET}{uid:<12} {self.VIOLET}ID:{self.RESET}{aid:<11} {self.GOLD}{nick}{self.RESET} {self.DIM}[{reg}]{self.RESET}"
            )
        lines.append(f"{self.VIOLET}╚══════════════════════════════════════════════════════════════════════╝{self.RESET}")

        block = "\n".join(lines)
        if self.tick > 0:
            sys.stdout.write(f"\033[{len(lines)}A\r")
        sys.stdout.write(block + "\n")
        sys.stdout.flush()
        self.tick += 1

    def _loop(self):
        while not self._stop.is_set():
            with self._lock:
                self._render_locked(final=False)
            time.sleep(0.09)

_NEON_UI = _NeonFlowUI()

# ==================== ORIGINAL CONSTANTS PRESERVED ====================
REGIONAL_IPS = {
    "BD": ["103.145.210.140", "103.191.178.178", "103.191.179.228", "103.205.180.12", "103.108.144.50"],
    "IND": ["103.212.144.10", "49.36.128.45", "106.51.72.18", "117.211.89.20"],
    "ME": ["178.130.120.15", "82.167.12.33", "212.100.220.14"],
    "SG": ["103.252.112.5", "118.189.15.22", "165.225.112.44"],
    "ID": ["103.10.66.12", "180.252.88.19", "114.124.200.55"],
    "PK": ["110.37.224.15", "182.185.120.25"],
}
INDIA_IPS = ["27.59.76.116", "27.59.76.15", "27.59.76.100", "27.59.76.200"]

REGIONAL_AREAS = {
    "BD": [("Dhaka", "A"), ("Chittagong", "B"), ("Rajshahi", "C"), ("Sylhet", "E"), ("Khulna", "D")],
    "IND": [("Mumbai", "A"), ("Delhi", "B"), ("Bangalore", "C"), ("Kolkata", "D"), ("New Delhi", "DL")],
    "ME": [("Riyadh", "A"), ("Dubai", "B"), ("Jeddah", "C"), ("Cairo", "D")],
    "SG": [("Singapore", "A")],
    "ID": [("Jakarta", "A"), ("Surabaya", "B"), ("Bandung", "C")],
    "PK": [("Karachi", "A"), ("Lahore", "B"), ("Islamabad", "C")],
}

DEVICES = [
    ("Asus ASUS_AI2501_B", "Android OS 12 / API-31 (SP1A.210812.016.C2)", "Adreno (TM) 640", "OpenGL ES 3.2"),
    ("Redmi Note 12 Pro", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 618", "OpenGL ES 3.2"),
    ("Samsung SM-M135F", "Android OS 13 / API-33 (TP1A.220624.014)", "Mali-G68", "OpenGL ES 3.2"),
    ("Realme RMX3630", "Android OS 12 / API-31 (SP1A.210812.016)", "Adreno (TM) 610", "OpenGL ES 3.2"),
    ("Vivo V2149", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 642L", "OpenGL ES 3.2"),
    ("OnePlus CPH2411", "Android OS 13 / API-33 (TP1A.220624.014)", "Adreno (TM) 730", "OpenGL ES 3.2"),
    ("Poco M4 Pro 5G", "Android OS 12 / API-31 (SP1A.210812.016)", "Mali-G57 MC2", "OpenGL ES 3.2"),
]

SPIDER_MODELS = [
    "SM-S918B", "SM-S908B", "SM-S928B", "SM-S921B", "SM-S911B",
    "OnePlus 11", "OnePlus 10 Pro", "Pixel 7 Pro", "Pixel 7", "iQOO 11",
]

USER_AGENTS = [
    "GarenaMSDK/4.0.44(Redmi Note 12 Pro;Android 13;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Samsung SM-M135F;Android 13;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Realme RMX3630;Android 12;bn;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(Vivo V2149;Android 13;en;BD;app 1.132.21 2019121229;)",
    "GarenaMSDK/4.0.44(OnePlus CPH2411;Android 13;en;BD;app 1.132.21 2019121229;)",
]

FIELD_22 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363"
    "4a41edcd3558556ec10f24f46c93ac64ca41a16732c46a2cb071246a79b89290"
    "32f9e1b6f4ef331bd53cabf29b09b97349a46e9863c0314e1a0d80819fef8aab"
    "f03876b3d037db354a7ccb5c1bce96411fb3753f6f50e44c69c4ed617fa30efb"
    "8ffc0517ff2f636739be1f304d999cfd6fd48bf69454199794c3dc88f55a4bdb"
    "d66534d5a061359cdfd1fb680cd37918df9fdb3cf7d80067b0a3506c90063cf6"
    "2b2ccec11e23913a2fd7c4ef091331967bb518a5ad1e551146b90821be800883"
    "abadde39d6c80a5d798611466c748f075481806c5842ce45e6bd4e3368ec08fe"
    "2ec41ceb880cd86249eb71693f79f0bccf9e590c3fae12519fe08c7a1905d092"
    "7690109e0df28574bb14847225db1a59230e6662ed7730e15ff9a6c815cb41b4"
    "20edeada735a4b03e181037c37c2c850257311df2f07b0a56e759372cbd0268e"
    "3f13a292ee4373e38ab5096e0342a5e0d7fec6da2bbc265d74baadd2b24ee4f7"
    "4862f82c21d6694bac53f8ce80312a30068a6276a641c19b11d0305c6fe2f531"
    "ac7de578b29f543697f5c73663e6f23aa15277b6122dcd4d4171e38f9ac0b173"
    "f39c58416a16c5c1f4a35acd065ce78f449cf538a249339e763272d458e4ed86"
    "c976591a9c066b3a37111e44091eb6b5a795249f3e5145db022a6055f2cc6759"
    "36391312f688f89627845df222a91156555225be36f9714a0ba50246d0f003bd"
    "a3c9c1292ab73b4f79635ddd023218eda93a302d79e023404c14396544a930b9"
    "8ed54771aca7fec10d095587685b473e81a9619764fad9256529dcd6e911f4f4"
    "629612287d4ee3ec5389f6ec4ec020b0e2aac017232a9197be9e46239ce690fe"
    "5d4872b2e98e651510c971667f3aca8b59f3e9d50e43"
)

FIELD_108 = bytes.fromhex(
    "474752450101010082020000243aa1bf13554be33f0200f6d1767341689308bc"
    "b2ea6977a24ad323be3aad7b0f970045730779eb3f10f98ec4545e7fc20809af"
    "d8b9ac72e102d368fd113c6fdf63de2e115e752baf5f9de63ba60fcfad85e322"
    "d3b8f43f0acf550f20197c806017da72975385ac1b7b60af2a62d17c2cdd4d00"
    "bd79ba4f3ee333332f616c8ac050469ca0da21d28f747dfc1f4341d4cde7dc5a"
    "5b68077ae3193ce4b5af27f051136e7e89730aba2eee8815a8543347bbbb1cd2"
    "bec50fea4f3854a446515374517da113d03a6d5ba41fa40e92a210818dc16330"
    "162541af3cfbb64f959294ddfaffb6a2786008888443b5b62de9a66f935dfcb8"
    "131549899b44ba189660b994e37b05e11f1e6c8a87382334c77c5e6dc12dded7"
    "bdedb9162a20c67b8a68cd796eee4b1d4ccba7afbfb4f333dbd8c2e1244026b9"
    "3dceeb1e105c3ab5b8fc8a81b621a2fa4bb5c6ce3419f5f4a774a5d36d6e4f5a"
    "b1696320b06f00d15df1708f97c45d74fa320492ef57f3efecdc9a2c55e72f42"
    "3db2d801f0c2601f1d4840bd25154d8343af2213fdef18a0e8d8b3465e25a9c7"
    "d53fe048ba8df26ce698a67ae0417f44dd5f0a4800b191e335189b63a9a2e861"
    "bb2906a8965f7c600d2cd30fdc7f3ff76ca3a665236af3d8468e7e97abff75e7"
    "fa5c777e06f94fb7dec27e5895dbb1482c5edac0d152dc2980ca67861198eb4f"
    "c98192a460a4e84f36301bcda484ba20c7732a525581407670ca265c5515971f"
    "44a50b58f0ea226e0a6c787c471d8159933b973781354425723baba8ac941f92"
    "3980b361db944ae691bad32f7cfc0985516e102c9d6f8beab6952eda6109c423"
    "1439f2962a1698b9d5340b25d7c54eeeb3181f29727d5eea11d841344d22accc"
    "0c1fee17e91899dce883bcf1dde6860d8b8954925bd592014865185ac7fd86b4"
    "04189baaea684a857d98ed4b3ea0c2a7f8cdf3d86825"
)

KEYSTREAM = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])
XOR_KS = KEYSTREAM

COOKIE_POOL = [
    "datadome=y23Z3X17pgkMHEt5zY8dqxC6BIf7WJMgC0RXNbqifHT7t9zajKe_hegFb1Ie9_7JixXpz7FRGVodOn~mWPk_NrqIIhUOXDYqKOahzoRQcyEy77GWEMcdA9_MqPJeM5qv",
    "datadome=oYpIhVco_RFvLHe_T9KFd5wuY0gcQuNfrlt4rHJY5QOkwv4TGt8gPMK32MbHuBdzJyfXnXlfzNZT_2tHr2kys8AMYT2~T71QP1S78_7Pdx4JLOXdSrflPT6cOX2vsyJh",
    "datadome=xJ8LmPnQvRtYbKc2dWfGhS4eZa9iUjM3oXpN6qT1vR7yL5kC8mB0nD4fH2gE6aJ",
]

_VERSION_CONFIG_CACHE: Dict[str, Tuple[str, str, str, str, str]] = {}
_VERCFG_SIGN_CACHE: Dict[str, str] = {}
DEFAULT_VERCFG_SIGN = "1.ca0297f5195a4bdf"

# ==================== REGION ROUTING & IP SPOOFING ====================
# IND             -> clientbp.freefireind.in
# BR/NA/US/SAC    -> client.us.freefiremobile.com
# BD & OTHERS     -> clientbp.ppmainecoonghj.com
REGION_URLS = {
    "IND": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://clientbp.freefireind.in/",
        "fallback_client": "https://clientbp.freefireind.in/",
    },
    "AMERICA": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://client.us.freefiremobile.com/",
        "fallback_client": "https://client.us.freefiremobile.com/",
    },
    "OTHERS": {
        "server": "https://loginbp.ppmainecoonghj.com/",
        "fallback_server": "https://loginbp.ppmainecoonghj.com/",
        "client": "https://clientbp.ppmainecoonghj.com/",
        "fallback_client": "https://clientbp.ppmainecoonghj.com/",
    },
}
AMERICA_REGIONS = {"AMERICA", "US", "USA", "NA", "BR", "SAC", "CA", "MX", "LATAM"}
LOGIN_REGION_OVERRIDES = {"BR": "SAC"}
_CHOOSE_ALIASES = {"USA": "US", "NA": "US", "EUROPE": "EU", "CIS": "RU"}
_LOCK_ALIASES = {"IN": "IND", "NA": "US", "AMERICA": "US", "USA": "US", "MENA": "ME", "EU": "EUROPE"}
ALL_SERVERS = ["IND", "BR", "USA", "ID", "TH", "VN", "ME", "SG", "PK", "BD", "EUROPE", "RU", "NA", "SAC", "TW"]
SPOOF_IP_HEADERS = str(os.environ.get("SPOOF_IP_HEADERS", "1")).strip().lower() not in ("0", "false", "no", "off")

REGION_IP_CIDRS = {
    "IND": ["27.56.0.0/13", "49.32.0.0/11", "106.51.0.0/16", "117.192.0.0/12", "182.64.0.0/11"],
    "BD": ["27.147.128.0/17", "37.111.192.0/19", "114.130.0.0/17", "115.127.0.0/17"],
    "ID": ["36.64.0.0/11", "101.255.0.0/16", "114.120.0.0/13", "180.240.0.0/12"],
    "TH": ["1.46.0.0/15", "27.55.0.0/16", "49.228.0.0/15", "171.96.0.0/13"],
    "VN": ["1.52.0.0/14", "14.160.0.0/11", "27.64.0.0/12", "113.160.0.0/12"],
    "PK": ["39.32.0.0/11", "111.68.96.0/19", "182.176.0.0/12"],
    "ME": ["2.88.0.0/13", "5.100.0.0/14", "37.104.0.0/13", "94.200.0.0/13"],
    "MENA": ["2.88.0.0/13", "5.100.0.0/14", "37.104.0.0/13", "94.200.0.0/13"],
    "BR": ["177.0.0.0/13", "186.192.0.0/12", "189.0.0.0/11", "200.96.0.0/12"],
    "EUROPE": ["2.16.0.0/12", "5.144.0.0/14", "62.0.0.0/12", "80.0.0.0/11"],
    "EU": ["2.16.0.0/12", "5.144.0.0/14", "62.0.0.0/12", "80.0.0.0/11"],
    "RU": ["2.92.0.0/14", "5.136.0.0/13", "31.128.0.0/12"],
    "NA": ["3.0.0.0/9", "8.0.0.0/12", "24.0.0.0/10"],
    "US": ["3.0.0.0/9", "8.0.0.0/12", "24.0.0.0/10"],
    "USA": ["3.0.0.0/9", "8.0.0.0/12", "24.0.0.0/10"],
    "SAC": ["186.0.0.0/10", "190.0.0.0/11", "200.0.0.0/11"],
    "TW": ["1.160.0.0/12", "36.224.0.0/12", "114.24.0.0/12"],
    "SG": ["116.12.0.0/14", "118.189.0.0/16", "119.56.0.0/16"],
}


def region_group(region: str) -> str:
    reg = str(region or "").upper()
    if reg in ("IND", "IN"):
        return "IND"
    if reg in AMERICA_REGIONS:
        return "AMERICA"
    return "OTHERS"


def region_urls(region: str) -> dict:
    return REGION_URLS[region_group(region)]


def region_server(region: str) -> str:
    return region_urls(region)["server"].rstrip("/")


def region_client(region: str) -> str:
    return region_urls(region)["client"].rstrip("/")


def region_client_ip(region: str) -> str:
    reg = str(region or "IND").upper()
    cidrs = REGION_IP_CIDRS.get(reg) or REGION_IP_CIDRS["IND"]
    try:
        net = ipaddress.ip_network(random.choice(cidrs), strict=False)
        total = 2 ** (32 - net.prefixlen)
        if total <= 2:
            return str(net.network_address)
        return str(net.network_address + random.randint(1, total - 2))
    except Exception:
        return "27.59.76.116"


def apply_ip_headers(headers: dict, client_ip: Optional[str]) -> dict:
    if not client_ip or not SPOOF_IP_HEADERS:
        return headers
    headers["X-Forwarded-For"] = client_ip
    headers["X-Real-IP"] = client_ip
    headers["Client-IP"] = client_ip
    return headers


def _norm_lock(v) -> str:
    s = str(v or "").upper()
    return _LOCK_ALIASES.get(s, s)


def _lock_matches(lock, region) -> bool:
    l = _norm_lock(lock)
    r = _norm_lock(region)
    if l == r:
        return True
    if r == "BR":
        return l == "SAC"
    return False


# ==================== LOGGING & PACING ====================
_REG_GATE_LOCK = threading.Lock()
_REG_LAST_TS = 0.0
_REG_MIN_GAP = 1.2
_THROTTLE_N = 0
_THROTTLE_LOCK = threading.Lock()
_PROGRESS_CB = None
_WORKING_LOGIN_PROFILE: Dict[str, str] = {}
_PROFILE_LOCK = threading.Lock()


def set_progress_callback(cb):
    global _PROGRESS_CB
    _PROGRESS_CB = cb


def _emit(msg: str):
    with _PRINT_LOCK:
        if _PROGRESS_CB is not None:
            try:
                _PROGRESS_CB(msg)
            except Exception:
                pass
        try:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] [GUEST-GEN] {msg}", flush=True)
        except Exception:
            pass


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _register_gate():
    global _REG_LAST_TS
    while True:
        with _REG_GATE_LOCK:
            now = time.time()
            wait = _REG_LAST_TS + _REG_MIN_GAP - now
            if wait <= 0:
                _REG_LAST_TS = now
                return
        time.sleep(min(wait, 0.25))


def _throttle_pause(err) -> float:
    global _THROTTLE_N
    txt = str(err)
    if "429" not in txt and "rate limited" not in txt.lower():
        return 0.0
    with _THROTTLE_LOCK:
        _THROTTLE_N += 1
        n = _THROTTLE_N
    return min(2.0 * (2 ** (n - 1)), 10.0)


def _throttle_clear():
    global _THROTTLE_N
    with _THROTTLE_LOCK:
        _THROTTLE_N = 0


# ==================== CRYPTO & PROTOBUF HELPERS ====================
def sign(payload: str) -> str:
    return hmac.new(API_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()


def aes_encrypt(plain: bytes, key: bytes = None, iv: bytes = None) -> bytes:
    return AES.new(key or REGISTER_AES_KEY, AES.MODE_CBC, iv or REGISTER_AES_IV).encrypt(
        pad(plain, AES.block_size)
    )


def encode_varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    res = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            res.append(b | 0x80)
        else:
            res.append(b)
            break
    return bytes(res)


enc_varint = encode_varint


def decode_varint(data: bytes, offset: int) -> Tuple[Optional[int], int]:
    result = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, offset
        shift += 7
        if shift > 64:
            return None, offset
    return None, offset


def decode_protobuf_dict(data: bytes) -> dict:
    result: Dict[str, Any] = {}
    offset = 0
    while offset < len(data):
        tag, offset = decode_varint(data, offset)
        if tag is None:
            break
        wire_type = tag & 0x07
        field_num = str(tag >> 3)
        if wire_type == 0:
            val, offset = decode_varint(data, offset)
            result[field_num] = {"type": "int", "data": val}
        elif wire_type == 2:
            length, offset = decode_varint(data, offset)
            if length is None or offset + length > len(data):
                break
            val_bytes = data[offset:offset + length]
            offset += length
            try:
                result[field_num] = {"type": "str", "data": val_bytes.decode("utf-8")}
            except Exception:
                result[field_num] = {"type": "bytes", "data": val_bytes}
        else:
            break
    return result


def create_proto(fields: Dict[Any, Any]) -> bytes:
    buf = bytearray()
    for fn in sorted(int(k) for k in fields.keys()):
        value = fields[fn] if fn in fields else fields.get(str(fn))
        if value is None:
            continue
        if isinstance(value, dict) and not value:
            continue
        if isinstance(value, bool):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(int(value)))
        elif isinstance(value, int):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(value))
        elif isinstance(value, str):
            enc = value.encode("utf-8")
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(enc)))
            buf.extend(enc)
        elif isinstance(value, (bytes, bytearray)):
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(value)))
            buf.extend(value)
        elif isinstance(value, dict):
            sub = create_proto(value)
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(sub)))
            buf.extend(sub)
    return bytes(buf)


build_proto = create_proto


def _xor_open_id(open_id: str) -> bytes:
    b = open_id.encode("utf-8")
    return bytes(x ^ KEYSTREAM[i % len(KEYSTREAM)] for i, x in enumerate(b))


field14 = _xor_open_id


def _read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data):
        bv = data[pos]
        pos += 1
        result |= (bv & 0x7F) << shift
        if not (bv & 0x80):
            break
        shift += 7
    return result, pos


def _parse_proto_try(raw: bytes) -> Optional[dict]:
    if not raw:
        return None
    out = {}
    pos = 0
    seen = 0
    try:
        while pos < len(raw):
            tag, pos = _read_varint(raw, pos)
            if tag == 0:
                return None
            fn, wt = tag >> 3, tag & 7
            if fn == 0 or fn > 536870911:
                return None
            if wt == 0:
                v, pos = _read_varint(raw, pos)
                out[fn] = v
            elif wt == 2:
                ln, pos = _read_varint(raw, pos)
                if pos + ln > len(raw):
                    return None
                val = raw[pos:pos + ln]
                pos += ln
                nested = _parse_proto_try(val)
                if nested:
                    out[fn] = nested
                else:
                    try:
                        out[fn] = val.decode("utf-8")
                    except Exception:
                        out[fn] = val.hex()
            elif wt == 5:
                if pos + 4 > len(raw):
                    return None
                out[fn] = raw[pos:pos + 4].hex()
                pos += 4
            elif wt == 1:
                if pos + 8 > len(raw):
                    return None
                out[fn] = raw[pos:pos + 8].hex()
                pos += 8
            else:
                return None
            seen += 1
        return out if seen else None
    except Exception:
        return None


def _parse_proto_raw_fields(raw: bytes) -> Dict[int, bytes]:
    out: Dict[int, bytes] = {}
    pos = 0
    try:
        while pos < len(raw):
            tag, pos = _read_varint(raw, pos)
            if tag == 0:
                break
            fn, wt = tag >> 3, tag & 7
            if wt == 0:
                _, pos = _read_varint(raw, pos)
            elif wt == 2:
                ln, pos = _read_varint(raw, pos)
                if pos + ln > len(raw):
                    break
                out[fn] = raw[pos:pos + ln]
                pos += ln
            elif wt == 1:
                pos += 8
            elif wt == 5:
                pos += 4
            else:
                break
    except Exception:
        pass
    return out


def _aes_decrypt(d: bytes, key: bytes = None, iv: bytes = None) -> bytes:
    if not d or len(d) % 16 != 0:
        return d
    try:
        raw = AES.new(key or REGISTER_AES_KEY, AES.MODE_CBC, iv or REGISTER_AES_IV).decrypt(d)
        try:
            return unpad(raw, AES.block_size)
        except ValueError:
            return raw
    except Exception:
        return d


def decode_response_proto(raw: bytes) -> Optional[dict]:
    if not raw:
        return None
    for off in (0, 64, 65, 48, 32, 16, 8, 4):
        if off >= len(raw):
            continue
        cand = _parse_proto_try(raw[off:])
        if cand:
            return cand
    for k, v in ((REGISTER_AES_KEY, REGISTER_AES_IV), (DEFAULT_AES_KEY, DEFAULT_AES_IV)):
        dec = _aes_decrypt(raw, k, v)
        if dec != raw:
            for off in (0, 64, 48, 32):
                if off >= len(dec):
                    continue
                cand = _parse_proto_try(dec[off:])
                if cand:
                    return cand
    return None


# ==================== ORIGINAL HELPERS PRESERVED ====================
_SUPERSCRIPT_MAP = {
    "0": "\u2070", "1": "\u00b9", "2": "\u00b2", "3": "\u00b3", "4": "\u2074",
    "5": "\u2075", "6": "\u2076", "7": "\u2077", "8": "\u2078", "9": "\u2079",
}
_NAME_BASE = "SPIDER"
_NAME_LEN = 12  # 6 base chars + 6 superscript digits


def generate_random_name(prefix: str = "spider") -> str:
    """Guest nickname: spider + six superscript digits (exactly 12 chars)."""
    suffix = "".join(random.choices(string.digits, k=_NAME_LEN - len(_NAME_BASE)))
    return _NAME_BASE + "".join(_SUPERSCRIPT_MAP[d] for d in suffix)


build_nickname = generate_random_name


def generate_password(prefix: str = PASSWORD_PREFIX, total_len: int = PASSWORD_TOTAL_LEN) -> str:
    clean = (prefix or PASSWORD_PREFIX).strip()
    remaining = max(8, total_len - len(clean))
    return clean + "".join(random.choices(string.ascii_letters + string.digits, k=remaining))


build_password = generate_password


def _lang_for(region: str) -> str:
    return Config.REGION_LANG.get(str(region or "BD").upper(), "en")


def ua(region: str = "BD") -> str:
    reg = str(region or "BD").upper()
    lang = _lang_for(reg)
    model = random.choice(SPIDER_MODELS)
    ver = random.choice(["11", "12", "13", "14"])
    return f"GarenaMSDK/4.0.44({model} ;Android {ver};{lang};{reg};app {APP_VERSION} {CLIENT_VERSION_CODE};)"


def _make_session() -> requests.Session:
    sess = requests.Session()
    sess.verify = False
    return sess


def _clean_base_url(url: str) -> str:
    base = str(url or "").strip().rstrip("/")
    for suffix in ("/MajorLogin", "/GetLoginData", "/ChooseNewbieChoice",
                   "/MajorRegister", "/ChooseRegion"):
        if base.endswith(suffix):
            base = base[:-len(suffix)]
            break
    if base and "://" not in base:
        base = f"https://{base}"
    return base


def _save_device_entry(uid_key: str, device_id: str, client_ip: str,
                       dev_tuple: Optional[Tuple[str, str, str, str]] = None) -> None:
    model, sys_sw, gpu_r, gpu_v = dev_tuple or random.choice(DEVICES)
    brand = model.split()[0] if model else "Xiaomi"
    with _FILE_LOCK:
        try:
            devs = {}
            if os.path.exists(DEVICES_FILE):
                with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    if isinstance(d, dict):
                        devs = d
            devs[str(uid_key)] = {
                "unique_device_id": device_id,
                "client_ip": client_ip,
                "brand": brand,
                "model": model,
                "gpu_renderer": gpu_r,
                "gpu_version": gpu_v,
                "system_software": sys_sw,
            }
            tmp = DEVICES_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(devs, f, indent=2)
            os.replace(tmp, DEVICES_FILE)
        except Exception:
            pass


def _save_account_record(data: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    filename = output_filename or Config.ACCOUNTS_FILE
    with _FILE_LOCK:
        existing = []
        if os.path.exists(filename):
            try:
                with open(filename, "r", encoding="utf-8") as f:
                    content = json.load(f)
                    if isinstance(content, list):
                        existing = content
            except Exception:
                existing = []
        for acc in existing:
            if str(acc.get("uid")) == str(data.get("uid")):
                return
        existing.append(data)
        try:
            tmp = filename + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2, ensure_ascii=False)
            os.replace(tmp, filename)
        except Exception:
            pass


def fetch_version_config(region: str = "BD", session: Optional[requests.Session] = None) -> Tuple[str, str, str, str, str]:
    reg = str(region or "BD").upper()
    if reg in _VERSION_CONFIG_CACHE:
        return _VERSION_CONFIG_CACHE[reg]
    res = (Config.RELEASE_VERSION, Config.GAME_VERSION, "https://loginbp.ppmainecoonghj.com/",
           "http://ffmconnect.live.gop.garenanow.com", Config.APP_VERSION)
    _VERSION_CONFIG_CACHE[reg] = res
    return res


# ==================== EXACT OB56 MAJORLOGIN PROFILES ====================
def _build_login_fields_for_profile(
    profile: str,
    open_id: str,
    auth_token: str,
    lang: str,
    region: str,
    client_ip: str,
    device_id: str,
    login_data: bool = False,
) -> Optional[bytes]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reg = str(region or "BD").upper()

    if profile == "max_profile":
        fields = {
            3: now,
            4: "free fire",
            5: 1,
            7: "2.133.21",
            8: "Android OS 10 / API-29 (QP1A.190711.020/1617006012)",
            9: "Handheld",
            10: "Vi India",
            11: "WIFI",
            12: 1600,
            13: 720,
            14: "320",
            15: "ARM64 FP ASIMD AES | 2301 | 8",
            16: 2799,
            17: "PowerVR Rogue GE8320",
            18: "OpenGL ES 3.2 build 1.11@5425693",
            19: f"Google|{uuid.uuid4()}",
            20: client_ip or "27.59.76.116",
            21: lang or "en",
            22: str(open_id),
            23: "4",
            24: "Handheld",
            25: "realme RMX2189",
            26: reg,
            29: str(auth_token),
            30: 1,
            41: "Vi India",
            42: "WIFI",
            57: "1ac4b80ecf0478a44203bf8fac6120f5",
            60: 19799,
            61: 398,
            62: 5056,
            64: 630,
            65: 19999,
            66: 398,
            67: 19799,
            73: 1,
            74: "/data/app/com.dts.freefiremax-wM_nCGkPxQvCg13Ysj9JlQ==/lib/arm64",
            76: 2,
            77: "38f4751a330688ab124c2c804cec90a5|/data/app/com.dts.freefiremax-wM_nCGkPxQvCg13Ysj9JlQ==/base.apk",
            78: 2,
            79: 2,
            81: "64",
            83: "2019118527",
            85: 3,
            86: "OpenGLES3",
            87: 3071,
            88: 4,
            92: 26920,
            93: "android_max",
            94: "KqsHT6NSaJMIoBpF19ueWylT2LLilQWlyDB5nQyQ2jsLu3lEd8JXKTxMx65YpoRiQkxpKiSBnUtmwpxCc5vDg6wfBGbnRWlykj7m2+kr9/ErkBD9",
            95: 111207,
            96: '{"cur_rate":null,"support_etc2":true}',
            97: 1,
            99: "0" if login_data else "4",
            100: "4",
            104: 13135,
            105: 1,
            106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|b6756df94c9ff39b46f783f0998378a7",
            107: "1.ba9dc3de1bf701c3",
        }
        if login_data:
            fields[90] = "New Delhi"
            fields[91] = "DL"
        return aes_encrypt(create_proto(fields), REGISTER_AES_KEY, REGISTER_AES_IV)

    if profile == "v3_th":
        fields = {
            3: now,
            4: "free fire",
            5: 1,
            7: Config.CLIENT_VERSION,
            8: "Android OS 10 / API-29 (QKQ1.190910.002/V12.5.3.0.QFGMIXM)",
            9: "Handheld",
            10: "Banglalink",
            11: "WIFI",
            12: 1625,
            13: 750,
            14: "480",
            15: "ARM64 FP ASIMD AES | 2208 | 8",
            16: 3736,
            17: "Adreno (TM) 512",
            18: "OpenGL ES 3.2 V@415.0 (GIT@389f9e1, I4b4012dc33, 1605186217) (Date:11/12/20)",
            19: device_id,
            20: client_ip or "103.123.168.247",
            21: "en",
            22: str(open_id),
            23: "4",
            24: "Handheld",
            25: "Xiaomi Redmi Note 7",
            26: reg,
            29: str(auth_token),
            30: 1,
            41: "Banglalink",
            42: "WIFI",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: 51013,
            61: 5607,
            62: 3471,
            63: 10,
            64: 5751,
            65: 51013,
            66: 5751,
            67: 51013,
            73: 2,
            74: "/data/app/com.dts.freefireth-nEgDZj5QvYYPnCotpnFl8A==/lib/arm64",
            76: 1,
            77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-nEgDZj5QvYYPnCotpnFl8A==/base.apk",
            78: 3,
            79: 2,
            81: "64",
            83: "2019121489",
            86: "OpenGLES2",
            87: 3071,
            88: 4,
            92: 8643,
            93: "android",
            94: "KqsHT0ON/tZL2/nZlhh0IpPba+i/fp/yRzmQMPDHXf3mvkLFBQrsme6WHtOLXga9MRCt7wXdiOEuyfWvj0kHjjpmth0=",
            95: 1111107,
            96: '{"cur_rate":null,"support_etc2":false}',
            97: 1,
            98: 1,
            99: "0" if login_data else "4",
            100: "4",
            102: bytes.fromhex("165d4d15560a0f0537"),
            104: 2910,
            105: 1,
            106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
            107: "1.d730388340c30660",
            108: FIELD_108,
        }
        if login_data:
            fields[90] = "Oran"
            fields[91] = "31"
            fields[103] = 1
        return aes_encrypt(create_proto(fields), REGISTER_AES_KEY, REGISTER_AES_IV)

    if profile == "v2_th":
        fields = {
            3: now,
            4: "free fire",
            5: 1,
            7: "1.135.2",
            8: "Android OS 9 / API-28 (PQ3A.190605.07291804/3793265)",
            9: "Handheld",
            10: "Grameenphone",
            11: "WIFI",
            12: 1334,
            13: 750,
            14: "240",
            15: "x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 6",
            16: 3003,
            17: "Adreno (TM) 750",
            18: "OpenGL ES 3.1 v1",
            19: f"Google|{uuid.uuid4()}",
            20: client_ip or "127.0.0.1",
            21: "en",
            22: str(open_id),
            23: "4",
            24: "Handheld",
            25: "Honor PGT-AN10",
            26: reg,
            29: str(auth_token),
            30: 1,
            41: "Grameenphone",
            42: "WIFI",
            57: "7428b253defc164018c604a1ebbfebdf",
            60: 52692,
            61: 47931,
            62: 2519,
            63: 726,
            64: 24262,
            65: 28234,
            66: 50255,
            67: 52692,
            73: 2,
            74: "/data/app/com.dts.freefireth-VPWGe-4P0G_LGL5yj69Irw==/lib/arm64",
            76: 1,
            77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-VPWGe-4P0G_LGL5yj69Irw==/base.apk",
            78: 3,
            79: 2,
            81: "64",
            83: "2019121489",
            85: 3,
            86: "OpenGLES2",
            87: 4095,
            88: 4,
            92: 14785,
            93: "android",
            94: "KqsHTxvCCrOkHI486SLJ8ykx7WNQBWhjELz2pcN2nc5mjG3DjK/bqKDt/GtxSvHwh9k2rre5VTnCP7gQoNJI3xwWxy4=",
            95: 1111107,
            96: '{"cur_rate":[60,45,30],"support_etc2":false}',
            97: 1,
            98: 1,
            99: "0" if login_data else "4",
            100: "4",
            102: b"D\x01B\x15\x02ZYT\x19P^A_UC_\x11<\n\x03[\\\f)]_\"X\x04Ya\b\x046",
            104: 9164,
            105: 1,
            106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
            107: "1.ca0297f5195a4bdf",
            108: FIELD_108,
        }
        if login_data:
            fields[90] = "Oran"
            fields[91] = "31"
            fields[103] = 1
        return aes_encrypt(create_proto(fields), REGISTER_AES_KEY, REGISTER_AES_IV)

    return None


def build_login_and_data_payloads(
    access_token: str,
    open_id: str,
    platform: Any,
    game_version: str,
    lang_code: str = "en",
    region: str = "BD",
    client_ip: Optional[str] = None,
    device_id: Optional[str] = None,
    device_profile: Optional[Dict[str, Any]] = None,
    jwt_token: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    """Preserved original signature for app.py compatibility."""
    dev_id = device_id or f"Google|{uuid.uuid4()}"
    ip = client_ip or region_client_ip(region)
    prof = "max_profile" if region_group(region) == "IND" else "v3_th"
    enc_ml = _build_login_fields_for_profile(prof, open_id, access_token, lang_code, region, ip, dev_id, False)
    enc_ld = _build_login_fields_for_profile(prof, open_id, jwt_token or access_token, lang_code, region, ip, dev_id, True)
    return enc_ml, enc_ld


# ==================== SPIDER REGISTRATION & LOGIN ====================
REG_HEADERS = {
    "Connection": "Keep-Alive",
    "Accept": "application/json",
    "Accept-Encoding": "gzip",
    "Content-Type": "application/json; charset=utf-8",
    "Host": "100067.connect.garena.com",
}

MAJOR_HEADERS = {
    "User-Agent": Config.UNITY_UA,
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-GA-SV": "1789535859",
    "Authorization": "Bearer ",
    "X-GA": "v1 1",
    "ReleaseVersion": RELEASE_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": UNITY_VERSION,
}


def _oauth_post(session: requests.Session, path: str, headers: dict, data: str):
    last_exc = None
    for base in (Config.API_BASE, Config.API_FALLBACK_BASE):
        try:
            h = dict(headers)
            h["Host"] = base.split("//", 1)[-1].split("/", 1)[0]
            return session.post(f"{base}{path}", headers=h, data=data, timeout=REQ_TIMEOUT, verify=False)
        except Exception as e:
            last_exc = e
            time.sleep(0.2)
    raise last_exc


def _register_global_direct(reg: str, password: str, name: str) -> Tuple[str, str, str, Optional[str], str, str, str]:
    """Phase 1: guest:register -> token:grant -> OB56 2-step MajorRegister -> ChooseNewbieChoice."""
    reg = str(reg or "BD").upper()
    ip_reg = LOGIN_REGION_OVERRIDES.get(reg, reg)
    lang = _lang_for(ip_reg)
    client_ip = region_client_ip(ip_reg)
    _register_gate()
    session = _make_session()
    try:
        reg_payload = json.dumps(
            {"app_id": APP_ID, "client_type": 2, "password": password, "source": 2},
            separators=(",", ":"),
        )
        h = dict(REG_HEADERS)
        h["User-Agent"] = ua(ip_reg)
        h["Cookie"] = random.choice(COOKIE_POOL)
        h["Authorization"] = f"Signature {sign(reg_payload)}"
        apply_ip_headers(h, client_ip)
        r = _oauth_post(session, "/api/v2/oauth/guest:register", h, reg_payload)
        if r.status_code == 429:
            time.sleep(1.0)
            raise RuntimeError("rate limited (429)")
        if r.status_code != 200:
            raise RuntimeError(f"guest:register HTTP {r.status_code}")
        j = r.json()
        if j.get("code") != 0:
            raise RuntimeError(f"guest:register api_{j.get('code')}")
        uid = str(j["data"]["uid"])

        time.sleep(random.uniform(0.1, 0.25))

        hx = "0123456789abcdef"
        device_id = (
            "02-" + "".join(random.choice(hx) for _ in range(8)) + "-" +
            "".join(random.choice(hx) for _ in range(4)) + "-" +
            "".join(random.choice(hx) for _ in range(4)) + "-" +
            "".join(random.choice(hx) for _ in range(4)) + "-" +
            "".join(random.choice(hx) for _ in range(12))
        )
        tok_payload = json.dumps(
            {
                "client_id": APP_ID, "client_secret": API_KEY, "client_type": 2,
                "device_id": device_id, "password": password, "response_type": "token",
                "uid": int(uid),
            },
            separators=(",", ":"),
        )
        th = dict(h)
        th["Authorization"] = f"Signature {sign(tok_payload)}"
        th["Cookie"] = random.choice(COOKIE_POOL)
        apply_ip_headers(th, client_ip)
        r = _oauth_post(session, "/api/v2/oauth/guest/token:grant", th, tok_payload)
        if r.status_code != 200:
            raise RuntimeError(f"token:grant HTTP {r.status_code}")
        j = r.json()
        if j.get("code") != 0:
            raise RuntimeError(f"token:grant api_{j.get('code')}")
        data_obj = j.get("data") or j
        access_token = data_obj.get("access_token")
        open_id = data_obj.get("open_id")
        if not access_token or not open_id:
            raise RuntimeError(f"token:grant missing fields: {str(j)[:140]}")

        time.sleep(random.uniform(0.1, 0.25))

        proto = create_proto({
            1: name, 2: access_token, 3: open_id, 4: device_id,
            5: 102000007, 6: 4, 7: 1, 13: 1,
            14: field14(open_id), 15: lang, 16: 2,
            20: Config.CLIENT_VERSION, 21: 1, 22: FIELD_22,
            25: random.choice(SPIDER_MODELS), 26: reg,
        })

        reg_servers = []
        for s_url in (region_server(ip_reg), region_urls(ip_reg).get("fallback_server", "").rstrip("/")):
            if s_url and s_url not in reg_servers:
                reg_servers.append(s_url)

        r = None
        used_mbase = reg_servers[0]
        last_reg_err = "MajorRegister failed"
        for mbase in reg_servers:
            mh = dict(MAJOR_HEADERS)
            mh["Host"] = mbase.split("//", 1)[-1].split("/", 1)[0]
            mh["X-GA-SV"] = str(int(time.time()))
            mh["Content-Type"] = "application/x-www-form-urlencoded"
            mh["Authorization"] = "Bearer"
            apply_ip_headers(mh, client_ip)
            try:
                resp_try = session.post(
                    f"{mbase}/MajorRegister",
                    headers=mh,
                    data=aes_encrypt(proto, REGISTER_AES_KEY, REGISTER_AES_IV),
                    timeout=REQ_TIMEOUT, verify=False,
                )
                if resp_try.status_code == 200:
                    r = resp_try
                    used_mbase = mbase
                    break
                body_text = (resp_try.text or "")[:180]
                if "dirty" in body_text.lower():
                    raise RuntimeError("dirty nickname rejected")
                last_reg_err = f"MajorRegister[{mbase}] HTTP {resp_try.status_code}: {body_text}"
            except RuntimeError:
                raise
            except Exception as e:
                last_reg_err = f"MajorRegister[{mbase}] exc: {e}"

        if r is None:
            raise RuntimeError(last_reg_err)

        assigned = None
        reg_acc_id = None
        resp = r.content or b""
        parsed_r1 = decode_response_proto(resp)
        if isinstance(parsed_r1, dict):
            if parsed_r1.get(3) and str(parsed_r1.get(3)).isdigit():
                reg_acc_id = str(parsed_r1[3])
            if isinstance(parsed_r1.get(9), str) and parsed_r1.get(9):
                assigned = parsed_r1[9]
        if not assigned and resp[:1] == b"\x4a" and len(resp) >= 2:
            n = resp[1]
            assigned = resp[2:2 + n].decode("utf-8", "replace")

        if assigned:
            proto2 = create_proto({
                1: assigned, 2: access_token, 3: open_id, 4: device_id,
                5: 102000007, 6: 4, 7: 1, 9: "guest", 13: 1,
                14: field14(open_id), 15: lang, 16: 1, 22: FIELD_22,
            })
            mh = dict(MAJOR_HEADERS)
            mh["Host"] = used_mbase.split("//", 1)[-1].split("/", 1)[0]
            mh["X-GA-SV"] = str(int(time.time()))
            mh["Content-Type"] = "application/octet-stream"
            mh["Authorization"] = f"Bearer {access_token}"
            apply_ip_headers(mh, client_ip)
            r2 = session.post(
                f"{used_mbase}/MajorRegister",
                headers=mh,
                data=aes_encrypt(proto2, REGISTER_AES_KEY, REGISTER_AES_IV),
                timeout=REQ_TIMEOUT, verify=False,
            )
            if r2.status_code != 200:
                raise RuntimeError(f"MajorRegister confirm HTTP {r2.status_code}")
            parsed_r2 = decode_response_proto(r2.content or b"")
            if isinstance(parsed_r2, dict) and parsed_r2.get(3) and str(parsed_r2.get(3)).isdigit():
                reg_acc_id = str(parsed_r2[3])

        if reg_acc_id:
            try:
                nc_body = aes_encrypt(
                    create_proto({1: int(reg_acc_id), 2: 1, 3: 3}),
                    REGISTER_AES_KEY, REGISTER_AES_IV,
                )
                nch = dict(MAJOR_HEADERS)
                nch["Host"] = used_mbase.split("//", 1)[-1].split("/", 1)[0]
                nch["X-GA-SV"] = str(int(time.time()))
                apply_ip_headers(nch, client_ip)
                session.post(f"{used_mbase}/ChooseNewbieChoice", headers=nch, data=nc_body, timeout=REQ_TIMEOUT, verify=False)
            except Exception:
                pass

        return uid, device_id, (assigned or name), reg_acc_id, used_mbase, access_token, open_id
    finally:
        try:
            session.close()
        except Exception:
            pass


def _parse_majorlogin_body(body: bytes) -> dict:
    if not body or len(body) < 20:
        raise RuntimeError("MajorLogin empty body")

    token = None
    parsed = None
    matched_buf = None

    candidates = [
        _aes_decrypt(body, REGISTER_AES_KEY, REGISTER_AES_IV),
        _aes_decrypt(body, DEFAULT_AES_KEY, DEFAULT_AES_IV),
    ]
    if len(body) > 64:
        candidates.append(body[64:])
    candidates.append(body)
    for off in (48, 32, 16, 8):
        if len(body) > off:
            candidates.append(body[off:])

    for buf in candidates:
        if not buf:
            continue
        p = _parse_proto_try(buf)
        if isinstance(p, dict):
            cand = p.get(8)
            if isinstance(cand, str) and cand.startswith("eyJ") and cand.count(".") == 2:
                token = cand
                parsed = p
                matched_buf = buf
                break

    if not token:
        m = re.search(rb"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", body)
        if not m:
            raise RuntimeError("MajorLogin: no JWT in response")
        token = m.group(0).decode("utf-8", errors="ignore")

    try:
        pb = token.split(".")[1]
        pad_ = "=" * (4 - len(pb) % 4)
        dj = json.loads(base64.urlsafe_b64decode(pb + pad_))
    except Exception:
        raise RuntimeError("JWT decode failed")

    acc_id = dj.get("account_id") or dj.get("external_id") or dj.get("uid")
    if not acc_id:
        raise RuntimeError("MajorLogin: no account_id")
    lock = str(dj.get("lock_region") or dj.get("noti_region") or "")

    server_url = ""
    server_time = int(time.time())
    ak_hex = ""
    iv_hex = ""

    if isinstance(parsed, dict):
        u = parsed.get(10)
        if isinstance(u, str) and u:
            server_url = u
        st = parsed.get(21)
        if st and str(st).isdigit():
            server_time = int(st)
        if matched_buf:
            raw_f = _parse_proto_raw_fields(matched_buf)
            if isinstance(raw_f.get(22), (bytes, bytearray)) and len(raw_f[22]) == 16:
                ak_hex = raw_f[22].hex()
            if isinstance(raw_f.get(23), (bytes, bytearray)) and len(raw_f[23]) == 16:
                iv_hex = raw_f[23].hex()

    return {
        "account_id": str(acc_id),
        "lock_region": lock,
        "jwt": token,
        "server_url": server_url,
        "server_time": server_time,
        "aes_ak": ak_hex,
        "iv_i": iv_hex,
    }


def _post_majorlogin(session, access_token: str, open_id: str, lang: str,
                     reg: str, client_ip: str, device_id: str,
                     preferred_mbase: Optional[str] = None) -> Tuple[dict, str, str]:
    login_reg = LOGIN_REGION_OVERRIDES.get(reg, reg)
    login_lang = _lang_for(login_reg) if login_reg != reg else lang
    grp = region_group(reg)

    with _PROFILE_LOCK:
        cached = _WORKING_LOGIN_PROFILE.get(grp)

    default_order = ["max_profile", "v3_th", "v2_th"] if grp == "IND" else ["v3_th", "v2_th", "max_profile"]
    order = ([cached] + [p for p in default_order if p != cached]) if cached in default_order else default_order

    servers = []
    for s_url in (preferred_mbase, region_server(reg), region_urls(reg).get("fallback_server", "").rstrip("/")):
        if s_url and s_url not in servers:
            servers.append(s_url)

    last_err = "MajorLogin failed"
    for mbase in servers:
        for prof in order:
            body = _build_login_fields_for_profile(
                prof, open_id, access_token, login_lang, login_reg,
                client_ip, device_id, login_data=False,
            )
            if not body:
                continue
            mh = dict(MAJOR_HEADERS)
            mh["Host"] = mbase.split("//", 1)[-1].split("/", 1)[0]
            mh["X-GA-SV"] = str(int(time.time()))
            apply_ip_headers(mh, client_ip)
            try:
                r = session.post(f"{mbase}/MajorLogin", headers=mh, data=body, timeout=REQ_TIMEOUT, verify=False)
            except Exception as e:
                last_err = f"MajorLogin[{prof}@{mbase}] exc: {e}"
                continue

            if r.status_code == 200:
                info = _parse_majorlogin_body(r.content)
                with _PROFILE_LOCK:
                    _WORKING_LOGIN_PROFILE[grp] = prof
                return info, prof, mbase

            txt = (r.text or "")[:140]
            last_err = f"MajorLogin[{prof}@{mbase}] HTTP {r.status_code}: {txt}"

    raise RuntimeError(last_err)


def _post_choose_region(session, jwt: str, region: str, client_ip: Optional[str],
                        mbase: Optional[str] = None) -> bool:
    region = str(region or "ID").upper()
    reg = _CHOOSE_ALIASES.get(region, region)
    cbase = (mbase or region_server(region)).rstrip("/")
    body = aes_encrypt(create_proto({1: reg}), REGISTER_AES_KEY, REGISTER_AES_IV)
    h = {
        "Host": cbase.split("//", 1)[-1].split("/", 1)[0],
        "User-Agent": Config.UNITY_UA,
        "Connection": "Keep-Alive",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": f"Bearer {jwt}",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": RELEASE_VERSION,
    }
    apply_ip_headers(h, client_ip)
    r = session.post(f"{cbase}/ChooseRegion", data=body, headers=h, timeout=REQ_TIMEOUT, verify=False)
    if r.status_code != 200:
        raise RuntimeError(f"ChooseRegion HTTP {r.status_code}: {(r.text or '')[:120]}")
    return True


def _majorlogin_lock(access_token: str, open_id: str, lang: str, reg: str,
                     device_id: str, preferred_mbase: Optional[str] = None,
                     client_ip: Optional[str] = None,
                     bind_region: Optional[str] = None) -> Tuple[dict, str, str]:
    session = _make_session()
    try:
        login_reg = LOGIN_REGION_OVERRIDES.get(reg, reg)
        client_ip = client_ip or region_client_ip(login_reg)
        info, prof, used_mbase = _post_majorlogin(
            session, access_token, open_id, lang, reg, client_ip, device_id,
            preferred_mbase=preferred_mbase,
        )
        need_bind = (bind_region and not _lock_matches(info["lock_region"], bind_region)) or not info.get("server_url")
        if need_bind and bind_region:
            try:
                _post_choose_region(session, info["jwt"], bind_region, client_ip, mbase=used_mbase)
                time.sleep(0.3)
                info, prof, used_mbase = _post_majorlogin(
                    session, access_token, open_id, lang, reg, client_ip, device_id,
                    preferred_mbase=used_mbase,
                )
            except Exception as e:
                _emit(f"ChooseRegion {bind_region} note: {str(e)[:90]}")
        return info, client_ip, prof
    finally:
        try:
            session.close()
        except Exception:
            pass


def _post_getlogindata(jwt: str, open_id: str, lang: str, reg: str,
                       device_id: str, profile: str,
                       client_ip: Optional[str] = None,
                       server_url: Optional[str] = None) -> dict:
    """
    Priority order:
      1. Exact region client base (IND -> clientbp.freefireind.in,
         BR/NA/US/SAC -> client.us.freefiremobile.com,
         BD & Others -> clientbp.ppmainecoonghj.com)
      2. MajorLogin server_url
      3. Region fallback client
    """
    login_reg = LOGIN_REGION_OVERRIDES.get(reg, reg)
    login_lang = _lang_for(login_reg) if login_reg != reg else lang
    rurls = region_urls(reg)
    bases = []
    for cand in (
        _clean_base_url(rurls.get("client", "")),
        _clean_base_url(server_url or ""),
        _clean_base_url(rurls.get("fallback_client", "")),
    ):
        if cand and cand not in bases:
            bases.append(cand)

    body = _build_login_fields_for_profile(
        profile, open_id, jwt, login_lang, login_reg,
        client_ip or region_client_ip(login_reg), device_id, login_data=True,
    ) or _build_login_fields_for_profile(
        "v3_th", open_id, jwt, login_lang, login_reg,
        client_ip or region_client_ip(login_reg), device_id, login_data=True,
    )

    session = _make_session()
    last_err = "GetLoginData failed"
    try:
        for cbase in bases:
            gh = {
                "Host": cbase.replace("https://", "").replace("http://", "").split("/")[0],
                "User-Agent": Config.EQUIP_UA,
                "Accept": "*/*",
                "Accept-Encoding": "deflate, gzip",
                "Authorization": f"Bearer {jwt}",
                "X-GA": "v1 1",
                "X-GA-SV": str(int(time.time())),
                "ReleaseVersion": RELEASE_VERSION,
                "Content-Type": "application/octet-stream",
                "X-Unity-Version": Config.EQUIP_UNITY_VERSION,
            }
            apply_ip_headers(gh, client_ip or region_client_ip(login_reg))
            try:
                r = session.post(f"{cbase}/GetLoginData", headers=gh, data=body, timeout=REQ_TIMEOUT, verify=False)
            except Exception as e:
                last_err = f"GetLoginData[{cbase}] exc: {e}"
                continue
            if r.status_code == 200 and len(r.content) >= 20:
                dec = decode_response_proto(r.content) or {}
                return {
                    "ok": True,
                    "base_used": cbase,
                    "size": len(r.content),
                    "account_id": str(dec.get(1)) if dec.get(1) else None,
                    "nickname": str(dec.get(4)) if dec.get(4) else None,
                    "level": int(dec.get(6)) if str(dec.get(6, "")).isdigit() else 2,
                    "exp": int(dec.get(7)) if str(dec.get(7, "")).isdigit() else 48,
                    "functional_addrs": str(dec.get(14, "") or ""),
                    "informational_addrs": str(dec.get(32, "") or ""),
                }
            last_err = f"GetLoginData[{cbase}] HTTP {r.status_code}: {(r.text or '')[:90]}"
        raise RuntimeError(last_err)
    finally:
        try:
            session.close()
        except Exception:
            pass


# ==================== GARENA CLIENT (ALL ORIGINAL + 3RD SCRIPT EQUIP) ====================
class GarenaClient:
    """Preserves all original GarenaClient methods + 3rd-script Bio & 7-Step Equip."""

    def __init__(self, session: Optional[requests.Session] = None,
                 client_ip: Optional[str] = None):
        self.session = session or _make_session()
        self.session.verify = False
        self.client_ip = client_ip

    def _candidate_bases(self, server_url: Optional[str], region: str = "BD") -> List[str]:
        rurls = region_urls(region)
        bases = []
        for cand in (
            _clean_base_url(rurls.get("client", "")),
            _clean_base_url(server_url or ""),
            _clean_base_url(rurls.get("fallback_client", "")),
        ):
            if cand and cand not in bases:
                bases.append(cand)
        return bases or [Config.EQUIP_CBP_URL]

    # ── Backward-compatible original methods ──
    def register_guest(self, password: str, retries: int = 3) -> Optional[str]:
        payload = json.dumps({"app_id": Config.APP_ID, "client_type": 2, "password": password, "source": 2}, separators=(",", ":"))
        h = dict(REG_HEADERS)
        h["User-Agent"] = ua("IND")
        h["Cookie"] = random.choice(COOKIE_POOL)
        h["Authorization"] = f"Signature {sign(payload)}"
        for _ in range(retries):
            try:
                r = _oauth_post(self.session, "/api/v2/oauth/guest:register", h, payload)
                if r.status_code == 200:
                    d = r.json()
                    if d.get("code") == 0 and d.get("data", {}).get("uid"):
                        return str(d["data"]["uid"])
            except Exception:
                pass
            time.sleep(0.2)
        return None

    def get_token(self, uid: str, password: str, retries: int = 3) -> Optional[Dict[str, Any]]:
        device_id = "02-" + str(uuid.uuid4())
        tok_payload = json.dumps({
            "client_id": Config.APP_ID, "client_secret": Config.API_KEY, "client_type": 2,
            "device_id": device_id, "password": password, "response_type": "token", "uid": int(uid),
        }, separators=(",", ":"))
        h = dict(REG_HEADERS)
        h["User-Agent"] = ua("IND")
        h["Cookie"] = random.choice(COOKIE_POOL)
        h["Authorization"] = f"Signature {sign(tok_payload)}"
        for _ in range(retries):
            try:
                r = _oauth_post(self.session, "/api/v2/oauth/guest/token:grant", h, tok_payload)
                if r.status_code == 200:
                    d = r.json()
                    if d.get("code") == 0:
                        data = d.get("data", {})
                        return {"access_token": data.get("access_token"), "open_id": data.get("open_id"), "platform": 4}
            except Exception:
                pass
            time.sleep(0.2)
        return None

    def send_major_register(self, nickname: str, access_token: str, open_id: str,
                            region: str = "BD", retries: int = 2) -> Optional[int]:
        lang = _lang_for(region)
        fields = {
            1: nickname, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1,
            13: 1, 14: _xor_open_id(open_id), 15: lang, 16: 1, 22: FIELD_22,
        }
        enc = aes_encrypt(create_proto(fields), REGISTER_AES_KEY, REGISTER_AES_IV)
        mbase = region_server(region)
        hdrs = dict(MAJOR_HEADERS)
        hdrs["Host"] = mbase.split("//", 1)[-1].split("/", 1)[0]
        hdrs["Content-Type"] = "application/octet-stream"
        hdrs["Authorization"] = f"Bearer {access_token}"
        for _ in range(retries):
            try:
                r = self.session.post(f"{mbase}/MajorRegister", data=enc, headers=hdrs, timeout=REQ_TIMEOUT, verify=False)
                if r.status_code == 200:
                    dec = decode_response_proto(r.content) or {}
                    if dec.get(3):
                        return int(dec[3])
            except Exception:
                pass
            time.sleep(0.2)
        return None

    def send_newbie(self, account_id: int, choice: int = 3, retries: int = 2) -> bool:
        enc = aes_encrypt(create_proto({1: int(account_id), 2: 1, 3: int(choice)}), REGISTER_AES_KEY, REGISTER_AES_IV)
        hdrs = dict(MAJOR_HEADERS)
        hdrs["Host"] = "loginbp.ppmainecoonghj.com"
        hdrs["X-GA-SV"] = str(int(time.time()))
        for _ in range(retries):
            try:
                r = self.session.post(Config.URL_NEWBIE_CHOICE, headers=hdrs, data=enc, timeout=REQ_TIMEOUT, verify=False)
                if r.status_code == 200:
                    return True
            except Exception:
                pass
        return False

    def send_choose_region(self, jwt: str, region: str = "BD", retries: int = 2) -> bool:
        for _ in range(retries):
            try:
                return _post_choose_region(self.session, jwt, region, self.client_ip)
            except Exception:
                time.sleep(0.2)
        return False

    def major_login(self, payload: bytes, login_url: str, release_version: str, retries: int = 2) -> Optional[Dict[str, Any]]:
        url = f"{login_url.rstrip('/')}/MajorLogin"
        hdrs = dict(MAJOR_HEADERS)
        hdrs["Host"] = login_url.replace("https://", "").replace("http://", "").split("/")[0]
        hdrs["ReleaseVersion"] = str(release_version)
        hdrs["X-GA-SV"] = str(int(time.time()))
        for _ in range(retries):
            try:
                r = self.session.post(url, headers=hdrs, data=payload, verify=False, timeout=REQ_TIMEOUT)
                if r.status_code == 200 and len(r.content) >= 40:
                    for off in (0, 64, 48, 32, 16, 8):
                        if off < len(r.content):
                            cand = decode_protobuf_dict(r.content[off:])
                            if cand and ("8" in cand or 8 in cand):
                                cand["__RAW_HEX__"] = r.content.hex()
                                cand["__OFFSET__"] = off
                                return cand
            except Exception:
                pass
        return None

    def get_login_data(self, payload: bytes, jwt_token: str, server_url: str, release_version: str) -> Optional[Dict[str, Any]]:
        base = _clean_base_url(server_url)
        hdrs = dict(MAJOR_HEADERS)
        hdrs["Host"] = base.replace("https://", "").replace("http://", "").split("/")[0]
        hdrs["Authorization"] = f"Bearer {jwt_token}"
        hdrs["ReleaseVersion"] = str(release_version)
        hdrs["X-GA-SV"] = str(int(time.time()))
        try:
            r = self.session.post(f"{base}/GetLoginData", headers=hdrs, data=payload, verify=False, timeout=REQ_TIMEOUT)
            if r.status_code == 200 and len(r.content) >= 20:
                for off in (0, 64, 48, 32, 16, 8):
                    if off < len(r.content):
                        cand = decode_protobuf_dict(r.content[off:])
                        if cand:
                            return cand
        except Exception:
            pass
        return None

    def client_call(self, endpoint: str, payload: bytes, jwt: str,
                    server_url: str, release_version: str = Config.RELEASE_VERSION) -> Tuple[int, bytes]:
        base = _clean_base_url(server_url)
        if not base:
            return 0, b""
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        url = f"{base}{path}"
        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        headers = {
            "Host": host,
            "User-Agent": Config.EQUIP_UA,
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {jwt}",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "ReleaseVersion": str(release_version),
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": Config.EQUIP_UNITY_VERSION,
        }
        apply_ip_headers(headers, self.client_ip)
        try:
            r = self.session.post(url, headers=headers, data=payload, verify=False, timeout=REQ_TIMEOUT)
            return r.status_code, r.content
        except Exception:
            return 0, b""

    # ── 3rd-Script Bio + 7-Step Equip Methods ──
    def post_endpoint(self, endpoint: str, fields: dict, jwt: str,
                      server_url: str, region: str = "BD",
                      retries: int = 2) -> Tuple[bool, Optional[dict], int, bytes]:
        if not jwt:
            return False, None, 0, b""
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        body = aes_encrypt(create_proto(fields), REGISTER_AES_KEY, REGISTER_AES_IV)

        last_status = 0
        last_raw = b""
        for base in self._candidate_bases(server_url, region):
            for attempt in range(1, retries + 1):
                st, raw = self.client_call(path, body, jwt, base, Config.RELEASE_VERSION)
                last_status, last_raw = st, raw
                if st == 200:
                    return True, decode_response_proto(raw), st, raw
                if attempt < retries:
                    time.sleep(0.15 * attempt)
        return False, None, last_status, last_raw

    def change_bio(self, jwt: str, server_url: str, region: str = "BD",
                   bio_text: Optional[str] = None, retries: int = 2) -> Tuple[bool, str]:
        target_bio = bio_text if bio_text is not None else Config.BIO_TEXT
        attempts = [target_bio] + [t for t in Config.BIO_FALLBACKS if t != target_bio]
        for text in attempts:
            fields = {5: "", 6: "", 8: str(text), 9: 1, 11: "", 12: "", 16: ""}
            ok, dec, _status, raw = self.post_endpoint(
                "/UpdateSocialBasicInfo", fields, jwt, server_url, region=region, retries=retries
            )
            if ok:
                applied = str(text)
                if isinstance(dec, dict):
                    inner = dec.get(1)
                    if isinstance(inner, dict):
                        got = str(inner.get(9, "") or "")
                        if got:
                            applied = got
                return True, applied
            body_txt = (raw or b"").decode("utf-8", errors="ignore")
            if any(code in body_txt for code in ("INVALID_TOKEN", "EXPIRED", "BANNED")):
                return False, ""
        return False, ""

    def set_custom_bio(self, jwt: str, server_url: str, release_version: str,
                       bio_text: str, retries: int = 2) -> Tuple[bool, Optional[str]]:
        ok, txt = self.change_bio(jwt, server_url, bio_text=bio_text, retries=retries)
        return ok, (txt if ok else None)

    def choose_emote(self, jwt: str, server_url: str, release_version: str = Config.RELEASE_VERSION,
                     emote_id: Optional[int] = None, region: str = "BD") -> Tuple[bool, int]:
        eid = int(emote_id if emote_id is not None else Config.EMOTE_ID)
        ok, _dec, _st, _raw = self.post_endpoint("/ChooseEmote", {6: {1: 1, 2: eid}}, jwt, server_url, region=region)
        return ok, eid

    def give_account_newbie_roles(self, jwt: str, server_url: str, region: str = "BD",
                                  role_id: Optional[int] = None) -> bool:
        rid = int(role_id if role_id is not None else Config.NEWBIE_ROLE_ID)
        ok, _dec, _st, _raw = self.post_endpoint("/GiveAccountNewbieRoles", {1: rid}, jwt, server_url, region=region)
        return ok

    def claim_avatar_proficiency_award(self, jwt: str, server_url: str, region: str = "BD",
                                       avatar_id: Optional[int] = None) -> bool:
        aid = int(avatar_id if avatar_id is not None else Config.PROFICIENCY_AVATAR_ID)
        ok, _dec, _st, _raw = self.post_endpoint(
            "/ClaimAvatarProficiencyAward", {1: aid, 2: 1}, jwt, server_url, region=region
        )
        return ok

    def choose_head_pic(self, jwt: str, server_url: str, release_version: str = Config.RELEASE_VERSION,
                        head_id: Optional[int] = None, region: str = "BD") -> Tuple[bool, int]:
        hid = int(head_id if head_id is not None else Config.AVATAR_ID)
        ok, _dec, _st, _raw = self.post_endpoint("/ChooseHeadPic", {1: hid}, jwt, server_url, region=region)
        return ok, hid

    def select_preset_loadout(self, jwt: str, server_url: str, release_version: str = Config.RELEASE_VERSION,
                              char_id: Optional[int] = None, region: str = "BD") -> Tuple[bool, int]:
        cid = int(char_id if char_id is not None else Config.CHARACTER_ID)
        fields = {
            1: {1: cid},
            2: {1: cid, 2: {0: ""}, 3: {88: "c6258a20"}, 4: {0: 0}},
            6: {1: {1: 1, 2: 101000011, 3: {1: 3, 2: 4106}, 6: "PRESET 1"}},
            11: 1,
        }
        ok, _dec, _st, _raw = self.post_endpoint("/SelectPresetLoadout", fields, jwt, server_url, region=region)
        return ok, cid

    def claim_fresh_signin_rewards(self, jwt: str, server_url: str, region: str = "BD") -> Tuple[bool, str]:
        ok, dec, _st, _raw = self.post_endpoint("/ClaimFreshSigninRewards", {1: 1}, jwt, server_url, region=region)
        bag_id = ""
        if ok and isinstance(dec, dict):
            try:
                bag_id = str(dec[1][1][1])
            except Exception:
                bag_id = ""
        return ok, bag_id

    def choose_game_bag_show(self, jwt: str, server_url: str, bag_id: str, region: str = "BD") -> bool:
        if not bag_id:
            return False
        ok, _dec, _st, _raw = self.post_endpoint("/ChooseGameBagShow", {1: str(bag_id)}, jwt, server_url, region=region)
        return ok

    def run_bio_and_equip(self, jwt: str, server_url: str, region: str = "BD",
                          bio_text: Optional[str] = None) -> dict:
        bio_ok, bio_applied = self.change_bio(jwt, server_url, region=region, bio_text=bio_text)
        emote_ok, emote_id = self.choose_emote(jwt, server_url, region=region)
        newbie_roles_ok = self.give_account_newbie_roles(jwt, server_url, region=region)
        proficiency_ok = self.claim_avatar_proficiency_award(jwt, server_url, region=region)
        avatar_ok, avatar_id = self.choose_head_pic(jwt, server_url, region=region)
        char_ok, char_id = self.select_preset_loadout(jwt, server_url, region=region)
        signin_ok, bag_id = self.claim_fresh_signin_rewards(jwt, server_url, region=region)
        bag_show_ok = self.choose_game_bag_show(jwt, server_url, bag_id, region=region) if bag_id else False

        return {
            "bio": bio_applied if bio_ok else "",
            "bio_status": bio_ok,
            "emote_id": emote_id,
            "avatar_id": avatar_id,
            "character_id": char_id,
            "bag_id": bag_id,
            "equip_status": {
                "bio": bio_ok,
                "emote": emote_ok,
                "newbie_roles": newbie_roles_ok,
                "proficiency_award": proficiency_ok,
                "avatar": avatar_ok,
                "character": char_ok,
                "signin_rewards": signin_ok,
                "bag_show": bag_show_ok,
            },
        }


# ==================== COMBINED ACCOUNT CREATOR ====================
def create_guest_account(
    region: str = "BD",
    name_prefix: Optional[str] = None,
    password_prefix: Optional[str] = None,
    custom_password: Optional[str] = None,
    active_mode: bool = True,
    bio_text: Optional[str] = None,
) -> dict:
    reg = str(region or "BD").upper()
    lang = _lang_for(reg)
    password = custom_password or build_password(prefix=password_prefix or PASSWORD_PREFIX)
    name = build_nickname(name_prefix or Config.NICK_PREFIX)

    _NEON_UI.set_flow(0, f"Guest Reg ({name})")
    uid, device_id, assigned_name, reg_acc_id, used_mbase, access_token, open_id = _register_global_direct(
        reg, password, name
    )
    _NEON_UI.set_flow(1, f"OAuth Ready ({uid})")

    ml_info, mip, used_prof = _majorlogin_lock(
        access_token, open_id, lang, reg, device_id,
        preferred_mbase=used_mbase, bind_region=reg,
    )
    _NEON_UI.set_flow(2, "MajorLogin OK")

    acc_id = ml_info["account_id"] or reg_acc_id or ""
    mjwt = ml_info["jwt"]
    lock = ml_info["lock_region"] or reg
    client_url = region_client(reg)

    _save_device_entry(uid, device_id, mip)
    _save_device_entry(open_id, device_id, mip)

    level = 1
    exp = 0
    final_nick = assigned_name or name
    func_addrs = "" if reg == "IND" else "202.81.106.94:39699"
    info_addrs = "" if reg == "IND" else "202.81.106.13:39801"

    if active_mode:
        _NEON_UI.set_flow(2, f"LoginData ({acc_id})")
        try:
            ld = _post_getlogindata(
                mjwt, open_id, lang, reg, device_id, used_prof,
                client_ip=mip, server_url=ml_info.get("server_url") or client_url,
            )
            if ld.get("base_used"):
                client_url = ld["base_used"]
            if ld.get("account_id"):
                acc_id = ld["account_id"]
            if ld.get("nickname"):
                final_nick = ld["nickname"]
            level = ld.get("level", 2)
            exp = ld.get("exp", 48)
            if ld.get("functional_addrs"):
                func_addrs = ld["functional_addrs"]
            if ld.get("informational_addrs"):
                info_addrs = ld["informational_addrs"]
        except Exception:
            level = 2
            exp = 48

    _NEON_UI.set_flow(3, f"Equipping ({acc_id})")
    equip_client = GarenaClient(client_ip=mip)
    try:
        equip_res = equip_client.run_bio_and_equip(mjwt, client_url, region=reg, bio_text=bio_text)
    except Exception:
        equip_res = {
            "bio": "", "bio_status": False,
            "emote_id": Config.EMOTE_ID, "avatar_id": Config.AVATAR_ID,
            "character_id": Config.CHARACTER_ID, "bag_id": "", "equip_status": {},
        }
    finally:
        try:
            equip_client.session.close()
        except Exception:
            pass

    ts = now_str()
    return {
        "provider": BRAND_NAME,
        "uid": str(uid),
        "password": password,
        "account_id": str(acc_id),
        "name": final_nick,
        "nickname": final_nick,
        "region": reg,
        "lock_region": lock,
        "date_created": ts,
        "created_at": ts,
        "jwt_token": mjwt,
        "server_url": region_client(reg),
        "login_url": used_mbase,
        "client_url": region_client(reg),
        "functional_addrs": func_addrs,
        "informational_addrs": info_addrs,
        "online_ip": func_addrs,
        "chat_ip": info_addrs,
        "open_id": open_id,
        "access_token": access_token,
        "device_id": device_id,
        "account_ip": mip,
        "server_time": ml_info.get("server_time", int(time.time())),
        "aes_ak": ml_info.get("aes_ak", ""),
        "iv_i": ml_info.get("iv_i", ""),
        "activation": bool(active_mode),
        "activated": bool(active_mode),
        "status": "ACTIVE" if active_mode else "NON-ACTIVE",
        "password_source": "custom" if custom_password else "generated",
        "level": level,
        "exp": exp,
        "bio": equip_res.get("bio", ""),
        "bio_status": equip_res.get("bio_status", False),
        "avatar_id": equip_res.get("avatar_id"),
        "character_id": equip_res.get("character_id"),
        "emote_id": equip_res.get("emote_id"),
        "bag_id": equip_res.get("bag_id", ""),
        "equip_status": equip_res.get("equip_status", {}),
    }


def create_one(
    region: str = "BD",
    stop_evt=None,
    prefix: str = "SPIDER",
    custom_password: Optional[str] = None,
    output_filename: Optional[str] = None,
    active_mode: bool = True,
    bio_text: Optional[str] = None,
    max_attempts: int = MAX_RETRIES,
) -> Optional[dict]:
    reg = str(region or "BD").upper()
    for attempt in range(1, max(1, int(max_attempts)) + 1):
        if stop_evt is not None and stop_evt.is_set():
            return None
        try:
            acc = create_guest_account(
                region=reg,
                name_prefix=prefix,
                password_prefix=prefix,
                custom_password=custom_password,
                active_mode=active_mode,
                bio_text=bio_text,
            )
            _throttle_clear()
            _save_account_record(acc, output_filename)
            _NEON_UI.push_ok(acc)
            return acc
        except Exception as e:
            time.sleep(_throttle_pause(e) or 0.35)
    return None


def generate_batch(
    count: int,
    region: str = "BD",
    workers: int = WORKER_COUNT,
    stop_evt=None,
    prefix: str = "SPIDER",
    active_mode: bool = True,
    bio_text: Optional[str] = None,
    output_filename: Optional[str] = None,
    callback=None,
) -> list:
    results: List[dict] = []
    res_lock = threading.Lock()
    all_mode = str(region or "").strip().upper() == "ALL"

    def _log(msg: str):
        if callback:
            with _PRINT_LOCK:
                try:
                    callback(msg)
                except Exception:
                    pass
        _emit(msg)

    base = list(ALL_SERVERS) if all_mode else [str(region or "BD").upper()]
    targets = [base[i % len(base)] for i in range(max(0, int(count)))]
    max_workers = max(1, min(int(workers) or WORKER_COUNT, 120))
    _NEON_UI.start(total=len(targets) or 1, region=region, workers=max_workers)

    def _slot(idx: int, reg: str) -> Optional[dict]:
        for attempt in range(1, MAX_RETRIES + 1):
            if stop_evt is not None and stop_evt.is_set():
                return None
            try:
                acc = create_guest_account(
                    region=reg,
                    name_prefix=prefix,
                    password_prefix=prefix,
                    active_mode=active_mode,
                    bio_text=bio_text,
                )
                _throttle_clear()
                _save_account_record(acc, output_filename)
                _NEON_UI.push_ok(acc)
                return acc
            except Exception as e:
                time.sleep(_throttle_pause(e) or 0.25)
        return None

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [pool.submit(_slot, idx + 1, reg) for idx, reg in enumerate(targets)]
            for fut in as_completed(futs):
                try:
                    acc = fut.result()
                    if acc:
                        with res_lock:
                            results.append(acc)
                except Exception:
                    pass
    finally:
        _NEON_UI.stop()

    return results[:count]


# ==================== SPIDER COMPATIBILITY CLASS ====================
class AccountGenerator:
    @classmethod
    def create_one(
        cls,
        region: str = "BD",
        prefix: str = "SPIDER",
        session: Optional[requests.Session] = None,
        custom_password: Optional[str] = None,
        output_filename: Optional[str] = None,
        active_mode: bool = True,
        bio_text: Optional[str] = None,
        stop_evt=None,
        **kwargs,
    ) -> Optional[Dict[str, Any]]:
        return create_one(
            region=region,
            stop_evt=stop_evt,
            prefix=prefix,
            custom_password=custom_password,
            output_filename=output_filename,
            active_mode=active_mode,
            bio_text=bio_text,
            max_attempts=MAX_RETRIES,
        )

    @classmethod
    def generate_batch(
        cls,
        count: int = 4,
        region: str = "IND",
        prefix: str = "SPIDER",
        active_mode: bool = True,
        callback=None,
        bio_text: Optional[str] = None,
        output_filename: Optional[str] = None,
        stop_evt=None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        return generate_batch(
            count=count,
            region=region,
            workers=WORKER_COUNT,
            stop_evt=stop_evt,
            prefix=prefix,
            active_mode=active_mode,
            bio_text=bio_text,
            output_filename=output_filename,
            callback=callback,
        )


if __name__ == "__main__":
    if os.name == "nt":
        os.system("")
    print("\033[38;2;0;229;255m" + "=" * 64 + "\033[0m")
    print("\033[1;38;2;192;132;252m  AGS NEON GEN — FLOW ENGINE + BIO & EQUIP\033[0m")
    print("\033[38;2;0;229;255m" + "=" * 64 + "\033[0m")

    res = AccountGenerator.generate_batch(
        count=4,
        region="IND",
        prefix="SPIDER",
        active_mode=True,
        callback=None,
    )
    print(f"\nCompleted! Generated {len(res)} accounts.")
    for r in res:
        eq = r.get("equip_status") or {}
        eq_ok = sum(1 for v in eq.values() if v)
        print(
            f"UID: {r['uid']} | Pass: {r['password']} | ID: {r['account_id']} | "
            f"Name: {r['name']} | Lock: {r.get('lock_region')} | "
            f"Bio: {'OK' if r.get('bio_status') else 'NO'} | "
            f"Equip: {eq_ok}/{len(eq)} | Bag: {r.get('bag_id') or '-'}"
        )
