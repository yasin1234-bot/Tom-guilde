"""
Headless bridge between the Android app and the new CGU/JXE bot engine.

Kotlin calls:
    run(server, bots, guild_id, log_file, data_dir, options_json)  blocks while the bots run
    stop()                                                         asks the running engine to end

options_json may contain:
    {"reuse_uids": ["uid", ...], "force_new": false, "squad_id": "..."}


The new engine normally starts an aiohttp website.  This bridge does not start
that website; it calls main.create_four_accounts() directly, keeps the engine
workers alive, and writes a live_status.json snapshot for the Android UI.

Everything the engine prints is redirected to log_file.  All writable engine
files are redirected to data_dir because the Python source folder is read-only
inside the APK.
"""
import asyncio
import builtins
import json
import os
import re
import sys
import threading
import time
import traceback

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

# Modules that keep loop-bound state.  They are dropped before every START so a
# new run gets fresh asyncio locks, caches and worker maps.
_ENGINE_MODULES = ("main", "br_engine", "guest_generator")

# The new engine supports these regions.  The UI uses the same list.
_SUPPORTED_SERVERS = {"BD", "IND", "ID", "ME", "PK", "VN", "TH", "BR", "NA"}

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\].*?\x07|\r")
_BRAND = re.compile(r"\bCGU\b|\bJXE\b")

_state_lock = threading.Lock()
_loop = None
_stop_requested = False
_last_snapshot = {}


def _clean(text):
    text = _ANSI.sub("", str(text))
    text = _BRAND.sub("BLITZ", text)
    # Display-only fallback names from the new engine.
    text = text.replace("STAR_", "@ai3bo_")
    return text.rstrip()


class _LogFile:
    """Stand-in for stdout/stderr: writes cleaned, complete lines to the log file."""

    def __init__(self, path):
        self._f = open(path, "a", buffering=1, encoding="utf-8", errors="replace")
        self._pending = ""
        self._lock = threading.Lock()

    def write(self, text):
        if not text:
            return 0
        with self._lock:
            if self._f.closed:
                return 0
            self._pending += text
            while "\n" in self._pending:
                line, self._pending = self._pending.split("\n", 1)
                cleaned = _clean(line)
                if cleaned:
                    self._f.write(cleaned + "\n")
            self._f.flush()
        return len(text)

    def flush(self):
        with self._lock:
            if not self._f.closed:
                self._f.flush()

    def isatty(self):
        return False

    def close(self):
        with self._lock:
            if self._f.closed:
                return
            if self._pending.strip():
                cleaned = _clean(self._pending)
                if cleaned:
                    self._f.write(cleaned + "\n")
            self._pending = ""
            self._f.close()


def _import_engine():
    """Import the engine without letting its import-time makedirs fail."""
    real_makedirs = os.makedirs

    def tolerant_makedirs(name, mode=0o777, exist_ok=False):
        try:
            return real_makedirs(name, mode, exist_ok)
        except OSError:
            return None

    os.makedirs = tolerant_makedirs
    try:
        import main as main_mod
        import br_engine as br_mod
        import guest_generator as gg_mod
    finally:
        os.makedirs = real_makedirs
    return main_mod, br_mod, gg_mod


def _redirect_data_files(main_mod, br_mod, gg_mod, data_dir):
    os.makedirs(data_dir, exist_ok=True)
    teams_dir = os.path.join(data_dir, "teams")
    os.makedirs(teams_dir, exist_ok=True)

    # Any function that still builds a path from CURRENT_DIR should use the
    # writable app data directory.
    for mod in (main_mod, br_mod, gg_mod):
        if hasattr(mod, "CURRENT_DIR"):
            mod.CURRENT_DIR = data_dir

    main_files = {
        "ACCOUNTS_FILE": "accounts.json",
        "TOKEN_CACHE_FILE": "token_cache.json",
        "DEVICES_FILE": "devices.json",
        "GLORY_FILE": "glory.json",
        "CLAN_HISTORY_FILE": "clan_history.json",
        "USERS_FILE": "users.json",
        "COUPONS_FILE": "coupons.json",
        "NOTICES_FILE": "notices.json",
    }
    for attr, name in main_files.items():
        if hasattr(main_mod, attr):
            setattr(main_mod, attr, os.path.join(data_dir, name))
    main_mod.TEAMS_DIR = teams_dir

    br_files = {
        "ACCOUNTS_FILE": "accounts.json",
        "TOKEN_CACHE_FILE": "token_cache.json",
        "DEVICES_FILE": "devices.json",
        "CLAN_STATE_FILE": "clan_state.json",
        "GLORY_FILE": "glory.json",
    }
    for attr, name in br_files.items():
        if hasattr(br_mod, attr):
            setattr(br_mod, attr, os.path.join(data_dir, name))
    br_mod.TEAMS_DIR = teams_dir

    # guest_generator has its own module-level paths and a Config class.
    gg_mod.ACCOUNTS_FILE = os.path.join(data_dir, "accounts.json")
    gg_mod.DEVICES_FILE = os.path.join(data_dir, "devices.json")
    try:
        gg_mod.Config.ACCOUNTS_FILE = gg_mod.ACCOUNTS_FILE
    except Exception:
        pass

    # main.py's region pool helper builds paths from CURRENT_DIR (patched above)
    # and the team memo may still contain pre-clear data.
    try:
        main_mod._invalidate_teams_memo()
    except Exception:
        pass


def _prepare_session(main_mod, data_dir):
    """Clear only per-run team files; keep saved accounts, tokens and history."""
    teams_dir = getattr(main_mod, "TEAMS_DIR", os.path.join(data_dir, "teams"))
    if os.path.isdir(teams_dir):
        for name in os.listdir(teams_dir):
            if name.startswith("group_") and name.endswith(".json"):
                try:
                    os.remove(os.path.join(teams_dir, name))
                except OSError:
                    pass
    try:
        main_mod._invalidate_teams_memo()
    except Exception:
        pass

    for stale in ("live_status.json", "guild_glory.json"):
        path = os.path.join(data_dir, stale)
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass


def _write_json(path, payload):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _load_saved_accounts(main_mod, region):
    """Saved app accounts for this region, newest first.

    These are the rows shown on the ACCOUNTS screen. A normal STOP/START must
    reconnect them instead of creating new guests; only deleted/failed entries
    fall through to the region pool or the generator.
    """
    path = getattr(main_mod, "ACCOUNTS_FILE", "")
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    if not isinstance(data, list):
        return []

    wanted = str(region or "").strip().upper()
    saved = []
    # accounts.json appends new records, so reversed() is newest-first.
    for entry in reversed(data):
        if not isinstance(entry, dict):
            continue
        uid = str(entry.get("uid") or "").strip()
        password = str(entry.get("password") or "").strip()
        acc_region = str(entry.get("region") or "").strip().upper()
        if not uid or not password:
            continue
        if wanted and acc_region and acc_region != wanted:
            continue
        saved.append(dict(entry, uid=uid, password=password, region=acc_region or wanted))
    return saved


def _load_saved_accounts_by_uids(main_mod, region, uids):
    """Return only the requested saved UIDs, preserving the group's order."""
    wanted = [str(u or "").strip() for u in (uids or [])]
    wanted = [u for u in wanted if u]
    if not wanted:
        return []
    saved = _load_saved_accounts(main_mod, region)
    by_uid = {str(a.get("uid") or ""): a for a in saved}
    out = []
    seen = set()
    for uid in wanted:
        if uid in seen:
            continue
        seen.add(uid)
        acc = by_uid.get(uid)
        if acc:
            out.append(acc)
    return out


def _pending_replacements_file(main_mod):
    path = getattr(main_mod, "ACCOUNTS_FILE", "")
    if not path:
        return ""
    return os.path.join(os.path.dirname(path), "pending_replacements.json")


def _load_pending_replacements(main_mod):
    """How many deleted slots must be replaced with fresh accounts per region."""
    path = _pending_replacements_file(main_mod)
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for key, value in data.items():
        try:
            count = int(value)
        except Exception:
            continue
        if count > 0:
            out[str(key).strip().upper()] = count
    return out


def _clear_pending_replacements(main_mod, region):
    path = _pending_replacements_file(main_mod)
    if not path or not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return
    if not isinstance(data, dict):
        return
    key = str(region or "").strip().upper()
    if key in data:
        data.pop(key, None)
        try:
            _write_json(path, data)
        except Exception:
            pass


def _team_bot_status(bot_state, account):
    auid = str(account.get("uid") or "")
    gid = str(account.get("account_id") or auid)
    live = bot_state.get_account(auid) or bot_state.get_account(gid)
    status = str(live.get("status") or "CONNECTING").upper()
    return auid, gid, live, status


def _build_snapshot(main_mod, br_mod, region, clan_id, requested_bots, error=""):
    now = int(time.time())
    bot_state = main_mod.bot_state

    guild = {
        "clan_id": str(clan_id or ""),
        "clan_name": "",
        "captain_uid": 0,
        "captain_name": "",
        "region": str(region or "").upper(),
        "level": 0,
        "member_count": 0,
        "capacity": 0,
        "total_glory": 0,
        "weekly_glory": 0,
        "initial_total_glory": 0,
        "initial_weekly_glory": 0,
        "total_gained": 0,
        "weekly_gained": 0,
        "sync_ok": False,
        "updated_at": 0,
    }
    member_glory = {}
    initial_member_glory = {}
    clan_hist = {}

    if clan_id and str(clan_id) != "0":
        try:
            clan_hist = main_mod._load_clan_history().get(str(clan_id), {}) or {}
            info = main_mod._clan_info_cache.get(str(clan_id), {}).get("data") or {}
            if not info:
                info = clan_hist.get("last_info") or {}
            cur_t = int(info.get("total_glory") or 0)
            cur_w = int(info.get("weekly_glory") or 0)
            init_t = int(info.get("initial_total_glory") or clan_hist.get("initial_total_glory") or 0)
            init_w = int(info.get("initial_weekly_glory") or clan_hist.get("initial_weekly_glory") or 0)
            try:
                resolved_w = int(main_mod._resolve_weekly_baseline(clan_hist, cur_t, cur_w) or 0)
                if resolved_w > 0:
                    init_w = resolved_w
            except Exception:
                pass
            locked_w = bool(clan_hist.get("weekly_baseline_locked"))
            guild.update({
                "clan_id": str(info.get("clan_id") or clan_id),
                "clan_name": str(info.get("clan_name") or ""),
                "captain_uid": int(info.get("captain_uid") or 0),
                "captain_name": str(info.get("captain_name") or (clan_hist.get("last_info") or {}).get("captain_name") or ""),
                "region": str(info.get("region") or region or "").upper(),
                "level": int(info.get("level") or 0),
                "member_count": int(info.get("member_count") or 0),
                "capacity": int(info.get("capacity") or 0),
                "total_glory": cur_t,
                "weekly_glory": cur_w,
                "initial_total_glory": init_t,
                "initial_weekly_glory": init_w,
                "total_gained": max(0, cur_t - init_t) if init_t > 0 else 0,
                "weekly_gained": (
                    max(0, cur_w - init_w)
                    if (locked_w or init_w > 0 or (init_t > 0 and cur_t >= init_t))
                    else 0
                ),
                "sync_ok": bool(info.get("sync_ok")),
                "updated_at": int(info.get("updated_at") or 0),
            })
            member_glory = dict(clan_hist.get("member_glory") or {})
            initial_member_glory = dict(clan_hist.get("initial_member_glory") or {})
        except Exception:
            pass

    teams = []
    try:
        teams = main_mod.load_all_team_files()
    except Exception:
        teams = []

    bots = []
    total_matches = 0
    total_active = 0
    group_glory = 0
    group_gained = 0
    online = 0
    in_guild_count = 0

    for team in teams:
        played_for_team = []
        active_for_team = []
        for account in team.get("accounts", []):
            auid, gid, live, status = _team_bot_status(bot_state, account)
            mg = int(member_glory.get(gid) or member_glory.get(auid) or 0)
            img = int(initial_member_glory.get(gid) or initial_member_glory.get(auid) or 0)
            gained = max(0, mg - img) if img > 0 else mg
            in_guild = (gid in member_glory) or (auid in member_glory)
            played = int(live.get("matches_played", live.get("matches", 0)) or 0)
            active = int(live.get("active_matches", 0) or 0)
            if not live.get("is_paused") and any(
                k in status for k in ("ONLINE", "IN_MATCH", "SEARCHING", "IN_TEAM", "JOINING", "CONNECTING")
            ):
                online += 1
            if in_guild:
                in_guild_count += 1
            group_glory += mg
            group_gained += gained
            played_for_team.append(played)
            active_for_team.append(active)
            bots.append({
                "uid": gid,
                "auth_uid": auid,
                "name": str(live.get("nickname") or account.get("nickname") or "@ai3bo_" + auid[-4:]),
                "status": status,
                "in_guild": bool(in_guild),
                "clan_glory": mg,
                "start_glory": img,
                "gained_glory": gained,
                "weekly_glory": mg,
                "matches_played": played,
                "active_matches": active,
                "last_match_time": str(live.get("last_match_time") or "Ready"),
                "level": int(live.get("level") or account.get("level") or 1),
            })
        total_matches += max(played_for_team) if played_for_team else 0
        total_active += max(active_for_team) if active_for_team else 0

    meta = getattr(bot_state, "create_meta", {}) or {}
    creating = bool(getattr(bot_state, "creating", False) or meta.get("active"))
    stage = str(meta.get("stage_text") or ("Running" if teams else "Starting..."))

    return {
        "ok": not bool(error),
        "running": True,
        "creating": creating,
        "stage": stage,
        "region": str(region or "").upper(),
        "clan_id": str(clan_id or ""),
        "updated_at": now,
        "requested_bots": int(requested_bots),
        "guild": guild,
        "totals": {
            "bots": len(bots),
            "online": online,
            "in_guild": in_guild_count,
            "matches": total_matches,
            "active_matches": total_active,
            "group_glory": group_glory,
            "group_glory_gained": group_gained,
        },
        "bots": bots,
        "error": str(error or ""),
    }


async def _status_loop(main_mod, br_mod, data_dir, region, clan_id, requested_bots):
    global _last_snapshot
    status_path = os.path.join(data_dir, "live_status.json")
    last_error = ""
    while True:
        try:
            # Refresh guild info through the engine's own cached endpoint.
            if clan_id and str(clan_id) != "0":
                try:
                    await asyncio.wait_for(
                        main_mod.fetch_clan_info_live(str(clan_id), region=region, force=False),
                        timeout=12.0,
                    )
                except Exception:
                    pass
            snap = _build_snapshot(main_mod, br_mod, region, clan_id, requested_bots)
            _last_snapshot = snap
            _write_json(status_path, snap)
            last_error = ""
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            if msg != last_error:
                print(f"[SYS] live status error: {msg}", flush=True)
                last_error = msg
            try:
                snap = _build_snapshot(main_mod, br_mod, region, clan_id, requested_bots, error=msg)
                _last_snapshot = snap
                _write_json(status_path, snap)
            except Exception:
                pass
        await asyncio.sleep(2.5)


async def _launch_squads(main_mod, br_mod, region, clan_id, bots, options=None):
    options = options or {}
    force_new = bool(options.get("force_new"))
    selected_uids = options.get("reuse_uids") or []
    total = int(bots)
    remaining = total

    if force_new:
        # NEW toggle: never touch a saved group or the readymade pool.
        saved_pool = []
        reuse_budget = 0
        forced = 0
        print(
            "[SYS] Fresh group mode · saved accounts and region pool skipped.",
            flush=True,
        )
    elif selected_uids:
        # REUSE/group start: use exactly this group's UIDs.  Missing slots fall
        # through to the pool/generator without stealing accounts from another
        # saved group.
        saved_pool = _load_saved_accounts_by_uids(main_mod, region, selected_uids)
        reuse_budget = len(saved_pool)
        forced = 0
        print(
            f"[SYS] Selected group · {len(saved_pool)} saved account(s) for "
            f"{str(region).upper()} will be reused.",
            flush=True,
        )
    else:
        # Legacy fallback when no group metadata was sent.
        saved_pool = _load_saved_accounts(main_mod, region)
        pending = _load_pending_replacements(main_mod).get(str(region).upper(), 0)
        forced = max(0, min(int(pending), total))
        reuse_budget = max(0, total - forced)
        if saved_pool:
            print(
                f"[SYS] Found {len(saved_pool)} saved account(s) for {str(region).upper()} — reusing them.",
                flush=True,
            )
        if forced:
            print(
                f"[SYS] {forced} deleted slot(s) will get a fresh account on this start.",
                flush=True,
            )

    launched = 0
    while remaining > 0:
        count = min(4, remaining)
        reuse_now = saved_pool[:reuse_budget]
        print(
            f"[SYS] Launching squad {total - remaining + 1} · {count} bot(s) for guild {clan_id or '-'}",
            flush=True,
        )
        accounts = await main_mod.create_four_accounts(
            region,
            str(clan_id or "0"),
            count=count,
            password_prefix="@ai3bo",
            reuse_accounts=reuse_now,
            force_new=force_new,
        )
        if not accounts:
            print("[ERR] Squad creation returned no accounts.", flush=True)
            break
        # Never hand the same saved account to a second squad in this run.
        used = {str(a.get("uid") or "") for a in accounts}
        used |= {str(a.get("account_id") or "") for a in accounts}
        offered = {str(a.get("uid") or "") for a in reuse_now}
        reuse_budget = max(0, reuse_budget - len(offered & used))
        saved_pool = [a for a in saved_pool if str(a.get("uid") or "") not in used]
        launched += len(accounts)
        remaining -= len(accounts)
        if len(accounts) < count:
            # Do not spin forever if Garena rejected every account.
            break

    # The deleted slots were filled; the next normal START reuses everything again.
    if forced and launched >= total:
        _clear_pending_replacements(main_mod, region)


async def _run_session(region, bots, clan_id, log_file, data_dir, options):
    global _last_snapshot
    main_mod = br_mod = gg_mod = None
    status_task = None
    try:
        for name in _ENGINE_MODULES:
            sys.modules.pop(name, None)

        main_mod, br_mod, gg_mod = _import_engine()
        _redirect_data_files(main_mod, br_mod, gg_mod, data_dir)
        _prepare_session(main_mod, data_dir)

        # A fresh BotState for this START; main.py and br_engine.py share it.
        main_mod.bot_state = main_mod.BotState()
        br_mod.set_bot_state(main_mod.bot_state)

        # The new engine is built around 4-bot squads.  For 1-3 bots we let the
        # single squad use its real size; for 4+ every squad is a full squad.
        squad_size = 4 if int(bots) >= 4 else int(bots)
        for mod in (main_mod, br_mod):
            mod.TEAM_BOTS = squad_size
            mod.TEAM_SIZE = squad_size

        _last_snapshot = {}
        status_task = asyncio.create_task(
            _status_loop(main_mod, br_mod, data_dir, region, str(clan_id or ""), int(bots))
        )
        await _launch_squads(main_mod, br_mod, region, str(clan_id or "0"), int(bots), options)
        print("[SYS] All requested squads launched. Bots are running.", flush=True)
        await status_task
    finally:
        if status_task is not None:
            status_task.cancel()
            try:
                await status_task
            except BaseException:
                pass
        if main_mod is not None:
            try:
                client = getattr(main_mod, "_APP_HTTP_CLIENT", None)
                if client is not None:
                    await client.aclose()
            except Exception:
                pass
            try:
                snap = dict(_last_snapshot) if _last_snapshot else _build_snapshot(
                    main_mod, br_mod, region, clan_id, bots
                )
                snap["running"] = False
                snap["creating"] = False
                snap["stage"] = "Session ended"
                snap["updated_at"] = int(time.time())
                _write_json(os.path.join(data_dir, "live_status.json"), snap)
            except Exception:
                pass


def _cancel_all_tasks(loop):
    for task in asyncio.all_tasks(loop):
        task.cancel()


def _close_loop(loop):
    try:
        pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.wait(pending, timeout=5))
        loop.run_until_complete(loop.shutdown_asyncgens())
    except Exception:
        pass
    finally:
        loop.close()


def run(server: str, bots: int, guild_id: str, log_file: str, data_dir: str = "", options_json: str = ""):
    global _loop, _stop_requested

    server = str(server or "").strip().upper()
    if server not in _SUPPORTED_SERVERS:
        raise ValueError(f"Server '{server}' is not supported. Use one of: {', '.join(sorted(_SUPPORTED_SERVERS))}.")
    bots = max(1, min(8, int(bots)))
    guild_id = str(guild_id or "").strip()
    if not guild_id or guild_id == "0" or not guild_id.isdigit():
        raise ValueError("Enter guild UID first. Guild UID is required to start the bot.")
    data_dir = str(data_dir or "").strip()
    if not data_dir:
        raise ValueError("data_dir is required")
    options = {}
    if options_json:
        try:
            parsed = json.loads(options_json) if isinstance(options_json, str) else options_json
            if isinstance(parsed, dict):
                options = parsed
        except Exception:
            options = {}

    with _state_lock:
        if _loop is not None:
            raise RuntimeError("The bot is already running.")
        _stop_requested = False

    os.makedirs(os.path.dirname(os.path.abspath(log_file)) or ".", exist_ok=True)
    log = _LogFile(log_file)
    saved_stdout, saved_stderr = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = log
    loop = None
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with _state_lock:
            _loop = loop
        loop.run_until_complete(_run_session(server, bots, guild_id, log_file, data_dir, options))
        print("[SYS] Engine finished.", flush=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("[SYS] Stopped.", flush=True)
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", flush=True)
        print(traceback.format_exc(), flush=True)
    finally:
        with _state_lock:
            _loop = None
        if loop is not None:
            _close_loop(loop)
        sys.stdout, sys.stderr = saved_stdout, saved_stderr
        log.close()


def stop():
    """Ask the running engine to shut down. Safe from any thread."""
    global _stop_requested
    with _state_lock:
        _stop_requested = True
        loop = _loop
    if loop is not None and not loop.is_closed():
        try:
            loop.call_soon_threadsafe(_cancel_all_tasks, loop)
        except RuntimeError:
            pass
