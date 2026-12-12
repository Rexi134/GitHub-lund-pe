import io
import os
import re
import json
import time
import sqlite3
import asyncio
import unicodedata
from datetime import timedelta, datetime, timezone
from collections import defaultdict, deque

import discord
from discord import app_commands
from discord.ext import commands


# ==============================================================================
# CONFIGURATION
# ==============================================================================
TOKEN = "MTU4MDg0MTg0MTE4MjUxMTI0Ng.GfBE-_.UqWoQHLXOPerNgTUXXhkn8UArG5_2JIxkDnEvc"
OWNER_ID = 1552133639213424650
PREFIX = "!"
DB_PATH = "security_bot.db"

EMOJI_REGEX = re.compile(
    r"(<a?:\w+:\d+>|[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U0001F1E6-\U0001F1FF])"
)
MASS_PING_REGEX = re.compile(r"(^|\s)@(everyone|here)(\s|$|[.,!?;:])", re.IGNORECASE)
LINK_REGEX = re.compile(
    r"(https?://\S+|www\.\S+|discord\.gg/\S+|discordapp\.com/invite/\S+)",
    re.IGNORECASE,
)
INVITE_REGEX = re.compile(
    r"(discord\.gg/\S+|discord(?:app)?\.com/invite/\S+)", re.IGNORECASE
)
PHISHING_RE = re.compile(
    r"(free\W*nitro|nitro\W*gift|discord\W*gift|steamcommu?nity|steam\W*commu?nity|"
    r"discorcl|dlscord|dlscorcl|disc0rd|discod\.gift|steamcommunlty|discord-nitro|"
    r"discordnitro|discordapp\.gift|discord-gifts?|gift\W*nitro|csgo\W*skin)",
    re.IGNORECASE,
)
NSFW_DOMAINS = {
    "pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com",
    "hentaihaven.org", "rule34.xxx", "e621.net", "nhentai.net", "hanime.tv",
    "onlyfans.com", "brazzers.com", "spankbang.com", "eporner.com",
    "xhamster.com", "chaturbate.com", "bongacams.com", "livejasmin.com",
}

NUKE_THRESHOLDS = {
    "channel_delete": 3,
    "channel_create": 4,
    "role_delete": 3,
    "role_create": 4,
    "ban": 5,
    "kick": 5,
    "webhook_create": 3,
    "bot_add": 2,
    "emoji_delete": 5,
    "sticker_delete": 5,
}
NUKE_WINDOW = 30.0


# ==============================================================================
# DATABASE LAYER (SQLITE)
# ==============================================================================
class SecurityDB:
    def __init__(self, path: str = DB_PATH):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS guild_config (
                guild_id INTEGER PRIMARY KEY,
                antinuke_enabled INTEGER DEFAULT 0,
                antilink_enabled INTEGER DEFAULT 0,
                log_channel_id INTEGER,
                trusted_role_id INTEGER,
                immune_role_id INTEGER,
                img_role_id INTEGER,
                lockmsg_role_id INTEGER,
                welcome_channel_id INTEGER,
                welcome_media_url TEXT,
                welcome_media_filename TEXT,
                leave_channel_id INTEGER,
                lockdown_active INTEGER DEFAULT 0,
                raid_mode INTEGER DEFAULT 0,
                min_account_age_days INTEGER DEFAULT 0,
                ban_threshold INTEGER DEFAULT 5,
                kick_threshold INTEGER DEFAULT 5
            );

            CREATE TABLE IF NOT EXISTS locked_channels (
                guild_id INTEGER,
                channel_id INTEGER,
                PRIMARY KEY (guild_id, channel_id)
            );

            CREATE TABLE IF NOT EXISTS media_channels (
                guild_id INTEGER,
                channel_id INTEGER,
                mode TEXT,
                PRIMARY KEY (guild_id, channel_id)
            );

            CREATE TABLE IF NOT EXISTS protected_roles (
                guild_id INTEGER,
                role_id INTEGER,
                PRIMARY KEY (guild_id, role_id)
            );

            CREATE TABLE IF NOT EXISTS whitelisted_bots (
                guild_id INTEGER,
                bot_id INTEGER,
                PRIMARY KEY (guild_id, bot_id)
            );

            CREATE TABLE IF NOT EXISTS action_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER,
                actor_id INTEGER,
                target_id INTEGER,
                action TEXT,
                reason TEXT,
                created_at TEXT
            );

            CREATE TABLE IF NOT EXISTS autoreplies (
                guild_id INTEGER,
                trigger TEXT,
                response TEXT,
                PRIMARY KEY (guild_id, trigger)
            );

            CREATE TABLE IF NOT EXISTS automod_config (
                guild_id INTEGER PRIMARY KEY,
                enabled INTEGER DEFAULT 0,
                antispam INTEGER DEFAULT 1,
                anticaps INTEGER DEFAULT 0,
                antiinvite INTEGER DEFAULT 1,
                antilink INTEGER DEFAULT 0,
                antiemoji INTEGER DEFAULT 1,
                antimention INTEGER DEFAULT 1,
                antizalgo INTEGER DEFAULT 1,
                antinewline INTEGER DEFAULT 0,
                antibadwords INTEGER DEFAULT 0,
                antiphishing INTEGER DEFAULT 1,
                antinsfw INTEGER DEFAULT 1,
                automute INTEGER DEFAULT 1,
                mute_duration INTEGER DEFAULT 10,
                caps_percent INTEGER DEFAULT 70,
                caps_min_length INTEGER DEFAULT 10,
                mention_max INTEGER DEFAULT 5,
                newline_max INTEGER DEFAULT 10,
                ignored_channels TEXT DEFAULT '',
                ignored_roles TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS automod_badwords (
                guild_id INTEGER,
                word TEXT,
                PRIMARY KEY (guild_id, word)
            );

            CREATE TABLE IF NOT EXISTS automod_link_whitelist (
                guild_id INTEGER,
                domain TEXT,
                PRIMARY KEY (guild_id, domain)
            );
            """
        )
        cols = [
            r["name"]
            for r in self.conn.execute("PRAGMA table_info(guild_config)").fetchall()
        ]
        if "lockmsg_role_id" not in cols:
            self.conn.execute(
                "ALTER TABLE guild_config ADD COLUMN lockmsg_role_id INTEGER"
            )
        if "antilink_enabled" not in cols:
            self.conn.execute(
                "ALTER TABLE guild_config ADD COLUMN antilink_enabled INTEGER DEFAULT 0"
            )
        self.conn.commit()

    # ---- guild config ----
    def ensure_guild(self, guild_id: int):
        self.conn.execute(
            "INSERT OR IGNORE INTO guild_config (guild_id) VALUES (?)", (guild_id,)
        )
        self.conn.commit()

    def get_guild(self, guild_id: int) -> sqlite3.Row:
        self.ensure_guild(guild_id)
        return self.conn.execute(
            "SELECT * FROM guild_config WHERE guild_id = ?", (guild_id,)
        ).fetchone()

    def update_guild(self, guild_id: int, **kwargs):
        self.ensure_guild(guild_id)
        if not kwargs:
            return
        cols = ", ".join(f"{k} = ?" for k in kwargs)
        vals = list(kwargs.values()) + [guild_id]
        self.conn.execute(f"UPDATE guild_config SET {cols} WHERE guild_id = ?", vals)
        self.conn.commit()

    # ---- locked channels ----
    def add_locked_channel(self, guild_id: int, channel_id: int):
        self.conn.execute(
            "INSERT OR IGNORE INTO locked_channels (guild_id, channel_id) VALUES (?, ?)",
            (guild_id, channel_id),
        )
        self.conn.commit()

    def remove_locked_channel(self, guild_id: int, channel_id: int):
        self.conn.execute(
            "DELETE FROM locked_channels WHERE guild_id = ? AND channel_id = ?",
            (guild_id, channel_id),
        )
        self.conn.commit()

    def list_locked_channels(self, guild_id: int):
        return self.conn.execute(
            "SELECT channel_id FROM locked_channels WHERE guild_id = ?", (guild_id,)
        ).fetchall()

    # ---- media ----
    def set_media_channel(self, guild_id: int, channel_id: int, mode: str):
        self.conn.execute(
            """
            INSERT INTO media_channels (guild_id, channel_id, mode)
            VALUES (?, ?, ?)
            ON CONFLICT(guild_id, channel_id) DO UPDATE SET mode = excluded.mode
            """,
            (guild_id, channel_id, mode),
        )
        self.conn.commit()

    def clear_media_channel(self, guild_id: int, channel_id: int):
        self.conn.execute(
            "DELETE FROM media_channels WHERE guild_id = ? AND channel_id = ?",
            (guild_id, channel_id),
        )
        self.conn.commit()

    def get_media_mode(self, guild_id: int, channel_id: int):
        row = self.conn.execute(
            "SELECT mode FROM media_channels WHERE guild_id = ? AND channel_id = ?",
            (guild_id, channel_id),
        ).fetchone()
        return row["mode"] if row else None

    # ---- protected roles ----
    def add_protected_role(self, guild_id: int, role_id: int):
        self.conn.execute(
            "INSERT OR IGNORE INTO protected_roles (guild_id, role_id) VALUES (?, ?)",
            (guild_id, role_id),
        )
        self.conn.commit()

    def get_protected_role_ids(self, guild_id: int) -> set[int]:
        rows = self.conn.execute(
            "SELECT role_id FROM protected_roles WHERE guild_id = ?", (guild_id,)
        ).fetchall()
        return {r["role_id"] for r in rows}

    # ---- whitelisted bots ----
    def add_whitelisted_bot(self, guild_id: int, bot_id: int):
        self.conn.execute(
            "INSERT OR IGNORE INTO whitelisted_bots (guild_id, bot_id) VALUES (?, ?)",
            (guild_id, bot_id),
        )
        self.conn.commit()

    def is_whitelisted_bot(self, guild_id: int, bot_id: int) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM whitelisted_bots WHERE guild_id = ? AND bot_id = ?",
            (guild_id, bot_id),
        ).fetchone()
        return bool(row)

    # ---- action log ----
    def record_action(
        self,
        guild_id: int,
        actor_id: int | None,
        target_id: int | None,
        action: str,
        reason: str,
    ):
        self.conn.execute(
            """
            INSERT INTO action_logs (guild_id, actor_id, target_id, action, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                guild_id,
                actor_id,
                target_id,
                action,
                reason,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.conn.commit()

    # ---- autoreplies ----
    def add_autoreply(self, guild_id: int, trigger: str, response: str) -> bool:
        key = trigger.strip().lower()
        if not key:
            return False
        self.conn.execute(
            """
            INSERT INTO autoreplies (guild_id, trigger, response)
            VALUES (?, ?, ?)
            ON CONFLICT(guild_id, trigger) DO UPDATE SET response = excluded.response
            """,
            (guild_id, key, response),
        )
        self.conn.commit()
        return True

    def remove_autoreply(self, guild_id: int, trigger: str) -> bool:
        key = trigger.strip().lower()
        cur = self.conn.execute(
            "DELETE FROM autoreplies WHERE guild_id = ? AND trigger = ?",
            (guild_id, key),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_autoreplies(self, guild_id: int):
        return self.conn.execute(
            "SELECT trigger, response FROM autoreplies WHERE guild_id = ? ORDER BY trigger",
            (guild_id,),
        ).fetchall()

    def get_autoreply(self, guild_id: int, trigger: str):
        key = trigger.strip().lower()
        row = self.conn.execute(
            "SELECT response FROM autoreplies WHERE guild_id = ? AND trigger = ?",
            (guild_id, key),
        ).fetchone()
        return row["response"] if row else None

    # ---- automod ----
    def ensure_automod(self, guild_id: int):
        self.conn.execute(
            "INSERT OR IGNORE INTO automod_config (guild_id) VALUES (?)", (guild_id,)
        )
        self.conn.commit()

    def get_automod(self, guild_id: int) -> sqlite3.Row:
        self.ensure_automod(guild_id)
        return self.conn.execute(
            "SELECT * FROM automod_config WHERE guild_id = ?", (guild_id,)
        ).fetchone()

    def update_automod(self, guild_id: int, **kwargs):
        self.ensure_automod(guild_id)
        if not kwargs:
            return
        cols = ", ".join(f"{k} = ?" for k in kwargs)
        vals = list(kwargs.values()) + [guild_id]
        self.conn.execute(
            f"UPDATE automod_config SET {cols} WHERE guild_id = ?", vals
        )
        self.conn.commit()

    def add_badword(self, guild_id: int, word: str):
        w = word.strip().lower()
        if w:
            self.conn.execute(
                "INSERT OR IGNORE INTO automod_badwords (guild_id, word) VALUES (?, ?)",
                (guild_id, w),
            )
            self.conn.commit()

    def remove_badword(self, guild_id: int, word: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM automod_badwords WHERE guild_id = ? AND word = ?",
            (guild_id, word.strip().lower()),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_badwords(self, guild_id: int):
        return [
            r["word"]
            for r in self.conn.execute(
                "SELECT word FROM automod_badwords WHERE guild_id = ? ORDER BY word",
                (guild_id,),
            ).fetchall()
        ]

    def add_link_whitelist(self, guild_id: int, domain: str):
        d = domain.strip().lower().lstrip(".")
        if d:
            self.conn.execute(
                "INSERT OR IGNORE INTO automod_link_whitelist (guild_id, domain) VALUES (?, ?)",
                (guild_id, d),
            )
            self.conn.commit()

    def remove_link_whitelist(self, guild_id: int, domain: str) -> bool:
        cur = self.conn.execute(
            "DELETE FROM automod_link_whitelist WHERE guild_id = ? AND domain = ?",
            (guild_id, domain.strip().lower().lstrip(".")),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def list_link_whitelist(self, guild_id: int):
        return [
            r["domain"]
            for r in self.conn.execute(
                "SELECT domain FROM automod_link_whitelist WHERE guild_id = ? ORDER BY domain",
                (guild_id,),
            ).fetchall()
        ]


db = SecurityDB()


# ==============================================================================
# BOT SETUP & STATE TRACKERS
# ==============================================================================
intents = discord.Intents.default()
intents.message_content = True
intents.members = True
intents.moderation = True
intents.emojis_and_stickers = True
intents.guilds = True

bot = commands.Bot(command_prefix=PREFIX, intents=intents, help_command=None)

msg_timestamps: dict[tuple[int, int], deque[float]] = defaultdict(deque)
recent_messages: dict[tuple[int, int], deque[tuple[float, str]]] = defaultdict(deque)
emoji_timestamps: dict[tuple[int, int], deque[float]] = defaultdict(deque)

ban_events: dict[tuple[int, int], deque[float]] = defaultdict(deque)
kick_events: dict[tuple[int, int], deque[float]] = defaultdict(deque)
join_events: dict[int, deque[float]] = defaultdict(deque)

# (guild_id, actor_id, action) -> deque of timestamps
nuke_actors: dict[tuple[int, int, str], deque[float]] = defaultdict(deque)

recent_punishments: dict[tuple[int, int, str], float] = {}


# ==============================================================================
# HELPERS
# ==============================================================================
def is_strict_owner(ctx: commands.Context) -> bool:
    return ctx.author.id == OWNER_ID


async def resolve_image_bytes(ctx: commands.Context) -> bytes | None:
    candidates: list[discord.Message] = []
    if ctx.message.reference and ctx.message.reference.message_id:
        ref_msg = ctx.message.reference.resolved
        if not isinstance(ref_msg, discord.Message):
            try:
                ref_msg = await ctx.channel.fetch_message(
                    ctx.message.reference.message_id
                )
            except discord.HTTPException:
                ref_msg = None
        if isinstance(ref_msg, discord.Message):
            candidates.append(ref_msg)
    candidates.append(ctx.message)
    for msg in candidates:
        for att in msg.attachments:
            ctype = (att.content_type or "").lower()
            if ctype.startswith("image/") or att.filename.lower().endswith(
                (".png", ".jpg", ".jpeg", ".gif", ".webp")
            ):
                return await att.read()
    return None


def is_immune(member: discord.Member) -> bool:
    if member.id == member.guild.owner_id or member.bot:
        return True
    cfg = db.get_guild(member.guild.id)
    immune_id = cfg["immune_role_id"]
    if immune_id and any(r.id == immune_id for r in member.roles):
        return True
    return False


def is_trusted(member: discord.Member) -> bool:
    if is_immune(member):
        return True
    cfg = db.get_guild(member.guild.id)
    trusted_id = cfg["trusted_role_id"]
    if trusted_id and any(r.id == trusted_id for r in member.roles):
        return True
    return False


def has_protected_role(member: discord.Member) -> bool:
    protected_ids = db.get_protected_role_ids(member.guild.id)
    if not protected_ids:
        return False
    return any(r.id in protected_ids for r in member.roles)


def is_mute_exempt(member: discord.Member) -> bool:
    return is_immune(member) or is_trusted(member) or has_protected_role(member)


def can_mass_ping(member: discord.Member, channel: discord.abc.GuildChannel) -> bool:
    if is_immune(member):
        return True
    if member.guild_permissions.administrator or member.guild_permissions.mention_everyone:
        return True
    if channel.permissions_for(member).mention_everyone:
        return True
    return False


def can_moderate_member(guild: discord.Guild, target: discord.Member) -> bool:
    me = guild.me
    if not me or target.id == guild.owner_id or target.id == me.id:
        return False
    return me.top_role > target.top_role


async def get_or_create_lockmsg_role(guild: discord.Guild) -> discord.Role:
    cfg = db.get_guild(guild.id)
    role = guild.get_role(cfg["lockmsg_role_id"]) if cfg["lockmsg_role_id"] else None
    if not role:
        role = discord.utils.get(guild.roles, name=".lockmsg")
    if not role:
        role = await guild.create_role(
            name=".lockmsg",
            permissions=discord.Permissions.none(),
            reason="Role allowed to type in locked channels",
        )
    if cfg["lockmsg_role_id"] != role.id:
        db.update_guild(guild.id, lockmsg_role_id=role.id)
    return role


async def send_log(
    guild: discord.Guild,
    title: str,
    description: str,
    color: discord.Color = discord.Color.red(),
):
    cfg = db.get_guild(guild.id)
    log_id = cfg["log_channel_id"]
    if not log_id:
        return
    ch = guild.get_channel(log_id)
    if isinstance(ch, discord.TextChannel):
        embed = discord.Embed(
            title=title,
            description=description,
            color=color,
            timestamp=datetime.now(timezone.utc),
        )
        try:
            await ch.send(embed=embed)
        except discord.HTTPException:
            pass


async def ban_actor(
    guild: discord.Guild,
    actor: discord.Member | discord.User | None,
    reason: str,
    target_id: int | None = None,
):
    if not actor:
        return
    key = (guild.id, actor.id, reason[:40])
    now = time.monotonic()
    if now - recent_punishments.get(key, 0.0) < 4.0:
        return
    recent_punishments[key] = now

    member = guild.get_member(actor.id) or (
        actor if isinstance(actor, discord.Member) else None
    )
    if member and is_immune(member):
        await send_log(
            guild,
            "Immune Member Triggered Guard",
            f"**Actor:** {member.mention} (`{member.id}`)\n**Event:** {reason}\n**Action:** Skipped (`.immune`)",
            discord.Color.gold(),
        )
        return

    if member and not can_moderate_member(guild, member):
        await send_log(
            guild,
            "Insufficient Role Hierarchy for Ban",
            f"**Actor:** {member.mention} (`{member.id}`)\n**Event:** {reason}\n**Action:** Failed (role hierarchy)",
            discord.Color.orange(),
        )
        return

    try:
        await guild.ban(actor, reason=f"[ANTINUKE] {reason}")
        db.record_action(guild.id, actor.id, target_id, "BAN", reason)
        await send_log(
            guild,
            "Anti-Nuke Ban Executed",
            f"**Actor:** <@{actor.id}> (`{actor.id}`)\n**Reason:** {reason}",
            discord.Color.red(),
        )
    except discord.Forbidden:
        await send_log(
            guild,
            "Anti-Nuke Ban Failed (Permissions)",
            f"**Actor:** <@{actor.id}> (`{actor.id}`)\n**Reason:** {reason}",
            discord.Color.orange(),
        )


async def timeout_member(member: discord.Member, minutes: int, reason: str):
    if is_mute_exempt(member):
        return
    if not can_moderate_member(member.guild, member):
        return
    try:
        until = discord.utils.utcnow() + timedelta(minutes=minutes)
        await member.timeout(until, reason=f"[ANTINUKE] {reason}")
        db.record_action(member.guild.id, member.id, member.id, "TIMEOUT", reason)
        await send_log(
            member.guild,
            "Member Muted (Timed Out)",
            f"**Member:** {member.mention} (`{member.id}`)\n**Duration:** {minutes}m\n**Reason:** {reason}",
            discord.Color.yellow(),
        )
    except discord.Forbidden:
        pass


async def fetch_recent_audit_actor(
    guild: discord.Guild,
    action: discord.AuditLogAction,
    target_id: int | None = None,
) -> discord.abc.User | None:
    try:
        async for entry in guild.audit_logs(limit=5, action=action):
            age = (datetime.now(timezone.utc) - entry.created_at).total_seconds()
            if age > 8.0:
                continue
            if target_id is not None and getattr(entry.target, "id", None) != target_id:
                continue
            return entry.user
    except discord.Forbidden:
        return None
    return None


async def emergency_lockdown(guild: discord.Guild, reason: str):
    for ch in guild.text_channels:
        try:
            ow = ch.overwrites_for(guild.default_role)
            ow.send_messages = False
            await ch.set_permissions(guild.default_role, overwrite=ow)
        except discord.HTTPException:
            pass
    db.update_guild(guild.id, lockdown_active=1)
    await send_log(
        guild,
        "EMERGENCY LOCKDOWN TRIGGERED",
        f"**Reason:** {reason}\nAll text channels are locked. Run `{PREFIX}lockdown off` to restore.",
        discord.Color.dark_red(),
    )


async def check_nuke_threshold(
    guild: discord.Guild, actor_id: int, action: str
) -> bool:
    """Track mass actions; if threshold exceeded in NUKE_WINDOW, ban + lockdown."""
    key = (guild.id, actor_id, action)
    now = time.monotonic()
    q = nuke_actors[key]
    q.append(now)
    while q and now - q[0] > NUKE_WINDOW:
        q.popleft()

    threshold = NUKE_THRESHOLDS.get(action, 5)
    if len(q) < threshold:
        return False

    q.clear()
    actor = guild.get_member(actor_id)
    if not actor or is_immune(actor):
        return False

    await emergency_lockdown(
        guild,
        f"NukeGuard: {action.replace('_', ' ')} ×{threshold} by {actor} ({actor_id}) in {int(NUKE_WINDOW)}s",
    )
    await ban_actor(
        guild,
        actor,
        f"NukeGuard: {action.replace('_', ' ')} threshold exceeded (×{threshold}/{int(NUKE_WINDOW)}s)",
    )
    return True


# ==============================================================================
# AUTOMOD CHECKS
# ==============================================================================
def caps_stats(text: str) -> tuple[int, int]:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0, 0
    return sum(1 for c in letters if c.isupper()), len(letters)


def zalgo_ratio(text: str) -> float:
    if not text:
        return 0.0
    combining = sum(1 for c in text if unicodedata.combining(c))
    return combining / len(text)


def contains_badword(text: str, badwords: list[str]) -> str | None:
    if not badwords:
        return None
    low = text.lower()
    for w in badwords:
        if w in low:
            return w
    return None


def extract_domains(text: str) -> list[str]:
    domains = []
    for m in re.finditer(r"https?://([^\s/]+)", text, re.IGNORECASE):
        domains.append(m.group(1).lower().split(":")[0])
    for m in re.finditer(r"www\.([^\s/]+)", text, re.IGNORECASE):
        domains.append("www." + m.group(1).lower().split(":")[0])
    return domains


def contains_nsfw(text: str) -> bool:
    low = text.lower()
    return any(d in low for d in NSFW_DOMAINS)


async def apply_automod_action(
    message: discord.Message,
    member: discord.Member,
    reason: str,
    ac,
):
    try:
        await message.delete()
    except discord.HTTPException:
        pass
    if ac["automute"] and ac["mute_duration"] > 0:
        await timeout_member(
            member, ac["mute_duration"], f"Automod: {reason}"
        )
    await send_log(
        message.guild,
        "Automod Violation",
        f"**User:** {member.mention} (`{member.id}`)\n"
        f"**Channel:** {message.channel.mention}\n"
        f"**Reason:** {reason}",
        discord.Color.orange(),
    )


async def run_automod(
    message: discord.Message, member: discord.Member
) -> bool:
    """Returns True if a violation was handled (message should stop processing)."""
    ac = db.get_automod(message.guild.id)
    if not ac["enabled"]:
        return False
    if is_immune(member) or member.guild_permissions.manage_messages:
        return False

    ignored_channels = [c for c in (ac["ignored_channels"] or "").split(",") if c]
    if str(message.channel.id) in ignored_channels:
        return False
    ignored_roles = [r for r in (ac["ignored_roles"] or "").split(",") if r]
    if any(str(r.id) in ignored_roles for r in member.roles):
        return False

    content = message.content or ""
    low = content.lower()

    # --- antiphishing ---
    if ac["antiphishing"] and LINK_REGEX.search(content):
        if PHISHING_RE.search(low):
            await apply_automod_action(message, member, "Phishing link", ac)
            return True

    # --- antinsfw ---
    if ac["antinsfw"] and LINK_REGEX.search(content):
        if contains_nsfw(content):
            await apply_automod_action(message, member, "NSFW link", ac)
            return True

    # --- antiinvite ---
    if ac["antiinvite"] and INVITE_REGEX.search(content):
        await apply_automod_action(message, member, "Discord invite link", ac)
        return True

    # --- antilink (respects whitelist) ---
    if ac["antilink"] and LINK_REGEX.search(content):
        wl = db.list_link_whitelist(message.guild.id)
        domains = extract_domains(content)
        allowed = False
        for d in domains:
            if any(w == d or d.endswith("." + w) for w in wl):
                allowed = True
                break
        if not allowed:
            await apply_automod_action(message, member, "Unauthorized link", ac)
            return True

    # --- antibadwords ---
    if ac["antibadwords"]:
        badwords = db.list_badwords(message.guild.id)
        hit = contains_badword(content, badwords)
        if hit:
            await apply_automod_action(
                message, member, f"Badword filter (`{hit}`)", ac
            )
            return True

    # --- antimention (mass user mentions) ---
    if ac["antimention"] and len(message.mentions) > int(ac["mention_max"]):
        await apply_automod_action(
            message,
            member,
            f"Mass mention ({len(message.mentions)} > {ac['mention_max']})",
            ac,
        )
        return True

    # --- antizalgo ---
    if ac["antizalgo"] and zalgo_ratio(content) > 0.25 and len(content) > 10:
        await apply_automod_action(message, member, "Zalgo text", ac)
        return True

    # --- antinewline ---
    if ac["antinewline"]:
        nl = content.count("\n")
        if nl > int(ac["newline_max"]):
            await apply_automod_action(
                message,
                member,
                f"Newline spam ({nl} > {ac['newline_max']})",
                ac,
            )
            return True

    # --- anticaps ---
    if ac["anticaps"] and len(content) >= int(ac["caps_min_length"]):
        up, total = caps_stats(content)
        if total > 0 and (up / total) * 100 >= int(ac["caps_percent"]):
            await apply_automod_action(message, member, "Excessive caps", ac)
            return True

    # --- antiemoji ---
    if ac["antiemoji"]:
        emojis_in_msg = len(EMOJI_REGEX.findall(content))
        if emojis_in_msg >= 8:
            await apply_automod_action(
                message, member, f"Emoji spam ({emojis_in_msg})", ac
            )
            return True

    # --- antispam ---
    if ac["antispam"]:
        now = time.monotonic()
        key = (message.guild.id, member.id)

        m_q = msg_timestamps[key]
        m_q.append(now)
        while m_q and now - m_q[0] > 5.0:
            m_q.popleft()
        if len(m_q) >= 6:
            m_q.clear()
            await apply_automod_action(message, member, "Message spam", ac)
            return True

        if low.strip():
            d_q = recent_messages[key]
            d_q.append((now, low.strip()))
            while d_q and now - d_q[0][0] > 10.0:
                d_q.popleft()
            same = sum(1 for _, t in d_q if t == low.strip())
            if same >= 4:
                d_q.clear()
                await apply_automod_action(
                    message, member, "Repeated message spam", ac
                )
                return True

    return False


# ==============================================================================
# OWNER-ONLY PROFILE COMMANDS
# ==============================================================================
@bot.command(name="pfp")
@commands.check(is_strict_owner)
async def owner_pfp_cmd(ctx: commands.Context):
    img_bytes = await resolve_image_bytes(ctx)
    if not img_bytes:
        await ctx.send("Reply to an image message with `!pfp` (or attach an image).")
        return
    try:
        await bot.user.edit(avatar=img_bytes)
        await ctx.send("Updated bot profile picture.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to update PFP: {e}")


@bot.command(name="rename")
@commands.check(is_strict_owner)
async def owner_rename_cmd(ctx: commands.Context, *, new_name: str):
    clean = new_name.strip()
    if not clean:
        await ctx.send(f"Usage: `{PREFIX}rename <name>`")
        return
    try:
        await bot.user.edit(username=clean)
        await ctx.send(f"Renamed bot to **{clean}**.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to rename bot: {e}")


@bot.command(name="banner")
@commands.check(is_strict_owner)
async def owner_banner_cmd(ctx: commands.Context):
    img_bytes = await resolve_image_bytes(ctx)
    if not img_bytes:
        await ctx.send("Reply to an image message with `!banner` (or attach an image).")
        return
    try:
        await bot.user.edit(banner=img_bytes)
        await ctx.send("Updated bot banner.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to update banner: {e}")


@bot.command(name="bio")
@commands.check(is_strict_owner)
async def owner_bio_cmd(ctx: commands.Context, *, bio_text: str):
    clean = bio_text.strip()
    if len(clean) > 400:
        await ctx.send("Bio text must be 400 characters or fewer.")
        return
    try:
        route = discord.http.Route("PATCH", "/applications/@me")
        await bot.http.request(route, json={"description": clean})
        await ctx.send("Updated bot bio.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to update bio: {e}")


# ==============================================================================
# !help
# ==============================================================================
@bot.command(name="help")
async def help_cmd(ctx: commands.Context):
    embed = discord.Embed(
        title="Security Bot Command List",
        description=f"Prefix: `{PREFIX}` | Slash: `/say`",
        color=discord.Color.blurple(),
    )
    if ctx.author.id == OWNER_ID:
        embed.add_field(
            name="Owner-Only Profile Commands",
            value=(
                f"`{PREFIX}pfp` (reply to pic) — Change bot avatar\n"
                f"`{PREFIX}rename <name>` — Change bot username\n"
                f"`{PREFIX}banner` (reply to pic) — Change bot banner\n"
                f"`{PREFIX}bio <text>` — Change bot bio/description"
            ),
            inline=False,
        )
    embed.add_field(
        name="Auto-Reply",
        value=(
            f'`{PREFIX}autoreply add "<trigger>" <response>` — Add auto-reply\n'
            f"`{PREFIX}autoreply remove <trigger>` — Remove auto-reply\n"
            f"`{PREFIX}autoreply list` — List all auto-replies"
        ),
        inline=False,
    )
    embed.add_field(
        name="Automod",
        value=(
            f"`{PREFIX}automod` — Show automod status\n"
            f"`{PREFIX}automod enable` / `disable` — Toggle automod\n"
            f"`{PREFIX}automod toggle <feature>` — Toggle: antispam, anticaps, antiinvite, antilink, antiemoji, antimention, antizalgo, antinewline, antibadwords, antiphishing, antinsfw, automute\n"
            f"`{PREFIX}automod set <key> <value>` — caps_percent, caps_min_length, mention_max, newline_max, mute_duration\n"
            f"`{PREFIX}automod badword add|remove <word>` — Manage badword filter\n"
            f"`{PREFIX}automod badword list` — List badwords\n"
            f"`{PREFIX}automod linkwl add|remove <domain>` — Link domain whitelist\n"
            f"`{PREFIX}automod linkwl list` — List whitelisted domains\n"
            f"`{PREFIX}automod ignore #channel` / `unignore #channel` — Ignore channel\n"
            f"`{PREFIX}automod ignorerole @role` / `unignorerole @role` — Ignore role\n"
            f"`{PREFIX}automod config` — Full config dump"
        ),
        inline=False,
    )
    embed.add_field(
        name="Anti-Nuke & Roles",
        value=(
            f"`{PREFIX}antinuke enable` — Enable anti-nuke + nukeguard, create `#antinuke-logs`, `.trusted`, `.immune`\n"
            f"`{PREFIX}antinuke disable` — Disable anti-nuke\n"
            f"`{PREFIX}protectrole @role` — Protect role from mutes/timeouts only\n"
            f"`{PREFIX}whitelistbot <id>` — Whitelist a bot for bot-add guard\n"
            f"`{PREFIX}antilink on|off` — Extra link/invite deletion toggle\n"
            f"`{PREFIX}secstatus` — View active config\n"
            f"`{PREFIX}panic` — Emergency lockdown (owner/admin)"
        ),
        inline=False,
    )
    embed.add_field(
        name="NukeGuard — Mass Action Auto-Defense",
        value=(
            f"• **{NUKE_THRESHOLDS['channel_delete']}+ channel deletes** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['channel_create']}+ channel creates** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['role_delete']}+ role deletes** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['role_create']}+ role creates** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['ban']}+ bans** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['kick']}+ kicks** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['webhook_create']}+ webhooks** in {int(NUKE_WINDOW)}s → ban + lockdown\n"
            f"• **{NUKE_THRESHOLDS['bot_add']}+ bot adds** in {int(NUKE_WINDOW)}s → ban + lockdown"
        ),
        inline=False,
    )
    embed.add_field(
        name="Anti-Nuke — Auto Triggers (instant ban)",
        value=(
            "• Unauthorized **bot add** (adder banned, bot removed)\n"
            "• **Kick/ban of the security bot**\n"
            "• **Modifying bot's own roles**\n"
            "• **Admin perms granted to any role**\n"
            "• **Admin perms revoked from bot's role**\n"
            "• Channel/category **create or delete**\n"
            "• Role **create, delete, or permission escalation**\n"
            "• Webhook **create or delete**\n"
            "• **Integration add**\n"
            "• Emoji / sticker deletion\n"
            "• Server **name, icon, description, or vanity URL** change\n"
            "• `@everyone`/`@here` without permission\n"
            "• Unauthorized links (5m timeout), msg/emoji/dup spam (mute)"
        ),
        inline=False,
    )
    embed.add_field(
        name="Channel Lock & Media",
        value=(
            f"`{PREFIX}lock [#channel]` — Lock channel(s)\n"
            f"`{PREFIX}unlock [#channel]` — Unlock channel\n"
            f"`{PREFIX}lockdown on|off` — Lock/unlock all text channels\n"
            f"`{PREFIX}mediaonly [#channel]` — Delete non-media messages\n"
            f"`{PREFIX}media disable [#channel]` — Block media uploads\n"
            f"`{PREFIX}mediaoff [#channel]` — Clear media restriction"
        ),
        inline=False,
    )
    embed.add_field(
        name="Moderation, Welcome & Utilities",
        value=(
            f"`{PREFIX}timeout @user [min] [reason]` — Timeout member\n"
            f"`{PREFIX}unmute @user | all` — Remove timeout\n"
            f"`{PREFIX}kick @user [reason]` — Kick member\n"
            f"`{PREFIX}ban @user [reason]` — Ban member\n"
            f"`{PREFIX}unban <id|name> | all` — Unban user/all\n"
            f"`{PREFIX}raidmode on|off [min_days]` — Anti-raid join filter\n"
            f"`{PREFIX}purge [amount]` — Delete recent messages (1-100)\n"
            f"`{PREFIX}welcome set [#channel]` & `{PREFIX}welcomegif set [url]` — Welcome config\n"
            f"`{PREFIX}leaver set [#channel]` — Leave message channel\n"
            f"`/say <text> [media]` — Echo text + optional media"
        ),
        inline=False,
    )
    await ctx.send(embed=embed)


# ==============================================================================
# AUTOREPLY
# ==============================================================================
@bot.group(name="autoreply", invoke_without_command=True)
@commands.has_permissions(manage_messages=True)
async def autoreply_group(ctx: commands.Context):
    await ctx.send(
        f"Usage:\n"
        f'`{PREFIX}autoreply add "<trigger>" <response>`\n'
        f"`{PREFIX}autoreply remove <trigger>`\n"
        f"`{PREFIX}autoreply list`"
    )


@autoreply_group.command(name="add")
@commands.has_permissions(manage_messages=True)
async def autoreply_add(ctx: commands.Context, trigger: str, *, response: str):
    trigger, response = trigger.strip(), response.strip()
    if not trigger or not response:
        await ctx.send(f'Usage: `{PREFIX}autoreply add "<trigger>" <response>`')
        return
    if len(trigger) > 200 or len(response) > 1500:
        await ctx.send("Trigger ≤ 200 chars, response ≤ 1500 chars.")
        return
    db.add_autoreply(ctx.guild.id, trigger, response)
    preview = response if len(response) <= 80 else response[:80] + "..."
    await ctx.send(f"Auto-reply set: `{trigger}` → `{preview}`")


@autoreply_group.command(name="remove")
@commands.has_permissions(manage_messages=True)
async def autoreply_remove(ctx: commands.Context, *, trigger: str):
    if db.remove_autoreply(ctx.guild.id, trigger):
        await ctx.send(f"Removed auto-reply for `{trigger.strip()}`.")
    else:
        await ctx.send(f"No auto-reply found for `{trigger.strip()}`.")


@autoreply_group.command(name="list")
@commands.has_permissions(manage_messages=True)
async def autoreply_list(ctx: commands.Context):
    rows = db.list_autoreplies(ctx.guild.id)
    if not rows:
        await ctx.send("No auto-replies configured.")
        return
    shown = rows[:30]
    lines = []
    for r in shown:
        resp = r["response"]
        preview = resp if len(resp) <= 90 else resp[:90] + "..."
        lines.append(f"**`{r['trigger']}`** → {preview}")
    extra = "" if len(rows) <= 30 else f"\n...and {len(rows) - 30} more"
    embed = discord.Embed(
        title=f"Auto-Replies ({len(rows)})",
        description="\n".join(lines) + extra,
        color=discord.Color.blurple(),
    )
    await ctx.send(embed=embed)


# ==============================================================================
# AUTOMOD COMMANDS
# ==============================================================================
AUTOMOD_TOGGLES = {
    "antispam": "antispam",
    "anticaps": "anticaps",
    "antiinvite": "antiinvite",
    "antilink": "antilink",
    "antiemoji": "antiemoji",
    "antimention": "antimention",
    "antizalgo": "antizalgo",
    "antinewline": "antinewline",
    "antibadwords": "antibadwords",
    "antiphishing": "antiphishing",
    "antinsfw": "antinsfw",
    "automute": "automute",
}

AUTOMOD_NUMERIC = {
    "caps_percent": (10, 100),
    "caps_min_length": (3, 200),
    "mention_max": (1, 50),
    "newline_max": (1, 100),
    "mute_duration": (0, 40320),
}


@bot.group(name="automod", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def automod_group(ctx: commands.Context):
    ac = db.get_automod(ctx.guild.id)
    status = "ENABLED" if ac["enabled"] else "DISABLED"
    on = [k for k in AUTOMOD_TOGGLES if ac[AUTOMOD_TOGGLES[k]]]
    await ctx.send(
        f"Automod: **{status}**\n"
        f"Active checks: {', '.join(on) if on else 'none'}\n"
        f"Use `{PREFIX}automod config` for full details."
    )


@automod_group.command(name="enable")
@commands.has_permissions(manage_guild=True)
async def automod_enable(ctx: commands.Context):
    db.update_automod(ctx.guild.id, enabled=1)
    await ctx.send("Automod **ENABLED**.")


@automod_group.command(name="disable")
@commands.has_permissions(manage_guild=True)
async def automod_disable(ctx: commands.Context):
    db.update_automod(ctx.guild.id, enabled=0)
    await ctx.send("Automod **DISABLED**.")


@automod_group.command(name="toggle")
@commands.has_permissions(manage_guild=True)
async def automod_toggle(ctx: commands.Context, feature: str):
    key = AUTOMOD_TOGGLES.get(feature.lower())
    if not key:
        await ctx.send(f"Unknown feature. Options: {', '.join(AUTOMOD_TOGGLES)}")
        return
    ac = db.get_automod(ctx.guild.id)
    new_val = 0 if ac[key] else 1
    db.update_automod(ctx.guild.id, **{key: new_val})
    await ctx.send(
        f"`{feature}` → **{'ON' if new_val else 'OFF'}**"
    )


@automod_group.command(name="set")
@commands.has_permissions(manage_guild=True)
async def automod_set(ctx: commands.Context, key: str, value: int):
    key = key.lower()
    if key not in AUTOMOD_NUMERIC:
        await ctx.send(f"Unknown key. Options: {', '.join(AUTOMOD_NUMERIC)}")
        return
    lo, hi = AUTOMOD_NUMERIC[key]
    if value < lo or value > hi:
        await ctx.send(f"`{key}` must be between {lo} and {hi}.")
        return
    db.update_automod(ctx.guild.id, **{key: value})
    await ctx.send(f"`{key}` set to **{value}**.")


@automod_group.group(name="badword", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def automod_badword(ctx: commands.Context):
    await ctx.send(
        f"`{PREFIX}automod badword add <word>` / `remove <word>` / `list`"
    )


@automod_badword.command(name="add")
@commands.has_permissions(manage_guild=True)
async def automod_badword_add(ctx: commands.Context, *, word: str):
    w = word.strip().lower()
    if not w or len(w) > 100:
        await ctx.send("Word must be 1–100 chars.")
        return
    db.add_badword(ctx.guild.id, w)
    await ctx.send(f"Badword `{w}` added.")


@automod_badword.command(name="remove")
@commands.has_permissions(manage_guild=True)
async def automod_badword_remove(ctx: commands.Context, *, word: str):
    if db.remove_badword(ctx.guild.id, word):
        await ctx.send(f"Badword `{word.strip()}` removed.")
    else:
        await ctx.send(f"Badword `{word.strip()}` not found.")


@automod_badword.command(name="list")
@commands.has_permissions(manage_guild=True)
async def automod_badword_list(ctx: commands.Context):
    words = db.list_badwords(ctx.guild.id)
    if not words:
        await ctx.send("No badwords configured.")
        return
    text = ", ".join(f"`{w}`" for w in words[:60])
    extra = "" if len(words) <= 60 else f" ...and {len(words) - 60} more"
    await ctx.send(f"**Badwords ({len(words)}):** {text}{extra}")


@automod_group.group(name="linkwl", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def automod_linkwl(ctx: commands.Context):
    await ctx.send(
        f"`{PREFIX}automod linkwl add <domain>` / `remove <domain>` / `list`"
    )


@automod_linkwl.command(name="add")
@commands.has_permissions(manage_guild=True)
async def automod_linkwl_add(ctx: commands.Context, domain: str):
    db.add_link_whitelist(ctx.guild.id, domain)
    await ctx.send(f"`{domain.lower()}` whitelisted.")


@automod_linkwl.command(name="remove")
@commands.has_permissions(manage_guild=True)
async def automod_linkwl_remove(ctx: commands.Context, domain: str):
    if db.remove_link_whitelist(ctx.guild.id, domain):
        await ctx.send(f"`{domain.lower()}` removed from whitelist.")
    else:
        await ctx.send(f"`{domain.lower()}` not on whitelist.")


@automod_linkwl.command(name="list")
@commands.has_permissions(manage_guild=True)
async def automod_linkwl_list(ctx: commands.Context):
    wl = db.list_link_whitelist(ctx.guild.id)
    if not wl:
        await ctx.send("No whitelisted link domains.")
        return
    await ctx.send("**Whitelisted:** " + ", ".join(f"`{d}`" for d in wl))


@automod_group.command(name="ignore")
@commands.has_permissions(manage_guild=True)
async def automod_ignore(ctx: commands.Context, channel: discord.TextChannel):
    ac = db.get_automod(ctx.guild.id)
    current = [c for c in (ac["ignored_channels"] or "").split(",") if c]
    if str(channel.id) in current:
        await ctx.send(f"{channel.mention} already ignored.")
        return
    current.append(str(channel.id))
    db.update_automod(ctx.guild.id, ignored_channels=",".join(current))
    await ctx.send(f"{channel.mention} is now automod-ignored.")


@automod_group.command(name="unignore")
@commands.has_permissions(manage_guild=True)
async def automod_unignore(ctx: commands.Context, channel: discord.TextChannel):
    ac = db.get_automod(ctx.guild.id)
    current = [c for c in (ac["ignored_channels"] or "").split(",") if c]
    if str(channel.id) not in current:
        await ctx.send(f"{channel.mention} is not ignored.")
        return
    current.remove(str(channel.id))
    db.update_automod(ctx.guild.id, ignored_channels=",".join(current))
    await ctx.send(f"{channel.mention} is no longer automod-ignored.")


@automod_group.command(name="ignorerole")
@commands.has_permissions(manage_guild=True)
async def automod_ignorerole(ctx: commands.Context, role: discord.Role):
    ac = db.get_automod(ctx.guild.id)
    current = [r for r in (ac["ignored_roles"] or "").split(",") if r]
    if str(role.id) in current:
        await ctx.send(f"{role.mention} already ignored.")
        return
    current.append(str(role.id))
    db.update_automod(ctx.guild.id, ignored_roles=",".join(current))
    await ctx.send(f"{role.mention} is now automod-ignored.")


@automod_group.command(name="unignorerole")
@commands.has_permissions(manage_guild=True)
async def automod_unignorerole(ctx: commands.Context, role: discord.Role):
    ac = db.get_automod(ctx.guild.id)
    current = [r for r in (ac["ignored_roles"] or "").split(",") if r]
    if str(role.id) not in current:
        await ctx.send(f"{role.mention} is not ignored.")
        return
    current.remove(str(role.id))
    db.update_automod(ctx.guild.id, ignored_roles=",".join(current))
    await ctx.send(f"{role.mention} is no longer automod-ignored.")


@automod_group.command(name="config")
@commands.has_permissions(manage_guild=True)
async def automod_config_cmd(ctx: commands.Context):
    ac = db.get_automod(ctx.guild.id)
    toggles = "\n".join(
        f"`{k}`: {'ON' if ac[v] else 'OFF'}" for k, v in AUTOMOD_TOGGLES.items()
    )
    ignored_ch = ", ".join(f"<#{c}>" for c in (ac["ignored_channels"] or "").split(",") if c) or "None"
    ignored_rl = ", ".join(f"<@&{r}>" for r in (ac["ignored_roles"] or "").split(",") if r) or "None"
    embed = discord.Embed(
        title="Automod Configuration", color=discord.Color.blurple()
    )
    embed.add_field(
        name="Status", value="**ENABLED**" if ac["enabled"] else "**DISABLED**"
    )
    embed.add_field(
        name="Numbers",
        value=(
            f"`caps_percent`: {ac['caps_percent']}\n"
            f"`caps_min_length`: {ac['caps_min_length']}\n"
            f"`mention_max`: {ac['mention_max']}\n"
            f"`newline_max`: {ac['newline_max']}\n"
            f"`mute_duration`: {ac['mute_duration']}m"
        ),
        inline=False,
    )
    embed.add_field(name="Toggles", value=toggles, inline=False)
    embed.add_field(name="Ignored Channels", value=ignored_ch, inline=False)
    embed.add_field(name="Ignored Roles", value=ignored_rl, inline=False)
    embed.add_field(
        name="Badwords", value=str(len(db.list_badwords(ctx.guild.id))), inline=True
    )
    embed.add_field(
        name="Whitelisted Domains",
        value=str(len(db.list_link_whitelist(ctx.guild.id))),
        inline=True,
    )
    await ctx.send(embed=embed)


# ==============================================================================
# LOCK / UNLOCK
# ==============================================================================
@bot.command(name="lock")
@commands.has_permissions(manage_channels=True)
async def lock_channel_cmd(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    guild = ctx.guild
    target_ch = channel or ctx.channel
    if not isinstance(target_ch, discord.TextChannel):
        await ctx.send("Run this inside a server text channel.")
        return
    try:
        lockmsg_role = await get_or_create_lockmsg_role(guild)
        ow_default = target_ch.overwrites_for(guild.default_role)
        ow_default.send_messages = False
        ow_default.send_messages_in_threads = False
        ow_default.create_public_threads = False
        ow_default.create_private_threads = False
        await target_ch.set_permissions(guild.default_role, overwrite=ow_default)
        ow_lockmsg = target_ch.overwrites_for(lockmsg_role)
        ow_lockmsg.view_channel = True
        ow_lockmsg.send_messages = True
        ow_lockmsg.send_messages_in_threads = True
        await target_ch.set_permissions(lockmsg_role, overwrite=ow_lockmsg)
        if guild.me:
            ow_me = target_ch.overwrites_for(guild.me)
            ow_me.view_channel = True
            ow_me.send_messages = True
            await target_ch.set_permissions(guild.me, overwrite=ow_me)
        db.add_locked_channel(guild.id, target_ch.id)
        await ctx.send(
            f"Locked {target_ch.mention}. Only authorized members or {lockmsg_role.mention} can send messages here."
        )
        await send_log(
            guild,
            "Channel Locked",
            f"**Channel:** {target_ch.mention}\n**Moderator:** {ctx.author.mention}",
            discord.Color.orange(),
        )
    except discord.Forbidden:
        await ctx.send("Missing permissions.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to lock: {e}")


@bot.command(name="unlock")
@commands.has_permissions(manage_channels=True)
async def unlock_channel_cmd(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    guild = ctx.guild
    target_ch = channel or ctx.channel
    if not isinstance(target_ch, discord.TextChannel):
        await ctx.send("Run this inside a server text channel.")
        return
    try:
        ow_default = target_ch.overwrites_for(guild.default_role)
        ow_default.send_messages = None
        ow_default.send_messages_in_threads = None
        ow_default.create_public_threads = None
        ow_default.create_private_threads = None
        await target_ch.set_permissions(guild.default_role, overwrite=ow_default)
        cfg = db.get_guild(guild.id)
        lockmsg_role = (
            guild.get_role(cfg["lockmsg_role_id"]) if cfg["lockmsg_role_id"] else None
        )
        if lockmsg_role:
            await target_ch.set_permissions(lockmsg_role, overwrite=None)
        db.remove_locked_channel(guild.id, target_ch.id)
        await ctx.send(f"Unlocked {target_ch.mention}.")
        await send_log(
            guild,
            "Channel Unlocked",
            f"**Channel:** {target_ch.mention}\n**Moderator:** {ctx.author.mention}",
            discord.Color.green(),
        )
    except discord.Forbidden:
        await ctx.send("Missing permissions.")
    except discord.HTTPException as e:
        await ctx.send(f"Failed to unlock: {e}")


# ==============================================================================
# ANTINUKE
# ==============================================================================
@bot.group(name="antinuke", invoke_without_command=True)
@commands.has_permissions(administrator=True)
async def antinuke_group(ctx: commands.Context):
    cfg = db.get_guild(ctx.guild.id)
    status = "ENABLED" if cfg["antinuke_enabled"] else "DISABLED"
    await ctx.send(
        f"Anti-Nuke: **{status}**. Use `{PREFIX}antinuke enable` / `disable`."
    )


@antinuke_group.command(name="enable")
@commands.has_permissions(administrator=True)
async def antinuke_enable(ctx: commands.Context):
    guild = ctx.guild
    cfg = db.get_guild(guild.id)

    trusted_role = (
        guild.get_role(cfg["trusted_role_id"]) if cfg["trusted_role_id"] else None
    )
    if not trusted_role:
        trusted_role = await guild.create_role(
            name=".trusted", permissions=discord.Permissions.none()
        )
    immune_role = (
        guild.get_role(cfg["immune_role_id"]) if cfg["immune_role_id"] else None
    )
    if not immune_role:
        immune_role = await guild.create_role(
            name=".immune", permissions=discord.Permissions.none()
        )

    log_channel = (
        guild.get_channel(cfg["log_channel_id"]) if cfg["log_channel_id"] else None
    )
    overwrites = {
        guild.default_role: discord.PermissionOverwrite(view_channel=False),
        guild.me: discord.PermissionOverwrite(
            view_channel=True, send_messages=True, embed_links=True
        ),
        immune_role: discord.PermissionOverwrite(
            view_channel=True, read_message_history=True
        ),
    }
    for role in guild.roles:
        if role.permissions.administrator:
            overwrites[role] = discord.PermissionOverwrite(
                view_channel=True, read_message_history=True
            )
    if not isinstance(log_channel, discord.TextChannel):
        log_channel = await guild.create_text_channel(
            name="antinuke-logs", overwrites=overwrites
        )
    else:
        await log_channel.edit(overwrites=overwrites)

    db.update_guild(
        guild.id,
        antinuke_enabled=1,
        log_channel_id=log_channel.id,
        trusted_role_id=trusted_role.id,
        immune_role_id=immune_role.id,
    )
    await ctx.send(
        f"Anti-Nuke **ENABLED** with NukeGuard.\n"
        f"- Logs: {log_channel.mention}\n"
        f"- Trusted role: {trusted_role.mention}\n"
        f"- Immune role: {immune_role.mention}"
    )


@antinuke_group.command(name="disable")
@commands.has_permissions(administrator=True)
async def antinuke_disable(ctx: commands.Context):
    db.update_guild(ctx.guild.id, antinuke_enabled=0)
    await ctx.send("Anti-Nuke **DISABLED**.")


# ==============================================================================
# MEDIA
# ==============================================================================
def has_media_attachment(message: discord.Message) -> bool:
    for att in message.attachments:
        ctype = (att.content_type or "").lower()
        if ctype.startswith(("image/", "video/")):
            return True
        if att.filename.lower().endswith(
            (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mov", ".webm")
        ):
            return True
    for emb in message.embeds:
        if emb.type in ("image", "video", "gifv"):
            return True
    return False


@bot.command(name="mediaonly")
@commands.has_permissions(manage_channels=True)
async def media_only(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    target_ch = channel or ctx.channel
    db.set_media_channel(ctx.guild.id, target_ch.id, "media_only")
    await ctx.send(f"{target_ch.mention} is now **MEDIA-ONLY**.")


@bot.group(name="media", invoke_without_command=True)
@commands.has_permissions(manage_channels=True)
async def media_group(ctx: commands.Context):
    await ctx.send(
        f"Use `{PREFIX}mediaonly [#channel]` or `{PREFIX}media disable [#channel]`."
    )


@media_group.command(name="disable")
@commands.has_permissions(manage_channels=True)
async def media_disable(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    guild = ctx.guild
    target_ch = channel or ctx.channel
    cfg = db.get_guild(guild.id)
    img_role = guild.get_role(cfg["img_role_id"]) if cfg["img_role_id"] else None
    if not img_role:
        img_role = await guild.create_role(
            name=".img", permissions=discord.Permissions.none()
        )
        db.update_guild(guild.id, img_role_id=img_role.id)
    db.set_media_channel(guild.id, target_ch.id, "media_disabled")
    ow_default = target_ch.overwrites_for(guild.default_role)
    ow_default.attach_files = False
    ow_default.embed_links = False
    await target_ch.set_permissions(guild.default_role, overwrite=ow_default)
    ow_img = target_ch.overwrites_for(img_role)
    ow_img.view_channel = True
    ow_img.send_messages = True
    ow_img.attach_files = False
    await target_ch.set_permissions(img_role, overwrite=ow_img)
    await ctx.send(
        f"Media uploads **DISABLED** in {target_ch.mention}. Role {img_role.mention} created."
    )


@bot.command(name="mediaoff")
@commands.has_permissions(manage_channels=True)
async def media_off(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    target_ch = channel or ctx.channel
    db.clear_media_channel(ctx.guild.id, target_ch.id)
    await ctx.send(f"Media restriction cleared for {target_ch.mention}.")


# ==============================================================================
# MODERATION
# ==============================================================================
@bot.command(name="timeout")
@commands.has_permissions(moderate_members=True)
async def timeout_cmd(
    ctx: commands.Context,
    member: discord.Member,
    minutes: int | None = 10,
    *,
    reason: str = "No reason provided",
):
    if is_immune(member):
        await ctx.send(f"Cannot timeout {member.mention} (immune).")
        return
    if not can_moderate_member(ctx.guild, member):
        await ctx.send(f"Cannot timeout {member.mention} (hierarchy).")
        return
    mins = max(1, min(minutes or 10, 40320))
    until = discord.utils.utcnow() + timedelta(minutes=mins)
    await member.timeout(until, reason=f"{reason} (by {ctx.author})")
    db.record_action(
        ctx.guild.id, ctx.author.id, member.id, "TIMEOUT", f"{mins}m: {reason}"
    )
    await ctx.send(f"Timed out {member.mention} for {mins}m. Reason: {reason}")
    await send_log(
        ctx.guild,
        "Member Timed Out",
        f"**Target:** {member.mention}\n**Mod:** {ctx.author.mention}\n**Duration:** {mins}m\n**Reason:** {reason}",
        discord.Color.yellow(),
    )


@bot.command(name="kick")
@commands.has_permissions(kick_members=True)
async def kick_cmd(
    ctx: commands.Context,
    member: discord.Member,
    *,
    reason: str = "No reason provided",
):
    if is_immune(member):
        await ctx.send(f"Cannot kick {member.mention} (immune).")
        return
    if not can_moderate_member(ctx.guild, member):
        await ctx.send(f"Cannot kick {member.mention} (hierarchy).")
        return
    await member.kick(reason=f"{reason} (by {ctx.author})")
    db.record_action(ctx.guild.id, ctx.author.id, member.id, "KICK", reason)
    await ctx.send(f"Kicked **{member}**.")
    await send_log(
        ctx.guild,
        "Member Kicked",
        f"**Target:** {member.mention}\n**Mod:** {ctx.author.mention}\n**Reason:** {reason}",
        discord.Color.orange(),
    )


@bot.command(name="ban")
@commands.has_permissions(ban_members=True)
async def ban_cmd(
    ctx: commands.Context,
    member: discord.Member,
    *,
    reason: str = "No reason provided",
):
    if is_immune(member):
        await ctx.send(f"Cannot ban {member.mention} (immune).")
        return
    if not can_moderate_member(ctx.guild, member):
        await ctx.send(f"Cannot ban {member.mention} (hierarchy).")
        return
    await member.ban(reason=f"{reason} (by {ctx.author})")
    db.record_action(ctx.guild.id, ctx.author.id, member.id, "BAN", reason)
    await ctx.send(f"Banned **{member}**.")
    await send_log(
        ctx.guild,
        "Member Banned",
        f"**Target:** {member.mention}\n**Mod:** {ctx.author.mention}\n**Reason:** {reason}",
        discord.Color.red(),
    )


@bot.command(name="unban")
@commands.has_permissions(ban_members=True)
async def unban_cmd(ctx: commands.Context, *, target: str):
    if target.strip().lower() == "all":
        status = await ctx.send("Unbanning all...")
        n, f = 0, 0
        async for entry in ctx.guild.bans(limit=None):
            try:
                await ctx.guild.unban(
                    entry.user, reason=f"Mass unban by {ctx.author}"
                )
                n += 1
            except discord.HTTPException:
                f += 1
        await status.edit(
            content=f"Unbanned **{n}** user(s)." + (f" ({f} failed)" if f else "")
        )
        return
    cleaned = target.strip().strip("<@!>")
    async for entry in ctx.guild.bans(limit=None):
        if (
            str(entry.user.id) == cleaned
            or str(entry.user).lower() == cleaned.lower()
        ):
            await ctx.guild.unban(entry.user, reason=f"Unbanned by {ctx.author}")
            await ctx.send(f"Unbanned **{entry.user}**.")
            return
    await ctx.send(f"No banned user matching `{target}`.")


@bot.command(name="unmute")
@commands.has_permissions(moderate_members=True)
async def unmute_cmd(ctx: commands.Context, *, target: str):
    if target.strip().lower() == "all":
        n, f = 0, 0
        for member in ctx.guild.members:
            if member.is_timed_out():
                try:
                    await member.timeout(None, reason=f"Mass unmute by {ctx.author}")
                    n += 1
                except discord.HTTPException:
                    f += 1
        await ctx.send(
            f"Unmuted **{n}** member(s)." + (f" ({f} failed)" if f else "")
        )
        return
    cleaned = target.strip().strip("<@!>")
    member = ctx.guild.get_member(int(cleaned)) if cleaned.isdigit() else None
    if member and member.is_timed_out():
        await member.timeout(None, reason=f"Unmuted by {ctx.author}")
        await ctx.send(f"Unmuted {member.mention}.")
        return
    await ctx.send(f"Timed-out member not found. Use `{PREFIX}unmute all`.")


# ==============================================================================
# WELCOME / LEAVER
# ==============================================================================
@bot.group(name="welcome", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def welcome_group(ctx: commands.Context):
    await ctx.send(f"Use `{PREFIX}welcome set` or `{PREFIX}welcomegif set`.")


@welcome_group.command(name="set")
@commands.has_permissions(manage_guild=True)
async def welcome_set(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    target = channel or ctx.channel
    db.update_guild(ctx.guild.id, welcome_channel_id=target.id)
    await ctx.send(f"Welcome channel set to {target.mention}.")


@bot.group(name="welcomegif", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def welcomegif_group(ctx: commands.Context):
    await ctx.send(f"Use `{PREFIX}welcomegif set` with attachment or URL.")


@welcomegif_group.command(name="set")
@commands.has_permissions(manage_guild=True)
async def welcomegif_set(ctx: commands.Context, url: str | None = None):
    os.makedirs("welcome_media", exist_ok=True)
    if ctx.message.attachments:
        att = ctx.message.attachments[0]
        local_path = os.path.join("welcome_media", f"{ctx.guild.id}_{att.filename}")
        await att.save(local_path)
        db.update_guild(
            ctx.guild.id,
            welcome_media_filename=local_path,
            welcome_media_url=att.url,
        )
        await ctx.send(f"Welcome media saved (`{att.filename}`).")
        return
    if url:
        db.update_guild(
            ctx.guild.id, welcome_media_url=url, welcome_media_filename=None
        )
        await ctx.send("Welcome media URL set.")
        return
    await ctx.send("Attach an image or provide a URL.")


@bot.group(name="leaver", invoke_without_command=True)
@commands.has_permissions(manage_guild=True)
async def leaver_group(ctx: commands.Context):
    await ctx.send(f"Use `{PREFIX}leaver set [#channel]`.")


@leaver_group.command(name="set")
@commands.has_permissions(manage_guild=True)
async def leaver_set(
    ctx: commands.Context, channel: discord.TextChannel | None = None
):
    target = channel or ctx.channel
    db.update_guild(ctx.guild.id, leave_channel_id=target.id)
    await ctx.send(f"Leave channel set to {target.mention}.")


# ==============================================================================
# MISC SECURITY COMMANDS
# ==============================================================================
@bot.command(name="antilink")
@commands.has_permissions(manage_guild=True)
async def antilink_cmd(ctx: commands.Context, mode: str = "on"):
    enable = mode.lower() in ("on", "enable", "true", "1")
    db.update_guild(ctx.guild.id, antilink_enabled=1 if enable else 0)
    await ctx.send(f"Anti-link **{'ENABLED' if enable else 'DISABLED'}**.")


@bot.command(name="lockdown")
@commands.has_permissions(manage_guild=True)
async def lockdown_cmd(ctx: commands.Context, mode: str = "on"):
    enable = mode.lower() in ("on", "enable", "true", "1")
    db.update_guild(ctx.guild.id, lockdown_active=1 if enable else 0)
    for ch in ctx.guild.text_channels:
        ow = ch.overwrites_for(ctx.guild.default_role)
        ow.send_messages = False if enable else None
        try:
            await ch.set_permissions(ctx.guild.default_role, overwrite=ow)
        except discord.Forbidden:
            pass
    await ctx.send(f"Lockdown **{'ENABLED' if enable else 'DISABLED'}**.")


@bot.command(name="panic")
@commands.has_permissions(administrator=True)
async def panic_cmd(ctx: commands.Context):
    await ctx.send("**PANIC** — locking down all channels...")
    await emergency_lockdown(
        ctx.guild, f"Manual panic by {ctx.author} ({ctx.author.id})"
    )
    await ctx.send(f"All channels locked. Use `{PREFIX}lockdown off` to restore.")


@bot.command(name="raidmode")
@commands.has_permissions(manage_guild=True)
async def raidmode_cmd(ctx: commands.Context, mode: str = "on", min_age_days: int = 7):
    enable = mode.lower() in ("on", "enable", "true", "1")
    db.update_guild(
        ctx.guild.id,
        raid_mode=1 if enable else 0,
        min_account_age_days=max(0, min_age_days),
    )
    await ctx.send(
        f"Anti-raid **{'ENABLED' if enable else 'DISABLED'}** (min age: {min_age_days}d)."
    )


@bot.command(name="protectrole")
@commands.has_permissions(administrator=True)
async def protect_role_cmd(ctx: commands.Context, role: discord.Role):
    db.add_protected_role(ctx.guild.id, role.id)
    await ctx.send(
        f"{role.mention} protected (exempt from mutes only; `.immune` for full immunity)."
    )


@bot.command(name="whitelistbot")
@commands.has_permissions(administrator=True)
async def whitelist_bot_cmd(ctx: commands.Context, bot_id: int):
    db.add_whitelisted_bot(ctx.guild.id, bot_id)
    await ctx.send(f"Bot `{bot_id}` whitelisted.")


@bot.command(name="purge")
@commands.has_permissions(manage_messages=True)
async def purge_cmd(ctx: commands.Context, amount: int = 10):
    limit = max(1, min(amount, 100))
    deleted = await ctx.channel.purge(limit=limit + 1)
    msg = await ctx.send(f"Deleted {max(0, len(deleted) - 1)} messages.")
    await asyncio.sleep(3)
    await msg.delete()


@bot.command(name="secstatus")
@commands.has_permissions(manage_guild=True)
async def sec_status_cmd(ctx: commands.Context):
    cfg = db.get_guild(ctx.guild.id)
    ac = db.get_automod(ctx.guild.id)
    locked_rows = db.list_locked_channels(ctx.guild.id)
    locked_list = ", ".join(f"<#{r['channel_id']}>" for r in locked_rows) or "None"
    protected_ids = db.get_protected_role_ids(ctx.guild.id)
    protected_list = ", ".join(f"<@&{rid}>" for rid in protected_ids) or "None"
    embed = discord.Embed(
        title="Security Bot Configuration", color=discord.Color.blurple()
    )
    embed.add_field(name="Anti-Nuke", value="ON" if cfg["antinuke_enabled"] else "OFF")
    embed.add_field(name="Automod", value="ON" if ac["enabled"] else "OFF")
    embed.add_field(name="Lockdown", value="ON" if cfg["lockdown_active"] else "OFF")
    embed.add_field(name="Raid Mode", value="ON" if cfg["raid_mode"] else "OFF")
    embed.add_field(name="Anti-Link (extra)", value="ON" if cfg["antilink_enabled"] else "OFF")
    embed.add_field(
        name="Log Channel",
        value=f"<#{cfg['log_channel_id']}>" if cfg["log_channel_id"] else "Not set",
    )
    embed.add_field(
        name="Trusted Role",
        value=f"<@&{cfg['trusted_role_id']}>" if cfg["trusted_role_id"] else "Not set",
    )
    embed.add_field(
        name="Immune Role",
        value=f"<@&{cfg['immune_role_id']}>" if cfg["immune_role_id"] else "Not set",
    )
    embed.add_field(
        name="Lockmsg Role",
        value=f"<@&{cfg['lockmsg_role_id']}>" if cfg["lockmsg_role_id"] else "Not set",
    )
    embed.add_field(name="Protected Roles", value=protected_list, inline=False)
    embed.add_field(name="Locked Channels", value=locked_list, inline=False)
    await ctx.send(embed=embed)


# ==============================================================================
# SLASH /say
# ==============================================================================
@bot.tree.command(
    name="say", description="Echo text and an optional image, video, or GIF."
)
@app_commands.describe(
    text="Message text to send",
    media="Optional image, video, or GIF file to attach",
)
async def say_slash(
    interaction: discord.Interaction,
    text: str,
    media: discord.Attachment | None = None,
):
    if not interaction.guild or not isinstance(
        interaction.channel, discord.TextChannel
    ):
        await interaction.response.send_message(
            "Use this inside a server text channel.", ephemeral=True
        )
        return
    await interaction.response.defer(ephemeral=True)
    file_obj = None
    if media is not None:
        raw_bytes = await media.read()
        file_obj = discord.File(io.BytesIO(raw_bytes), filename=media.filename)
    await interaction.channel.send(content=text, file=file_obj)
    await interaction.followup.send("Sent.", ephemeral=True)


# ==============================================================================
# ON_MESSAGE — automod + antinuke + media + autoreply
# ==============================================================================
@bot.event
async def on_message(message: discord.Message):
    if message.author.bot or not message.guild:
        return

    guild = message.guild
    member = (
        message.author
        if isinstance(message.author, discord.Member)
        else guild.get_member(message.author.id)
    )
    cfg = db.get_guild(guild.id)

    # Mass-ping check
    if cfg["antinuke_enabled"] and member:
        tried_mass_ping = message.mention_everyone or bool(
            MASS_PING_REGEX.search(message.content)
        )
        if tried_mass_ping and not can_mass_ping(member, message.channel):
            try:
                await message.delete()
            except discord.HTTPException:
                pass
            await ban_actor(
                guild,
                member,
                "Attempted @everyone / @here without permission",
                target_id=message.channel.id,
            )
            return

    # Extra antilink (independent of automod)
    if (
        cfg["antinuke_enabled"]
        and member
        and not is_mute_exempt(member)
        and not member.guild_permissions.manage_messages
        and LINK_REGEX.search(message.content)
    ):
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        await timeout_member(member, 5, "Sent unauthorized link (Anti-Nuke)")
        return

    if (
        cfg["antilink_enabled"]
        and member
        and not is_mute_exempt(member)
        and not member.guild_permissions.manage_messages
        and LINK_REGEX.search(message.content)
    ):
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        return

    # Media-only
    media_mode = db.get_media_mode(guild.id, message.channel.id)
    if media_mode == "media_only" and member:
        has_bypass = member.guild_permissions.manage_messages or is_immune(member)
        if not has_bypass and not has_media_attachment(message):
            try:
                await message.delete()
            except discord.HTTPException:
                pass
            return

    # Full automod
    if member and not member.bot:
        try:
            if await run_automod(message, member):
                return
        except Exception:
            pass

    # Auto-reply
    if (
        member
        and not member.bot
        and message.content
        and not message.content.startswith(PREFIX)
    ):
        trigger_key = message.content.strip().lower()
        if trigger_key:
            auto_reply = db.get_autoreply(guild.id, trigger_key)
            if auto_reply:
                try:
                    await message.reply(auto_reply, mention_author=False)
                except discord.HTTPException:
                    pass

    await bot.process_commands(message)


@bot.event
async def on_message_edit(before: discord.Message, after: discord.Message):
    """Re-run automod on edited messages."""
    if after.author.bot or not after.guild:
        return
    member = after.author if isinstance(after.author, discord.Member) else None
    if not member:
        return
    if not after.content or after.content == before.content:
        return
    try:
        await run_automod(after, member)
    except Exception:
        pass


# ==============================================================================
# MEMBER EVENTS
# ==============================================================================
@bot.event
async def on_member_join(member: discord.Member):
    guild = member.guild
    cfg = db.get_guild(guild.id)

    if cfg["raid_mode"]:
        now_m = time.monotonic()
        jq = join_events[guild.id]
        jq.append(now_m)
        while jq and now_m - jq[0] > 15.0:
            jq.popleft()
        min_days = cfg["min_account_age_days"] or 0
        age_days = (datetime.now(timezone.utc) - member.created_at).days
        if len(jq) >= 8 or (min_days > 0 and age_days < min_days):
            try:
                await member.kick(reason="Anti-raid / account age policy")
                await send_log(
                    guild,
                    "Anti-Raid Kick",
                    f"**Member:** {member}\n**Age:** {age_days}d",
                    discord.Color.orange(),
                )
                return
            except discord.Forbidden:
                pass

    if (
        member.bot
        and cfg["antinuke_enabled"]
        and not db.is_whitelisted_bot(guild.id, member.id)
    ):
        adder = await fetch_recent_audit_actor(
            guild, discord.AuditLogAction.bot_add, member.id
        )
        adder_member = guild.get_member(adder.id) if adder else None
        if (
            adder_member
            and adder_member.id != guild.owner_id
            and not adder_member.bot
            and not is_immune(adder_member)
        ):
            await ban_actor(
                guild,
                adder_member,
                f"Unauthorized bot added ({member})",
                target_id=member.id,
            )
            await check_nuke_threshold(guild, adder_member.id, "bot_add")
        try:
            await guild.ban(
                member,
                reason="Unauthorized bot addition (anti-nuke)",
                delete_message_seconds=0,
            )
        except discord.Forbidden:
            pass

    if cfg["welcome_channel_id"]:
        w_ch = guild.get_channel(cfg["welcome_channel_id"])
        if isinstance(w_ch, discord.TextChannel):
            text = (
                f"Welcome to our srvr {member.mention}! Enjoy ur stay ur the "
                f"{guild.member_count} member!"
            )
            file_obj = None
            if cfg["welcome_media_filename"] and os.path.exists(
                cfg["welcome_media_filename"]
            ):
                file_obj = discord.File(cfg["welcome_media_filename"])
                text = f"{text}\n"
            elif cfg["welcome_media_url"]:
                text = f"{text}\n{cfg['welcome_media_url']}"
            try:
                await w_ch.send(content=text, file=file_obj)
            except discord.HTTPException:
                pass


@bot.event
async def on_member_remove(member: discord.Member):
    guild = member.guild
    cfg = db.get_guild(guild.id)

    if cfg["leave_channel_id"]:
        l_ch = guild.get_channel(cfg["leave_channel_id"])
        if isinstance(l_ch, discord.TextChannel):
            try:
                await l_ch.send(
                    f"{member.display_name} left the srvr :(\n"
                    f"now we have {guild.member_count} members."
                )
            except discord.HTTPException:
                pass

    if not cfg["antinuke_enabled"]:
        return

    if bot.user and member.id == bot.user.id:
        actor = await fetch_recent_audit_actor(
            guild, discord.AuditLogAction.kick, member.id
        )
        if not actor:
            actor = await fetch_recent_audit_actor(
                guild, discord.AuditLogAction.ban, member.id
            )
        if actor:
            await ban_actor(guild, actor, "Attempted to kick/ban the security bot")
        return

    kick_actor = await fetch_recent_audit_actor(
        guild, discord.AuditLogAction.kick, member.id
    )
    if kick_actor and not kick_actor.bot:
        await check_nuke_threshold(guild, kick_actor.id, "kick")


@bot.event
async def on_member_ban(guild: discord.Guild, user: discord.User):
    cfg = db.get_guild(guild.id)
    if not cfg["antinuke_enabled"]:
        return
    actor = await fetch_recent_audit_actor(
        guild, discord.AuditLogAction.ban, user.id
    )
    if not actor or actor.bot:
        return
    if bot.user and user.id == bot.user.id:
        await ban_actor(guild, actor, "Attempted to ban the security bot")
        return
    await check_nuke_threshold(guild, actor.id, "ban")


# ==============================================================================
# CHANNEL / ROLE / EMOJI / STICKER / WEBHOOK / INTEGRATION / GUILD
# ==============================================================================
@bot.event
async def on_guild_channel_create(channel: discord.abc.GuildChannel):
    cfg = db.get_guild(channel.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    actor = await fetch_recent_audit_actor(
        channel.guild, discord.AuditLogAction.channel_create, channel.id
    )
    if actor and not actor.bot:
        await ban_actor(
            channel.guild,
            actor,
            f"Created {type(channel).__name__} ({channel.name})",
            channel.id,
        )
        await check_nuke_threshold(channel.guild, actor.id, "channel_create")


@bot.event
async def on_guild_channel_delete(channel: discord.abc.GuildChannel):
    cfg = db.get_guild(channel.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if channel.id == cfg["log_channel_id"]:
        return
    actor = await fetch_recent_audit_actor(
        channel.guild, discord.AuditLogAction.channel_delete, channel.id
    )
    if actor and not actor.bot:
        await check_nuke_threshold(channel.guild, actor.id, "channel_delete")
        await ban_actor(
            channel.guild,
            actor,
            f"Deleted {type(channel).__name__} ({channel.name})",
            channel.id,
        )


@bot.event
async def on_guild_role_create(role: discord.Role):
    cfg = db.get_guild(role.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if role.name in (".trusted", ".immune", ".img", ".lockmsg"):
        return
    actor = await fetch_recent_audit_actor(
        role.guild, discord.AuditLogAction.role_create, role.id
    )
    if actor and not actor.bot:
        await ban_actor(
            role.guild, actor, f"Created role ({role.name})", role.id
        )
        await check_nuke_threshold(role.guild, actor.id, "role_create")


@bot.event
async def on_guild_role_delete(role: discord.Role):
    cfg = db.get_guild(role.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    actor = await fetch_recent_audit_actor(
        role.guild, discord.AuditLogAction.role_delete, role.id
    )
    if actor and not actor.bot:
        await check_nuke_threshold(role.guild, actor.id, "role_delete")
        await ban_actor(
            role.guild, actor, f"Deleted role ({role.name})", role.id
        )


@bot.event
async def on_guild_role_update(before: discord.Role, after: discord.Role):
    cfg = db.get_guild(after.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    guild = after.guild
    if not before.permissions.administrator and after.permissions.administrator:
        actor = await fetch_recent_audit_actor(
            guild, discord.AuditLogAction.role_update, after.id
        )
        if actor and not actor.bot:
            await ban_actor(
                guild, actor, f"Granted Administrator to '{after.name}'", after.id
            )
        return
    if bot.user and guild.me:
        if (
            before in guild.me.roles
            and before.permissions.administrator
            and not after.permissions.administrator
        ):
            actor = await fetch_recent_audit_actor(
                guild, discord.AuditLogAction.role_update, after.id
            )
            if actor and not actor.bot and actor.id != guild.owner_id:
                await ban_actor(
                    guild,
                    actor,
                    f"Revoked Administrator from bot's role '{after.name}'",
                    after.id,
                )


@bot.event
async def on_member_update(before: discord.Member, after: discord.Member):
    if not bot.user or after.id != bot.user.id:
        return
    cfg = db.get_guild(after.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if {r.id for r in before.roles} == {r.id for r in after.roles}:
        return
    actor = await fetch_recent_audit_actor(
        after.guild, discord.AuditLogAction.member_role_update, after.id
    )
    if not actor or actor.bot or actor.id == after.guild.owner_id:
        return
    actor_member = after.guild.get_member(actor.id)
    if actor_member and not is_immune(actor_member):
        await ban_actor(
            after.guild, actor_member, "Modified security bot's own roles"
        )


@bot.event
async def on_webhooks_update(channel: discord.abc.GuildChannel):
    cfg = db.get_guild(channel.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    actor = await fetch_recent_audit_actor(
        channel.guild, discord.AuditLogAction.webhook_create
    )
    if actor and not actor.bot:
        await ban_actor(
            channel.guild,
            actor,
            f"Created webhook in #{channel.name}",
            channel.id,
        )
        await check_nuke_threshold(channel.guild, actor.id, "webhook_create")
        return
    actor = await fetch_recent_audit_actor(
        channel.guild, discord.AuditLogAction.webhook_delete
    )
    if actor and not actor.bot:
        await ban_actor(
            channel.guild,
            actor,
            f"Deleted webhook in #{channel.name}",
            channel.id,
        )


@bot.event
async def on_audit_log_entry_create(entry: discord.AuditLogEntry):
    guild = entry.guild
    cfg = db.get_guild(guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if entry.action == discord.AuditLogAction.integration_create:
        actor = entry.user
        if actor and not actor.bot:
            await ban_actor(guild, actor, "Added a guild integration")


@bot.event
async def on_thread_create(thread: discord.Thread):
    cfg = db.get_guild(thread.guild.id)
    if not cfg["antinuke_enabled"]:
        return
    try:
        async for entry in thread.guild.audit_logs(
            limit=3, action=discord.AuditLogAction.thread_create
        ):
            age = (datetime.now(timezone.utc) - entry.created_at).total_seconds()
            if age > 6.0:
                continue
            actor = entry.user
            if actor and not actor.bot:
                member = thread.guild.get_member(actor.id)
                if member and not is_immune(member):
                    # Track thread spam
                    key = (thread.guild.id, actor.id, "thread_create")
                    now = time.monotonic()
                    q = nuke_actors[key]
                    q.append(now)
                    while q and now - q[0] > 15.0:
                        q.popleft()
                    if len(q) >= 5:
                        q.clear()
                        await ban_actor(
                            thread.guild, member, "Thread create spam (5+)"
                        )
            break
    except discord.Forbidden:
        pass


@bot.event
async def on_guild_emojis_update(
    guild: discord.Guild,
    before: list[discord.Emoji],
    after: list[discord.Emoji],
):
    cfg = db.get_guild(guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if len(after) < len(before):
        actor = await fetch_recent_audit_actor(
            guild, discord.AuditLogAction.emoji_delete
        )
        if actor and not actor.bot:
            await check_nuke_threshold(guild, actor.id, "emoji_delete")
            await ban_actor(guild, actor, "Deleted a server emoji")


@bot.event
async def on_guild_stickers_update(
    guild: discord.Guild,
    before: list[discord.Sticker],
    after: list[discord.Sticker],
):
    cfg = db.get_guild(guild.id)
    if not cfg["antinuke_enabled"]:
        return
    if len(after) < len(before):
        actor = await fetch_recent_audit_actor(
            guild, discord.AuditLogAction.sticker_delete
        )
        if actor and not actor.bot:
            await check_nuke_threshold(guild, actor.id, "sticker_delete")
            await ban_actor(guild, actor, "Deleted a server sticker")


@bot.event
async def on_guild_update(before: discord.Guild, after: discord.Guild):
    cfg = db.get_guild(after.id)
    if not cfg["antinuke_enabled"]:
        return

    changed = []
    if before.name != after.name:
        changed.append("server name")
    if before.icon != after.icon:
        changed.append("server icon")
    if getattr(before, "description", None) != getattr(after, "description", None):
        changed.append("server description")
    if getattr(before, "vanity_url_code", None) != getattr(
        after, "vanity_url_code", None
    ):
        changed.append("vanity URL")
    if getattr(before, "banner", None) != getattr(after, "banner", None):
        changed.append("server banner")
    if getattr(before, "splash", None) != getattr(after, "splash", None):
        changed.append("invite splash")

    if changed:
        actor = await fetch_recent_audit_actor(
            after, discord.AuditLogAction.guild_update, after.id
        )
        if actor and not actor.bot:
            await ban_actor(
                after,
                actor,
                f"Modified {', '.join(changed)}",
                target_id=after.id,
            )


@bot.event
async def on_ready():
    try:
        await bot.tree.sync()
    except discord.HTTPException:
        pass
    print(f"Security bot online as {bot.user} ({bot.user.id})")
    for guild in bot.guilds:
        if not guild.me:
            continue
        if not guild.me.guild_permissions.administrator:
            print(
                f"[WARN] Bot lacks Administrator in: {guild.name} ({guild.id})"
            )


@bot.event
async def on_command_error(ctx: commands.Context, error: commands.CommandError):
    if isinstance(error, commands.CheckFailure):
        return
    elif isinstance(error, commands.MissingPermissions):
        await ctx.send("You do not have permission to use that command.")
    elif isinstance(error, commands.BotMissingPermissions):
        await ctx.send("I am missing permissions needed for that action.")
    elif isinstance(error, commands.CommandNotFound):
        return
    else:
        await ctx.send(f"Error: {error}")


if __name__ == "__main__":
    if TOKEN == "YOUR_BOT_TOKEN_HERE":
        raise RuntimeError("Set your bot token in TOKEN before running.")
    bot.run(TOKEN)
