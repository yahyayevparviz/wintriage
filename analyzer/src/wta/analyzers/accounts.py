"""Local accounts, Administrators membership, logon sessions."""

from __future__ import annotations

from datetime import timedelta

from wta.analyzers.base import Context, analyzer
from wta.util import parse_time, truthy

USERS = r"Volatile\accounts\local_users.csv"
MEMBERS = r"Volatile\accounts\local_group_members.csv"
ADMINS_SID = "S-1-5-32-544"
RDP_USERS_SID = "S-1-5-32-555"


@analyzer("accounts", "Local accounts and sessions")
def run(ctx: Context) -> str | None:
    case = ctx.case
    lists = ctx.rules.lists
    collected = case.collection_time
    users = case.csv("Volatile/accounts/local_users.csv")
    rows = []
    for u in users:
        name = u.get("name", "")
        enabled = truthy(u.get("enabled"))
        pls = parse_time(u.get("password_last_set"))
        ev = f"{name} ({u.get('sid')}) enabled={u.get('enabled')} password_last_set={u.get('password_last_set')}"
        if enabled and name.lower() in lists["builtin_disabled_accounts"]:
            ctx.hit("ACC-002", ev, USERS)
        if enabled and pls and collected and collected - timedelta(days=ctx.options.recent_days) <= pls <= collected + timedelta(days=1):
            ctx.hit("ACC-001", ev, USERS, pls)
        if enabled and u.get("password_required") and not truthy(u.get("password_required")):
            ctx.hit("ACC-004", ev, USERS)
        rows.append([name, u.get("sid"), u.get("enabled"), u.get("last_logon_utc"), u.get("password_last_set"),
                     u.get("password_required"), u.get("description")])
    ctx.section("local_users", "Local users", ["Name", "SID", "Enabled", "Last logon", "Password set", "Pwd required", "Description"], rows)

    default_admins = {a.lower() for a in lists["default_admin_members"]}
    priv_rows = []
    for m in case.csv("Volatile/accounts/local_group_members.csv"):
        gsid = m.get("group_sid", "")
        if gsid not in (ADMINS_SID, RDP_USERS_SID):
            continue
        member = m.get("member", "")
        short = member.split("\\")[-1].lower()
        msid = m.get("member_sid", "")
        priv_rows.append([m.get("group"), member, msid, m.get("object_class"), m.get("source")])
        if gsid == ADMINS_SID and short not in default_admins and not msid.endswith("-500") and not member.startswith("<"):
            ctx.hit("ACC-003", f"{m.get('group')}: {member} ({msid}, {m.get('object_class')})", MEMBERS, dedupe=member.lower())
    ctx.section("privileged_members", "Administrators / Remote Desktop Users members",
                ["Group", "Member", "SID", "Class", "Source"], priv_rows)

    sess = []
    for s in case.csv("Volatile/sessions/logon_sessions.csv"):
        if s.get("logon_type") in ("2", "10", "11", "3", "9"):
            sess.append([s.get("domain"), s.get("user"), s.get("logon_type_name"), s.get("auth_package"), s.get("start_utc")])
            t = parse_time(s.get("start_utc"))
            if s.get("logon_type") in ("2", "10", "11"):
                ctx.result.add_event(t, "session", f"{s.get('logon_type_name')} logon session: {s.get('domain')}\\{s.get('user')}")
    ctx.section("sessions", "Logon sessions at collection time", ["Domain", "User", "Type", "Auth", "Start (UTC)"], sess)
    return f"{len(users)} local users"
