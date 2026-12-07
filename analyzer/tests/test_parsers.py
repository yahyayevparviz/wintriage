import json
import struct
from datetime import UTC, datetime

from wta.analyzers.eventlogs import _walk_payload, parse_event_xml
from wta.analyzers.persistence import first_token, parse_task_xml
from wta.analyzers.useractivity import parse_recycle_i
from wta.util import from_webkit, is_external_ip, levenshtein, parse_time

EVENT_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><TimeCreated SystemTime="2026-11-30 04:06:00.123456"/>
<Channel>Security</Channel><Computer>WS01</Computer></System><EventData><Data Name="TargetUserName">alice</Data>
<Data Name="LogonType">10</Data><Data Name="IpAddress">203.0.113.9</Data></EventData></Event>"""

RDP_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1149</EventID>
<TimeCreated SystemTime="2026-11-30T04:06:00Z"/><Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel>
</System><UserData><EventXML xmlns="Event_NS"><Param1>alice</Param1><Param2>WS01</Param2><Param3>203.0.113.9</Param3></EventXML></UserData></Event>"""


def test_parse_event_xml_eventdata():
    ev = parse_event_xml(EVENT_XML)
    assert ev.event_id == 4624 and ev.channel == "Security"
    assert ev.get("TargetUserName") == "alice" and ev.get("LogonType") == "10"
    assert ev.time == datetime(2026, 11, 30, 4, 6, 0, 123456, tzinfo=UTC)


def test_parse_event_xml_userdata():
    ev = parse_event_xml(RDP_XML)
    assert ev.get("Param3") == "203.0.113.9"


def test_parse_event_xml_rejects_dtd():
    assert parse_event_xml('<!DOCTYPE x [<!ENTITY a "b">]><Event/>') is None


def test_evtxecmd_payload_walk():
    out = {}
    _walk_payload(json.loads('{"EventData":{"Data":[{"@Name":"ServiceName","#text":"evil"},{"@Name":"ImagePath","#text":"c:\\\\x.exe"}]}}'), out)
    assert out == {"ServiceName": "evil", "ImagePath": "c:\\x.exe"}


def test_task_xml_utf16_and_dtd():
    xml = ('<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
           "<RegistrationInfo><Author>me</Author></RegistrationInfo><Actions><Exec><Command>c:\\x.exe</Command>"
           "<Arguments>-a</Arguments></Exec></Actions></Task>")
    info = parse_task_xml(b"\xff\xfe" + xml.encode("utf-16-le"))
    assert info["author"] == "me" and info["actions"] == [("c:\\x.exe", "-a")]
    assert parse_task_xml(b'<!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><Task>&x;</Task>') is None
    assert parse_task_xml(b"not xml at all") is None


def test_recycle_v1_and_v2():
    ft = 133_000_000_000_000_000
    name = "C:\\x\\a.exe"
    v1 = struct.pack("<qqq", 1, 10, ft) + name.encode("utf-16-le").ljust(520, b"\0")
    enc = (name + "\0").encode("utf-16-le")
    v2 = struct.pack("<qqqi", 2, 10, ft, len(enc) // 2) + enc
    assert parse_recycle_i(v1)[0] == name
    assert parse_recycle_i(v2)[0] == name
    assert parse_recycle_i(v2)[2] == parse_recycle_i(v1)[2]
    assert parse_recycle_i(b"short") is None
    assert parse_recycle_i(struct.pack("<qqqi", 2, 1, ft, 999999)) is None  # bounds checked


def test_first_token():
    assert first_token('"C:\\Program Files\\a b\\x.exe" -arg') == "C:\\Program Files\\a b\\x.exe"
    assert first_token("C:\\Program Files\\Vendor\\agent.exe -service") == "C:\\Program Files\\Vendor\\agent.exe"
    assert first_token("rundll32.exe shell32.dll,x") == "rundll32.exe"


def test_time_helpers():
    assert parse_time("2026-12-01T10:00:00.1234567Z") == datetime(2026, 12, 1, 10, 0, 0, 123456, tzinfo=UTC)
    assert parse_time("2026-12-01 10:00:00") == datetime(2026, 12, 1, 10, tzinfo=UTC)
    assert parse_time("2026-12-01T12:00:00+02:00") == datetime(2026, 12, 1, 10, tzinfo=UTC)
    assert parse_time("garbage") is None and parse_time("") is None
    assert from_webkit(13_380_000_000_000_000).year == 2024
    assert from_webkit(0) is None


def test_ip_and_distance():
    assert is_external_ip("203.0.113.9") and is_external_ip("8.8.8.8") and is_external_ip("2001:4860::1")
    assert not is_external_ip("10.1.2.3") and not is_external_ip("::1") and not is_external_ip("fe80::1%12")
    assert not is_external_ip("::ffff:192.168.1.1") and not is_external_ip("-")
    assert levenshtein("svchost", "scvhost") == 1 and levenshtein("lsass", "lsasss") == 1
