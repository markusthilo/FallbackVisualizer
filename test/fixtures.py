#!/usr/bin/env python3
"""Write a directory tree of synthetic evidence for the module tests.

    fixtures.py DEST

Every file is made up. The people, numbers, addresses and messages do not
exist. The tree covers what the decoders read: browser databases, phone and
chat databases, documents, mail, media with positions, and files that the
analysis modules should report. Run mkexport.py on DEST to get an export.
"""

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(HERE, "assets")

T0 = 1709283600  # 2024-03-01T09:00:00Z
HOUR = 3600
DAY = 86400

ALICE = "alice.meyer@example.org"
BOB = "bob.keller@example.net"
CAROL = "carol.nowak@example.com"
DAVE = "dave.trader@example.net"
ALICE_TEL = "+4915112345678"
BOB_TEL = "+4917098765432"
CAROL_TEL = "+33612345678"
DAVE_TEL = "+447700900123"


def webkit(t):
    return (t + 11644473600) * 1000000


def mac(t):
    return t - 978307200


def filetime(t):
    return (t + 11644473600) * 10000000


def put(root, rel, data, mtime=T0):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with open(path, "wb") as fh:
        fh.write(data)
    os.utime(path, (mtime, mtime))
    return path


def database(root, rel, script, rows, mtime=T0):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.executescript(script)
    for sql, values in rows:
        con.executemany(sql, values)
    con.commit()
    con.close()
    os.utime(path, (mtime, mtime))


# ---- browsers ----

def chrome(root):
    base = "Users/alice/AppData/Local/Google/Chrome/User Data/Default/"
    pages = [
        (1, "https://www.example.org/", "Example Domain", 3, 1, T0 + 600),
        (2, "https://maps.example.org/route?from=Berlin&to=Paris", "Route Berlin to Paris", 1, 0, T0 + 900),
        (3, "https://search.example.org/?q=how+to+wipe+a+disk", "how to wipe a disk - Search", 1, 0, T0 + DAY),
        (4, "https://coins.example.net/wallet", "Wallet overview", 4, 2, T0 + DAY + 400),
        (5, "https://files.example.net/get/ledger.zip", "", 1, 0, T0 + 2 * DAY),
        (6, "https://search.example.org/?q=cheap+flights+lisbon", "cheap flights lisbon - Search", 1, 0, T0 + 3 * DAY),
    ]
    visits = [
        (1, 1, T0 + 300, 0, 1), (2, 1, T0 + 600, 0, 0), (3, 2, T0 + 900, 2, 0),
        (4, 3, T0 + DAY, 0, 5), (5, 4, T0 + DAY + 100, 4, 0), (6, 4, T0 + DAY + 400, 0, 1),
        (7, 5, T0 + 2 * DAY, 6, 0), (8, 6, T0 + 3 * DAY, 0, 5), (9, 1, T0 + 3 * DAY + 50, 0, 8),
        (10, 4, T0 + 4 * DAY, 0, 2), (11, 4, T0 + 5 * DAY, 0, 1),
    ]
    database(root, base + "History", """
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER,
            typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER DEFAULT 0);
        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER,
            transition INTEGER, segment_id INTEGER, visit_duration INTEGER DEFAULT 0);
        CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term LONGVARCHAR,
            normalized_term LONGVARCHAR);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
            target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER, total_bytes INTEGER,
            state INTEGER, danger_type INTEGER, interrupt_reason INTEGER, end_time INTEGER, opened INTEGER,
            referrer VARCHAR, tab_url VARCHAR, mime_type VARCHAR);
        CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR);
    """, [
        ("INSERT INTO urls VALUES(?,?,?,?,?,?,0)",
         [(i, u, t, c, ty, webkit(last)) for i, u, t, c, ty, last in pages]),
        ("INSERT INTO visits VALUES(?,?,?,?,?,0,0)",
         [(i, u, webkit(t), f, tr | 0x30000000) for i, u, t, f, tr in visits]),
        ("INSERT INTO keyword_search_terms VALUES(2,?,?,?)",
         [(3, "how to wipe a disk", "how to wipe a disk"), (6, "cheap flights lisbon", "cheap flights lisbon")]),
        ("INSERT INTO downloads VALUES(?,?,?,?,?,?,?,?,0,0,?,?,?,?,?)", [
            (1, "a1", "C:\\Users\\alice\\Downloads\\ledger.zip", "C:\\Users\\alice\\Downloads\\ledger.zip",
             webkit(T0 + 2 * DAY), 48213, 48213, 1, webkit(T0 + 2 * DAY + 4), 1,
             "https://coins.example.net/wallet", "https://coins.example.net/wallet", "application/zip"),
            (2, "a2", "C:\\Users\\alice\\Downloads\\eraser-setup.exe", "C:\\Users\\alice\\Downloads\\eraser-setup.exe",
             webkit(T0 + 2 * DAY + 900), 1200, 9000000, 2, 0, 0, "", "https://tools.example.org/", "application/octet-stream"),
        ]),
        ("INSERT INTO downloads_url_chains VALUES(?,?,?)", [
            (1, 0, "https://files.example.net/get/ledger.zip"),
            (2, 0, "https://tools.example.org/dl?id=7"), (2, 1, "https://cdn.example.org/eraser-setup.exe"),
        ]),
    ], T0 + 5 * DAY)
    database(root, base + "Login Data", """
        CREATE TABLE logins(origin_url VARCHAR, action_url VARCHAR, username_element VARCHAR,
            username_value VARCHAR, password_element VARCHAR, password_value BLOB, signon_realm VARCHAR,
            date_created INTEGER, blacklisted_by_user INTEGER, times_used INTEGER);
    """, [("INSERT INTO logins VALUES(?,?,?,?,?,?,?,?,?,?)", [
        ("https://coins.example.net/login", "https://coins.example.net/session", "user", "alice_m", "pass",
         b"v10" + bytes(range(40)), "https://coins.example.net/", webkit(T0 + DAY + 90), 0, 7),
        ("https://mail.example.org/", "https://mail.example.org/auth", "email", ALICE, "pw",
         b"v10" + bytes(range(28)), "https://mail.example.org/", webkit(T0 + 200), 0, 21),
    ])], T0 + DAY)
    database(root, base + "Web Data", """
        CREATE TABLE autofill(name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER,
            date_last_used INTEGER, count INTEGER);
    """, [("INSERT INTO autofill VALUES(?,?,?,?,?,?)", [
        ("email", ALICE, ALICE, T0 + 200, T0 + 4 * DAY, 9),
        ("iban", "DE89370400440532013000", "de89370400440532013000", T0 + DAY, T0 + DAY, 1),
        ("city", "Berlin", "berlin", T0 + 250, T0 + 3 * DAY, 4),
    ])], T0 + 4 * DAY)
    database(root, base + "Network/Cookies", """
        CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB,
            path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER);
    """, [("INSERT INTO cookies VALUES(?,?,?,?,?,?,?,?,?,?)", [
        (webkit(T0 + 300), ".example.org", "session", "", b"v10" + bytes(32), "/", webkit(T0 + 90 * DAY), 1, 1,
         webkit(T0 + 3 * DAY)),
        (webkit(T0 + DAY + 100), "coins.example.net", "uid", "alice_m", b"", "/", webkit(T0 + 30 * DAY), 1, 0,
         webkit(T0 + 5 * DAY)),
    ])], T0 + 5 * DAY)
    put(root, base + "Bookmarks", json.dumps({
        "checksum": "0", "version": 1,
        "roots": {
            "bookmark_bar": {"type": "folder", "name": "Bookmarks bar", "children": [
                {"type": "url", "name": "Wallet overview", "url": "https://coins.example.net/wallet",
                 "date_added": str(webkit(T0 + DAY + 500))},
                {"type": "folder", "name": "Travel", "children": [
                    {"type": "url", "name": "Lisbon flights", "url": "https://fly.example.org/lis",
                     "date_added": str(webkit(T0 + 3 * DAY + 60))}]},
            ]},
            "other": {"type": "folder", "name": "Other bookmarks", "children": []},
            "synced": {"type": "folder", "name": "Mobile bookmarks", "children": []},
        }}, indent=1), T0 + 3 * DAY)


def firefox(root):
    base = "Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/k3x9.default/"
    us = 1000000
    database(root, base + "places.sqlite", """
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER,
            hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0, last_visit_date INTEGER);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER,
            visit_date INTEGER, visit_type INTEGER);
        CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER,
            title LONGVARCHAR, dateAdded INTEGER, lastModified INTEGER);
    """, [
        ("INSERT INTO moz_places VALUES(?,?,?,?,0,?,?)", [
            (1, "https://news.example.org/", "News", 2, 1, (T0 + 6 * DAY) * us),
            (2, "https://forum.example.net/thread/4411", "Selling hardware wallet - Forum", 1, 0, (T0 + 6 * DAY + 300) * us),
            (3, "https://vpn.example.org/download", "Download VPN client", 1, 0, (T0 + 7 * DAY) * us),
        ]),
        ("INSERT INTO moz_historyvisits VALUES(?,?,?,?,?)", [
            (1, 0, 1, (T0 + 5 * DAY + 700) * us, 2), (2, 0, 1, (T0 + 6 * DAY) * us, 1),
            (3, 2, 2, (T0 + 6 * DAY + 300) * us, 1), (4, 0, 3, (T0 + 7 * DAY) * us, 2),
        ]),
        ("INSERT INTO moz_bookmarks VALUES(?,?,?,?,?,?,?)", [
            (1, 2, None, 0, "menu", (T0) * us, (T0) * us),
            (2, 1, 2, 1, "Hardware wallet thread", (T0 + 6 * DAY + 400) * us, (T0 + 6 * DAY + 400) * us),
        ]),
    ], T0 + 7 * DAY)
    database(root, base + "formhistory.sqlite", """
        CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT, timesUsed INTEGER,
            firstUsed INTEGER, lastUsed INTEGER);
    """, [("INSERT INTO moz_formhistory VALUES(?,?,?,?,?,?)", [
        (1, "searchbar-history", "hardware wallet resale", 2, (T0 + 6 * DAY) * us, (T0 + 6 * DAY + 200) * us),
        (2, "username", "alice_m", 5, (T0 + 5 * DAY) * us, (T0 + 7 * DAY) * us),
    ])], T0 + 7 * DAY)
    database(root, base + "cookies.sqlite", """
        CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT,
            expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER);
    """, [("INSERT INTO moz_cookies VALUES(?,?,?,?,?,?,?,?,?,?)", [
        (1, "sid", "f00dfeed", "forum.example.net", "/", T0 + 40 * DAY, (T0 + 7 * DAY) * us, (T0 + 6 * DAY + 300) * us, 1, 1),
    ])], T0 + 7 * DAY)


def safari(root):
    database(root, "Users/alice/Library/Safari/History.db", """
        CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
        CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT,
            load_successful INTEGER, http_non_get INTEGER, redirect_source INTEGER);
    """, [
        ("INSERT INTO history_items VALUES(?,?,?)", [
            (1, "https://weather.example.org/lisbon", 2), (2, "https://hotel.example.org/booking/88231", 1)]),
        ("INSERT INTO history_visits VALUES(?,?,?,?,1,0,?)", [
            (1, 1, mac(T0 + 8 * DAY) + 0.25, "Weather Lisbon", None),
            (2, 1, mac(T0 + 8 * DAY + 3000) + 0.5, "Weather Lisbon", None),
            (3, 2, mac(T0 + 8 * DAY + 3300) + 0.75, "Your booking", 2),
        ]),
    ], T0 + 8 * DAY)


# ---- phones and chats ----

def phone(root):
    ms = 1000
    database(root, "data/data/com.android.providers.telephony/databases/mmssms.db", """
        CREATE TABLE sms(_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, read INTEGER,
            type INTEGER, subject TEXT, body TEXT, service_center TEXT);
    """, [("INSERT INTO sms VALUES(?,?,?,?,1,?,NULL,?,?)", [
        (1, 1, BOB_TEL, (T0 + 1000) * ms, 1, "Are we still on for Friday?", "+491710760000"),
        (2, 1, BOB_TEL, (T0 + 1100) * ms, 2, "Yes. Bring the ledger.", None),
        (3, 2, DAVE_TEL, (T0 + DAY + 50) * ms, 1, "Payment sent, check the wallet.", "+447785016005"),
        (4, 2, DAVE_TEL, (T0 + DAY + 300) * ms, 2, "Got it, thanks.", None),
        (5, 3, CAROL_TEL, (T0 + 3 * DAY) * ms, 1, "Lisbon next week? I found cheap flights.", "+33609001390"),
        (6, 3, CAROL_TEL, (T0 + 3 * DAY + 500) * ms, 2, "Booked. See you at the gate.", None),
        (7, 1, BOB_TEL, (T0 + 4 * DAY) * ms, 1, "Delete the old spreadsheet when you are done.", "+491710760000"),
    ])], T0 + 4 * DAY)
    database(root, "data/data/com.android.providers.contacts/databases/calllog.db", """
        CREATE TABLE calls(_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER,
            name TEXT);
    """, [("INSERT INTO calls VALUES(?,?,?,?,?,?)", [
        (1, BOB_TEL, (T0 + 500) * ms, 182, 2, "Bob Keller"),
        (2, BOB_TEL, (T0 + DAY) * ms, 0, 3, "Bob Keller"),
        (3, DAVE_TEL, (T0 + DAY + 30) * ms, 64, 1, None),
        (4, CAROL_TEL, (T0 + 3 * DAY + 900) * ms, 411, 2, "Carol Nowak"),
        (5, DAVE_TEL, (T0 + 5 * DAY) * ms, 23, 1, None),
    ])], T0 + 5 * DAY)
    database(root, "data/data/com.android.providers.contacts/databases/contacts2.db", """
        CREATE TABLE raw_contacts(_id INTEGER PRIMARY KEY, display_name TEXT, account_name TEXT,
            times_contacted INTEGER, last_time_contacted INTEGER, deleted INTEGER DEFAULT 0);
        CREATE TABLE mimetypes(_id INTEGER PRIMARY KEY, mimetype TEXT);
        CREATE TABLE data(_id INTEGER PRIMARY KEY, raw_contact_id INTEGER, mimetype_id INTEGER, data1 TEXT);
    """, [
        ("INSERT INTO mimetypes VALUES(?,?)", [
            (1, "vnd.android.cursor.item/phone_v2"), (2, "vnd.android.cursor.item/email_v2"),
            (3, "vnd.android.cursor.item/name")]),
        ("INSERT INTO raw_contacts VALUES(?,?,?,?,?,0)", [
            (1, "Bob Keller", ALICE, 12, (T0 + 4 * DAY) * ms), (2, "Carol Nowak", ALICE, 5, (T0 + 3 * DAY) * ms)]),
        ("INSERT INTO data VALUES(?,?,?,?)", [
            (1, 1, 3, "Bob Keller"), (2, 1, 1, BOB_TEL), (3, 1, 2, BOB),
            (4, 2, 1, CAROL_TEL), (5, 2, 2, CAROL)]),
    ], T0 + 4 * DAY)
    database(root, "data/data/org.telegram.messenger/files/cache4.db", """
        CREATE TABLE messages(mid INTEGER, uid INTEGER, date INTEGER, data BLOB, out INTEGER);
        CREATE TABLE users(uid INTEGER, name TEXT);
        CREATE TABLE dialogs(did INTEGER, date INTEGER);
    """, [
        ("INSERT INTO users VALUES(?,?)", [(55, "Bob Keller")]),
        ("INSERT INTO dialogs VALUES(?,?)", [(55, T0 + DAY)]),
        ("INSERT INTO messages VALUES(?,?,?,?,?)", [
            (1, 55, T0 + DAY, b"\x01\x02Bring the ledger tonight.\x00", 0),
            (2, 55, T0 + DAY + 60, b"\x01\x02On my way.\x00", 1),
        ]),
    ], T0 + DAY)
    database(root, "data/data/com.whatsapp/databases/msgstore.db", """
        CREATE TABLE messages(_id INTEGER PRIMARY KEY, key_remote_jid TEXT, key_from_me INTEGER, data TEXT,
            timestamp INTEGER, media_name TEXT, media_mime_type TEXT, media_size INTEGER, latitude REAL,
            longitude REAL, remote_resource TEXT);
    """, [("INSERT INTO messages VALUES(?,?,?,?,?,?,?,?,?,?,?)", [
        (1, "-1", 0, None, 0, None, None, 0, 0, 0, None),
        (2, "33612345678@s.whatsapp.net", 0, "Landing at 14:20, terminal 1", (T0 + 10 * DAY) * ms, None, None, 0, 0, 0, None),
        (3, "33612345678@s.whatsapp.net", 1, "I am at the tower, come here", (T0 + 10 * DAY + 4000) * ms, None, None, 0, 0, 0, None),
        (4, "33612345678@s.whatsapp.net", 1, None, (T0 + 10 * DAY + 4060) * ms, None, None, 0, 38.6916, -9.2160, None),
        (5, "447700900123@s.whatsapp.net", 0, "Second transfer tonight. Same address.", (T0 + 11 * DAY) * ms, None, None, 0, 0, 0, None),
        (6, "447700900123@s.whatsapp.net", 1, "ok", (T0 + 11 * DAY + 90) * ms, None, None, 0, 0, 0, None),
        (7, "4915112345678-1709280000@g.us", 0, "Group dinner on Saturday?", (T0 + 11 * DAY + 500) * ms, None, None, 0, 0, 0,
         "4917098765432@s.whatsapp.net"),
        (8, "33612345678@s.whatsapp.net", 0, None, (T0 + 11 * DAY + 800) * ms, "IMG-20240312-WA0003.jpg", "image/jpeg", 48211, 0, 0, None),
    ])], T0 + 11 * DAY)
    database(root, "private/var/mobile/Library/SMS/sms.db", """
        CREATE TABLE handle(ROWID INTEGER PRIMARY KEY, id TEXT);
        CREATE TABLE message(ROWID INTEGER PRIMARY KEY, text TEXT, handle_id INTEGER, date INTEGER,
            is_from_me INTEGER, service TEXT, is_read INTEGER);
    """, [
        ("INSERT INTO handle VALUES(?,?)", [(1, BOB_TEL), (2, CAROL)]),
        ("INSERT INTO message VALUES(?,?,?,?,?,?,1)", [
            (1, "Call me when you land.", 1, mac(T0 + 9 * DAY) * 1000000000, 0, "SMS"),
            (2, "Will do.", 1, mac(T0 + 9 * DAY + 120) * 1000000000, 1, "SMS"),
            (3, "Sent you the itinerary by mail.", 2, mac(T0 + 9 * DAY + 900) * 1000000000, 0, "iMessage"),
        ]),
    ], T0 + 9 * DAY)
    database(root, "private/var/mobile/Library/CallHistoryDB/CallHistory.storedata", """
        CREATE TABLE ZCALLRECORD(Z_PK INTEGER PRIMARY KEY, ZADDRESS BLOB, ZDATE REAL, ZDURATION REAL,
            ZORIGINATED INTEGER, ZANSWERED INTEGER, ZSERVICE_PROVIDER TEXT);
    """, [("INSERT INTO ZCALLRECORD VALUES(?,?,?,?,?,?,?)", [
        (1, BOB_TEL.encode(), mac(T0 + 9 * DAY + 3000) + 0.5, 95.2, 1, 1, "com.apple.Telephony"),
        (2, CAROL_TEL.encode(), mac(T0 + 9 * DAY + 5000) + 0.1, 0.0, 0, 0, "com.apple.Telephony"),
    ])], T0 + 9 * DAY)
    database(root, "Users/alice/AppData/Roaming/Skype/alice.meyer/main.db", """
        CREATE TABLE Messages(id INTEGER PRIMARY KEY, convo_id INTEGER, author TEXT, from_dispname TEXT,
            dialog_partner TEXT, body_xml TEXT, timestamp INTEGER, chatname TEXT, edited_by TEXT,
            edited_timestamp INTEGER, type INTEGER);
        CREATE TABLE Participants(convo_id INTEGER, identity TEXT);
        CREATE TABLE Calls(id INTEGER PRIMARY KEY, begin_timestamp INTEGER, host_identity TEXT, duration INTEGER,
            is_incoming INTEGER, topic TEXT);
        CREATE TABLE CallMembers(call_db_id INTEGER, identity TEXT);
        CREATE TABLE Transfers(id INTEGER PRIMARY KEY, type INTEGER, partner_handle TEXT, partner_dispname TEXT,
            filename TEXT, filepath TEXT, filesize TEXT, bytestransferred TEXT, starttime INTEGER,
            finishtime INTEGER);
    """, [
        ("INSERT INTO Participants VALUES(?,?)", [(1, "alice.meyer"), (1, "dave_trader")]),
        ("INSERT INTO Messages VALUES(?,?,?,?,?,?,?,?,?,?,61)", [
            (1, 1, "dave_trader", "Dave", "dave_trader", "Can you do 0.5 today?", T0 + 2 * DAY + 100,
             "#alice.meyer/$dave_trader;1a2b", None, None),
            (2, 1, "alice.meyer", "Alice Meyer", "dave_trader", "Yes, sending the file with the addresses.",
             T0 + 2 * DAY + 160, "#alice.meyer/$dave_trader;1a2b", "alice.meyer", T0 + 2 * DAY + 200),
            (3, 1, "dave_trader", "Dave", "dave_trader", "Received.", T0 + 2 * DAY + 400,
             "#alice.meyer/$dave_trader;1a2b", None, None),
        ]),
        ("INSERT INTO Calls VALUES(?,?,?,?,?,?)", [(1, T0 + 2 * DAY + 600, "alice.meyer", 340, 0, "quick sync")]),
        ("INSERT INTO CallMembers VALUES(?,?)", [(1, "alice.meyer"), (1, "dave_trader")]),
        ("INSERT INTO Transfers VALUES(?,?,?,?,?,?,?,?,?,?)", [
            (1, 2, "dave_trader", "Dave", "addresses.txt", "C:\\Users\\alice\\Documents\\addresses.txt", "812",
             "812", T0 + 2 * DAY + 170, T0 + 2 * DAY + 172)]),
    ], T0 + 2 * DAY)
    database(root, "Users/alice/AppData/Local/ConnectedDevicesPlatform/L.alice/ActivitiesCache.db", """
        CREATE TABLE Activity(Id BLOB, AppId TEXT, AppActivityId TEXT, ActivityType INTEGER, StartTime INTEGER,
            EndTime INTEGER, LastModifiedTime INTEGER, ExpirationTime INTEGER, Payload BLOB,
            PlatformDeviceId TEXT, "Group" TEXT);
    """, [("INSERT INTO Activity VALUES(?,?,?,?,?,?,?,?,?,?,?)", [
        (b"\x01" * 16, '[{"application":"Microsoft.Office.EXCEL.EXE.15","platform":"packageId"}]',
         "ECB32AF3-1440-4086-94E3-5311F97F89C4", 5, T0 + 4 * DAY + 60, T0 + 4 * DAY + 1500, T0 + 4 * DAY + 1500,
         T0 + 34 * DAY, json.dumps({"displayText": "ledger.xlsx", "description": "C:\\Users\\alice\\Documents\\ledger.xlsx"}).encode(),
         "dev-1", "grp-1"),
        (b"\x02" * 16, '[{"application":"Microsoft.Windows.Explorer","platform":"windows_win32"}]',
         "F1B32785-6FBA-4FCF-9D55-7B8E7F157091", 6, T0 + 4 * DAY + 1600, T0 + 4 * DAY + 1650, T0 + 4 * DAY + 1650,
         T0 + 34 * DAY, b'{"type":"UserEngaged","activeDurationSeconds":50}', "dev-1", "grp-2"),
    ])], T0 + 4 * DAY)


# ---- documents ----

def zip_bytes(members, stored=()):
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time=(2024, 3, 4, 10, 30, 0))
            info.compress_type = zipfile.ZIP_STORED if name in stored else zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def encrypted_zip():
    """A ZIP whose two members carry the encryption flag. The content is noise, as ciphertext would be."""
    out = b""
    central = b""
    for i, name in enumerate((b"ledger-2023.xlsx", b"keys/seed.txt")):
        body = hashlib.sha256(name).digest() * (20 + i)
        crc = zlib.crc32(body)
        offset = len(out)
        out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0x5320, 0x5864, crc, len(body), len(body) - 12,
                           len(name), 0) + name + body
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0x5320, 0x5864, crc, len(body),
                               len(body) - 12, len(name), 0, 0, 0, 0, 0, offset) + name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(central), len(out), 0)
    return out + central + end


def docx():
    body = ("<w:p><w:r><w:t>Quarterly plan</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>Move the remaining balance before the audit on 15 March.</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>Contact: %s, %s</w:t></w:r></w:p>" % (BOB, BOB_TEL))
    return zip_bytes([
        ("[Content_Types].xml",
         '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
         '</Types>'),
        ("_rels/.rels",
         '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
         '</Relationships>'),
        ("word/document.xml",
         '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         '<w:body>%s</w:body></w:document>' % body),
        ("docProps/core.xml",
         '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
         'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
         '<dc:title>Quarterly plan</dc:title><dc:creator>Alice Meyer</dc:creator>'
         '<cp:lastModifiedBy>Bob Keller</cp:lastModifiedBy><cp:revision>4</cp:revision>'
         '<dcterms:created>2024-03-02T08:15:00Z</dcterms:created><dcterms:modified>2024-03-04T10:30:00Z</dcterms:modified>'
         '</cp:coreProperties>'),
        ("docProps/app.xml",
         '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
         '<Application>Microsoft Office Word</Application><Company>Example GmbH</Company><Pages>1</Pages><Words>17</Words></Properties>'),
    ])


def xlsx():
    return zip_bytes([
        ("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
        ("xl/workbook.xml", '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                            '<sheets><sheet name="Ledger" sheetId="1"/></sheets></workbook>'),
        ("xl/sharedStrings.xml", '<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                                 '<si><t>Date</t></si><si><t>Counterparty</t></si><si><t>Amount</t></si>'
                                 '<si><t>dave_trader</t></si></sst>'),
        ("xl/worksheets/sheet1.xml", '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                                     '<sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
                                     '<row r="2"><c r="A2"><v>45353</v></c><c r="B2" t="s"><v>3</v></c><c r="C2"><v>0.5</v></c></row>'
                                     '</sheetData></worksheet>'),
        ("docProps/core.xml", '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                              'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Alice Meyer</dc:creator></cp:coreProperties>'),
    ])


def odt():
    return zip_bytes([
        ("mimetype", "application/vnd.oasis.opendocument.text"),
        ("content.xml",
         '<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
         'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text>'
         '<text:h>Packing list</text:h><text:p>Passport, charger, the small notebook.</text:p>'
         '<text:p>Hotel booking 88231 in Lisbon.</text:p></office:text></office:body></office:document-content>'),
        ("meta.xml",
         '<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
         'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"><office:meta>'
         '<dc:title>Packing list</dc:title><meta:initial-creator>Alice Meyer</meta:initial-creator>'
         '<dc:creator>Alice Meyer</dc:creator><meta:creation-date>2024-03-08T19:00:00</meta:creation-date>'
         '<meta:generator>LibreOffice/7.6</meta:generator></office:meta></office:document-meta>'),
    ], stored=("mimetype",))


def pdf(lines, title, encrypted=False):
    stream = "BT /F1 14 Tf 72 720 Td 18 TL\n"
    for line in lines:
        stream += "(%s) Tj T*\n" % line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream += "ET\n"
    packed = zlib.compress(stream.encode("latin-1"))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(packed) + packed + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        ("<< /Title (%s) /Author (Alice Meyer) /Creator (Writer) /Producer (Example PDF Library 2.1) "
         "/CreationDate (D:20240305113000+01'00') /ModDate (D:20240306090000Z) >>" % title).encode("latin-1"),
    ]
    if encrypted:
        objects.append(b"<< /Filter /Standard /V 2 /R 3 /Length 128 /P -3904 /O <" + b"ab" * 32 + b"> /U <" +
                       b"cd" * 32 + b"> >>")
    out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    offsets = []
    for i, obj in enumerate(objects):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % (i + 1) + obj + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    trailer = b"<< /Size %d /Root 1 0 R /Info 6 0 R" % (len(objects) + 1)
    if encrypted:
        trailer += b" /Encrypt 7 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]"
    out += b"trailer\n" + trailer + b" >>\nstartxref\n%d\n%%%%EOF\n" % xref
    return out


def bencode(value):
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, str):
        value = value.encode("utf-8")
    if isinstance(value, bytes):
        return b"%d:" % len(value) + value
    if isinstance(value, list):
        return b"l" + b"".join(bencode(v) for v in value) + b"e"
    items = sorted((k.encode() if isinstance(k, str) else k, v) for k, v in value.items())
    return b"d" + b"".join(bencode(k) + bencode(v) for k, v in items) + b"e"


def torrent():
    info = {
        "name": "course-material",
        "piece length": 262144,
        "pieces": hashlib.sha1(b"piece-0").digest() + hashlib.sha1(b"piece-1").digest(),
        "files": [
            {"length": 301122, "path": ["slides", "week-01.pdf"]},
            {"length": 188400, "path": ["slides", "week-02.pdf"]},
            {"length": 4096, "path": ["README.txt"]},
        ],
    }
    data = bencode({
        "announce": "http://tracker.example.org:6969/announce",
        "announce-list": [["http://tracker.example.org:6969/announce"], ["udp://tracker.example.net:1337"]],
        "comment": "Lecture slides, spring term",
        "created by": "ExampleTorrent 4.2",
        "creation date": T0 + 6 * DAY,
        "info": info,
    })
    return data, hashlib.sha1(bencode(info)).hexdigest()


def mail(sender, to, subject, when, body, extra=""):
    date = "%s +0100" % __import__("time").strftime("%a, %d %b %Y %H:%M:%S", __import__("time").gmtime(when + 3600))
    return ("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d.%s>\r\n%s"
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n%s\r\n"
            % (sender, to, subject, date, when, sender.split("@")[-1].strip(">"), extra, body))


def documents(root):
    d = "Users/alice/Documents/"
    put(root, d + "Quarterly plan.docx", docx(), T0 + 3 * DAY)
    put(root, d + "Quarterly plan.doc", asset("quarterly-plan.doc"), T0 + 3 * DAY)
    put(root, d + "ledger.xlsx", xlsx(), T0 + 4 * DAY)
    put(root, d + "packing.odt", odt(), T0 + 7 * DAY)
    put(root, d + "old-reports.zip", zip_bytes([
        ("reports/2022.txt", "Annual summary 2022\n" * 40), ("reports/2023.txt", "Annual summary 2023\n" * 40),
        ("reports/readme.md", "Archive of closed years.\n")]), T0 + DAY)
    put(root, d + "private.zip", encrypted_zip(), T0 + 4 * DAY + 3000)
    put(root, d + "invoice-1042.pdf", pdf([
        "Invoice 1042", "Consulting services, February 2024", "Amount due: 4,800.00 EUR",
        "Pay to IBAN DE89 3704 0044 0532 0130 00"], "Invoice 1042"), T0 + 4 * DAY)
    put(root, d + "contract-signed.pdf", pdf(["This text is not readable without the password."],
                                             "Contract", encrypted=True), T0 + 5 * DAY)
    put(root, "Users/alice/Downloads/Your booking.html",
        '<!DOCTYPE html>\n<!-- saved from url=(0041)https://hotel.example.org/booking/88231 -->\n'
        '<html><head><meta charset="utf-8"><title>Your booking &amp; receipt</title>'
        '<meta name="description" content="Booking confirmation 88231">'
        '<meta name="generator" content="ExampleCMS 3">'
        '<style>body{font-family:sans-serif}</style><script>var tracking = "not text";</script></head>'
        '<body><h1>Booking 88231</h1><p>Guest: Alice Meyer</p><table><tr><td>Check-in</td><td>11 March 2024</td></tr>'
        '<tr><td>Check-out</td><td>14 March 2024</td></tr></table>'
        '<p>Hotel Miradouro, Lisbon. <a href="https://hotel.example.org/help">Help</a></p>'
        '<img src="logo.png" alt="logo"></body></html>\n', T0 + 8 * DAY)
    data, _ = torrent()
    put(root, "Users/alice/Downloads/course-material.torrent", data, T0 + 6 * DAY)
    put(root, "Users/alice/Documents/contacts.vcf",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Keller;Bob;;;\r\nFN:Bob Keller\r\nORG:Keller Logistik;Vertrieb\r\n"
        "TEL;TYPE=CELL:%s\r\nEMAIL;TYPE=INTERNET:%s\r\nADR;TYPE=WORK:;;Hafenstr. 12;Hamburg;;20457;Germany\r\n"
        "NOTE:Met at the trade fair\\, prefers calls after 18h\r\nEND:VCARD\r\n"
        "BEGIN:VCARD\r\nVERSION:2.1\r\nN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Nowak;Carol=C3=A9e\r\n"
        "FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Carol=C3=A9e Nowak\r\nTEL;CELL:%s\r\n"
        "item1.EMAIL;INTERNET:%s\r\nBDAY:1990-06-14\r\nEND:VCARD\r\n"
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Dave\r\nTEL;TYPE=CELL:%s\r\nX-SKYPE:dave_trader\r\nEND:VCARD\r\n"
        % (BOB_TEL, BOB, CAROL_TEL, CAROL, DAVE_TEL), T0 + 2 * DAY)

    m = "Users/alice/Mail/"
    attachment = base64.encodebytes(b"date,counterparty,amount\n2024-03-03,dave_trader,0.5\n").decode()
    put(root, m + "itinerary.eml",
        "Return-Path: <%s>\r\nReceived: from mx.example.com (mx.example.com [203.0.113.7])\r\n"
        "\tby mail.example.org with ESMTPS; Sat, 09 Mar 2024 10:15:02 +0100\r\n"
        "From: =?UTF-8?Q?Carol=C3=A9e_Nowak?= <%s>\r\nTo: Alice Meyer <%s>\r\nCc: %s\r\n"
        "Subject: =?UTF-8?B?UmVpc2VwbGFuIExpc3NhYm9uIOKAkyBGbMO8Z2U=?=\r\n"
        "Date: Sat, 09 Mar 2024 10:15:00 +0100\r\nMessage-ID: <it-20240309@example.com>\r\n"
        "User-Agent: ExampleMail 11.2\r\nX-Originating-IP: [198.51.100.23]\r\nMIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"b-outer\"\r\n\r\nThis is a multi-part message.\r\n"
        "--b-outer\r\nContent-Type: multipart/alternative; boundary=\"b-inner\"\r\n\r\n"
        "--b-inner\r\nContent-Type: text/plain; charset=\"iso-8859-1\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
        "Hi Alice,=0D=0Aflights are booked: TP573 on 11 March, back on the 14th.=0D=0AGr=FC=DFe, Carol\r\n"
        "--b-inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        "<html><body><p>Hi Alice,</p><p>flights are <b>booked</b>.</p></body></html>\r\n"
        "--b-inner--\r\n"
        "--b-outer\r\nContent-Type: text/csv; name=\"ledger-march.csv\"\r\nContent-Disposition: attachment; filename=\"ledger-march.csv\"\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n%s"
        "--b-outer--\r\n" % (CAROL, CAROL, ALICE, BOB, attachment), T0 + 8 * DAY)
    box = ""
    for sender, to, subject, when, body in [
        ("Bob Keller <%s>" % BOB, ALICE, "Friday", T0 + 900, "Alice,=0Asame place as last time. Bring the ledger."),
        ("Alice Meyer <%s>" % ALICE, "%s, %s" % (BOB, DAVE), "Re: Friday", T0 + 1500, "Confirmed. Dave joins us."),
        ("Dave <%s>" % DAVE, ALICE, "transfer", T0 + DAY + 20, "Sent 0.5 to the usual address.=0A=0A>From the office."),
        ("Newsletter <news@shop.example.com>", ALICE, "Spring offers", T0 + 2 * DAY, "Up to 30% off this week."),
    ]:
        box += "From %s %s\r\n" % (sender.split("<")[-1].strip(">"), "Fri Mar  1 10:00:00 2024")
        box += mail(sender, to, subject, when, body) + "\r\n"
    put(root, m + "Inbox.mbox", box, T0 + 2 * DAY)


# ---- media ----

def rational(values):
    return b"".join(struct.pack("<II", int(round(v * 10000)), 10000) for v in values)


def exif_gps(lat, lon, alt, when, make, model):
    """A TIFF block with camera fields in the first directory and a GPS directory."""
    def dms(value):
        value = abs(value)
        deg = int(value)
        minutes = int((value - deg) * 60)
        seconds = (value - deg - minutes / 60.0) * 3600
        return [deg, minutes, seconds]

    tm = __import__("time").gmtime(when)
    stamp = __import__("time").strftime("%Y:%m:%d %H:%M:%S", tm).encode() + b"\0"
    first = [(0x010F, 2, make.encode() + b"\0"), (0x0110, 2, model.encode() + b"\0"), (0x0132, 2, stamp),
             (0x8825, 4, None)]
    gps = [
        (1, 2, b"N\0" if lat >= 0 else b"S\0"), (2, 5, rational(dms(lat))),
        (3, 2, b"E\0" if lon >= 0 else b"W\0"), (4, 5, rational(dms(lon))),
        (5, 1, b"\0"), (6, 5, rational([alt])),
        (7, 5, rational([tm.tm_hour, tm.tm_min, tm.tm_sec])),
        (29, 2, __import__("time").strftime("%Y:%m:%d", tm).encode() + b"\0"),
    ]

    def build(entries, base, pointer=None):
        count = len(entries)
        data_at = base + 2 + count * 12 + 4
        table = struct.pack("<H", count)
        blob = b""
        for tag, kind, value in entries:
            if value is None:
                table += struct.pack("<HHII", tag, kind, 1, pointer)
                continue
            unit = {1: 1, 2: 1, 4: 4, 5: 8}[kind]
            n = len(value) // unit
            if len(value) <= 4:
                table += struct.pack("<HHI", tag, kind, n) + value.ljust(4, b"\0")
            else:
                table += struct.pack("<HHII", tag, kind, n, data_at + len(blob))
                blob += value + (b"\0" if len(value) % 2 else b"")
        return table + struct.pack("<I", 0) + blob

    first_len = len(build(first, 8, 0))
    tiff = b"II*\0" + struct.pack("<I", 8) + build(first, 8, 8 + first_len) + build(gps, 8 + first_len)
    return tiff


def jpeg_with_gps(base, *args):
    tiff = exif_gps(*args)
    app1 = b"Exif\0\0" + tiff
    return base[:2] + b"\xFF\xE1" + struct.pack(">H", len(app1) + 2) + app1 + base[2:]


def png(width, height, rgb):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    row = b"\0" + bytes(rgb) * width
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(row * height)) + chunk(b"IEND", b""))


def gif():
    frame = b"\x2C" + struct.pack("<HHHHB", 0, 0, 2, 2, 0) + b"\x02\x03\x44\x02\x05\x00"
    control = b"\x21\xF9\x04\x00\x32\x00\x00\x00"
    loop = b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00"
    table = bytes([0, 0, 0, 255, 255, 255, 200, 30, 30, 30, 30, 200])
    return b"GIF89a" + struct.pack("<HHBBB", 2, 2, 0x81, 0, 0) + table + loop + control + frame + control + frame + b"\x3B"


def bmp():
    rows = b"".join(bytes([200, 120, 40]) * 4 for _ in range(4))
    header = struct.pack("<IiiHHIIiiII", 40, 4, 4, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    return b"BM" + struct.pack("<IHHI", 14 + 40 + len(rows), 0, 0, 54) + header + rows


def mp4_with_place(data, place):
    """Append a user data box with the place to the movie box, which is the last box of the file."""
    off = 0
    while off + 8 <= len(data):
        size, kind = struct.unpack(">I4s", data[off:off + 8])
        if kind == b"moov" and off + size == len(data):
            text = place.encode()
            xyz = struct.pack(">I4sHH", 12 + len(text), b"\xA9xyz", len(text), 0x15C7) + text
            udta = struct.pack(">I4s", 8 + len(xyz), b"udta") + xyz
            return data[:off] + struct.pack(">I", size + len(udta)) + data[off + 4:] + udta
        if size < 8:
            break
        off += size
    return data


def asset(name):
    with open(os.path.join(ASSETS, name), "rb") as fh:
        return fh.read()


def media(root):
    base = asset("base.jpg")
    d = "sdcard/DCIM/Camera/"
    for name, lat, lon, alt, when in [
        ("IMG_20240302_101500.jpg", 52.5163, 13.3777, 34.0, T0 + DAY + 4500),
        ("IMG_20240309_142000.jpg", 48.8584, 2.2945, 35.5, T0 + 8 * DAY + 19200),
        ("IMG_20240311_173000.jpg", 38.6916, -9.2160, 8.0, T0 + 10 * DAY + 30600),
        ("IMG_20240312_090000.jpg", 38.7223, -9.1393, 55.0, T0 + 11 * DAY),
        ("IMG_20231224_120000.jpg", -22.9519, -43.2105, 704.0, T0 - 68 * DAY + 10800),
    ]:
        put(root, d + name, jpeg_with_gps(base, lat, lon, alt, when, "Examplephone", "EP-7 Pro"), when)
    put(root, d + "IMG_20240301_080000.jpg", base, T0)
    put(root, "sdcard/DCIM/.thumbnails/1709283600.jpg", base, T0)
    put(root, "sdcard/DCIM/.nomedia", b"", T0)
    put(root, "sdcard/Pictures/banner.png", png(48, 16, (30, 120, 200)), T0 + DAY)
    put(root, "sdcard/Pictures/spinner.gif", gif(), T0 + DAY)
    put(root, "sdcard/Pictures/swatch.bmp", bmp(), T0 + DAY)
    put(root, "sdcard/Pictures/sticker.webp", asset("base.webp"), T0 + DAY)
    put(root, "sdcard/DCIM/Camera/VID_20240309_142100.mp4", mp4_with_place(asset("clip.mp4"), "+48.8584+002.2945/"),
        T0 + 8 * DAY + 19260)
    put(root, "sdcard/Recordings/memo.mp3", asset("memo.mp3"), T0 + 2 * DAY)


# ---- analysis ----

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check(payload):
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def wallets():
    def h160(seed):
        return hashlib.sha256(seed.encode()).digest()[:20]
    return {
        "bitcoin_key": base58check(b"\x00" + h160("btc")),
        "bitcoin_script": base58check(b"\x05" + h160("btc-script")),
        "litecoin": base58check(b"\x30" + h160("ltc")),
        "dogecoin": base58check(b"\x1e" + h160("doge")),
        "dash": base58check(b"\x4c" + h160("dash")),
        "tron": base58check(b"\x41" + h160("tron")),
        "wif": base58check(b"\x80" + hashlib.sha256(b"not a real key").digest() + b"\x01"),
        "segwit": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "ethereum": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "xrp": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
        "monero": "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H",
    }


def lnk(target, volume_label, serial, when):
    flags = 0x02 | 0x08 | 0x80
    header = struct.pack("<I", 0x4C) + bytes.fromhex("0114020000000000C000000000000046")
    header += struct.pack("<IIQQQIIIHHII", flags, 0x20, filetime(when - 500), filetime(when), filetime(when - 100),
                          20480, 0, 1, 0, 0, 0, 0)
    label = volume_label.encode() + b"\0"
    volume = struct.pack("<IIII", 16 + len(label), 3, serial, 16) + label
    path = target.encode("latin-1") + b"\0"
    info_header = 0x1C
    info = struct.pack("<IIIIIII", info_header + len(volume) + len(path) + 1, info_header, 1, info_header,
                       info_header + len(volume), 0, info_header + len(volume) + len(path))
    info += volume + path + b"\0"
    rel = "..\\Documents\\" + target.split("\\")[-1]
    strings = struct.pack("<H", len(rel)) + rel.encode("utf-16-le")
    return header + info + strings + struct.pack("<I", 0)


def analysis(root):
    w = wallets()
    put(root, "Users/alice/Documents/addresses.txt",
        "Addresses for the March transfers\n\n"
        "main        %(bitcoin_key)s\nmultisig    %(bitcoin_script)s\nnew         %(segwit)s\n"
        "ltc         %(litecoin)s\ndoge        %(dogecoin)s\ndash        %(dash)s\ntron        %(tron)s\n"
        "eth         %(ethereum)s\nxrp         %(xrp)s\nxmr         %(monero)s\n"
        "paper key   %(wif)s\n\n"
        "typo, do not use: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb\n"
        "main again  %(bitcoin_key)s\n" % w, T0 + 2 * DAY)
    put(root, "Users/alice/Documents/notes.txt",
        "Call Bob on +49 170 98765432 before Friday.\n"
        "Rent goes to DE89370400440532013000 every first of the month.\n"
        "Backup card 4111 1111 1111 1111, valid 09/27.\n"
        "Router at 00:1A:2B:3C:4D:5E, printer at 192.168.1.40.\n"
        "Invoice total 4,800.00 EUR due on Friday.\n", T0 + DAY)
    put(root, "Users/alice/Documents/notes-copy.txt",
        "Call Bob on +49 170 98765432 before Friday.\n"
        "Rent goes to DE89370400440532013000 every first of the month.\n"
        "Backup card 4111 1111 1111 1111, valid 09/27.\n"
        "Router at 00:1A:2B:3C:4D:5E, printer at 192.168.1.40.\n"
        "Invoice total 4,800.00 EUR due on Friday.\n", T0 + DAY + 60)
    put(root, "Users/alice/Documents/wiped.dat", b"\0" * 16384, T0 + 4 * DAY + 5000)
    put(root, "Users/alice/Documents/reserved.bin", b"\xFF" * 8192, T0 + 4 * DAY + 5000)
    put(root, "Users/alice/Pictures/holiday.pdf", asset("base.jpg"), T0 + 5 * DAY)
    put(root, "Users/alice/Pictures/scan-0007.jpg", b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF\x00\x00" +
        bytes(48) + b"PE\0\0" + bytes(200), T0 + 5 * DAY)
    put(root, "Users/alice/vault/container.img", b"LUKS\xBA\xBE\x00\x02" + bytes(4088), T0 + 6 * DAY)
    put(root, "Users/alice/vault/passwords.kdbx", b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5\x01\x00\x04\x00" +
        hashlib.sha512(b"kdbx").digest() * 8, T0 + 6 * DAY)
    put(root, "Users/alice/vault/export.enc", b"Salted__" + hashlib.sha512(b"enc").digest() * 16, T0 + 6 * DAY)
    key = b"openssh-key-v1\0" + struct.pack(">I", 10) + b"aes256-ctr" + struct.pack(">I", 6) + b"bcrypt" + bytes(60)
    put(root, "Users/alice/vault/id_ed25519",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n%s-----END OPENSSH PRIVATE KEY-----\n"
        % base64.encodebytes(key).decode(), T0 + 6 * DAY)
    put(root, "Users/alice/vault/phone.ab", b"ANDROID BACKUP\n5\n1\nAES-256\n" + hashlib.sha512(b"ab").digest() * 4,
        T0 + 6 * DAY)
    put(root, "Users/alice/vault/phone-plain.ab", b"ANDROID BACKUP\n5\n1\nnone\n" + bytes(100), T0 + 6 * DAY)
    put(root, "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/Quarterly plan.lnk",
        lnk("C:\\Users\\alice\\Documents\\Quarterly plan.docx", "OS", 0x5AB1C0DE, T0 + 3 * DAY), T0 + 3 * DAY)
    deleted = "C:\\Users\\alice\\Documents\\ledger-old.xlsx"
    put(root, "$Recycle.Bin/S-1-5-21-1111111111-2222222222-3333333333-1001/$I7Q2XKA.xlsx",
        struct.pack("<QQQI", 2, 48213, filetime(T0 + 4 * DAY + 4000), len(deleted) + 1) +
        (deleted + "\0").encode("utf-16-le"), T0 + 4 * DAY + 4000)
    put(root, "$MFT", b"FILE0\x00\x03\x00" + bytes(1016), T0)
    put(root, "Users/alice/AppData/Local/Temp/notes-en.txt",
        "The meeting with the bank is on Friday and the papers are in the folder.\n"
        "This is the second copy of the same English note for language detection.\n", T0 + DAY)
    put(root, "$Extend/$J", usn_record("ledger.xlsx", T0 + 4 * DAY), T0 + 4 * DAY)
    put(root, "Users/alice/Library/Preferences/org.example.app.plist",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict><key>UserName</key><string>alice.meyer</string>'
        "<key>LastHost</key><string>files.example.org</string></dict></plist>\n", T0 + 2 * DAY)
    put(root, "Users/alice/AppData/Local/eMule/known.met", emule_known("holiday-archive.zip"), T0 + 5 * DAY)
    put(root, "Users/alice/AppData/Local/Ares/shareh.dat", ares_share("shared-ledger.xlsx"), T0 + 5 * DAY)
    put(root, "Users/alice/Mail/archive.pst", b"!BDN" + bytes(64), T0 + 6 * DAY)


def usn_record(name, when):
    raw = name.encode("utf-16-le")
    rec_len = 60 + len(raw)
    rec_len = (rec_len + 7) & ~7
    body = struct.pack("<IHHQQQQIIIIHH", rec_len, 2, 0, 1, 1, 100, filetime(when), 0x00000100, 0, 0, 0x20,
                       len(raw), 60)
    return body + raw + bytes(rec_len - 60 - len(raw))


def emule_known(name):
    payload = name.encode("utf-8")
    entry = struct.pack("<I", T0) + hashlib.md5(b"emule").digest() + struct.pack("<I", 1)
    entry += b"\x82\x01" + struct.pack("<H", len(payload)) + payload
    return b"\x0e" + struct.pack("<I", 1) + entry


def ares_share(name):
    raw = name.encode("ascii")
    return b"ARES" + bytes([len(raw)]) + raw + hashlib.sha1(raw).digest() + bytes(16)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = os.path.abspath(sys.argv[1])
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    chrome(root)
    firefox(root)
    safari(root)
    phone(root)
    documents(root)
    media(root)
    analysis(root)
    count = sum(len(files) for _, _, files in os.walk(root))
    print("%d files in %s" % (count, root))


if __name__ == "__main__":
    main()
