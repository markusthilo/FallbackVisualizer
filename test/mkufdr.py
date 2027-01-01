#!/usr/bin/env python3
"""Write a small Cellebrite UFDR that the C reader can open.

    mkufdr.py DEST.ufdr [JPEG]
"""

import hashlib
import os
import sys
import zipfile


REPORT = """<?xml version="1.0" encoding="utf-8"?>
<project xmlns="http://pa.cellebrite.com/report/2.0" name="fixture">
  <taggedFiles>
    <file fs="Android" path="/data/data/com.whatsapp/databases/msgstore.db" size="{db_size}">
      <metadata>
        <item name="Local Path">files/Database/msgstore.db</item>
        <item name="MD5">{db_md5}</item>
      </metadata>
    </file>
    <file fs="Android" path="/sdcard/DCIM/photo.jpg" size="{jpg_size}">
      <metadata>
        <item name="Local Path">files/Image/photo.jpg</item>
        <item name="MD5">{jpg_md5}</item>
      </metadata>
    </file>
    <file fs="Android" path="/sdcard/notes.txt" size="{txt_size}">
      <metadata>
        <item name="Local Path">files/Text/notes.txt</item>
      </metadata>
    </file>
  </taggedFiles>
  <decodedData>
    <modelType type="Chat">
      <model type="Chat" id="chat-1">
        <field name="Source">WhatsApp</field>
        <field name="Name">Alice</field>
        <multiModelField name="Messages">
          <model type="InstantMessage" id="msg-1">
            <field name="Body">Hello from UFDR</field>
            <field name="TimeStamp">2024-03-12T14:20:00.000+00:00</field>
            <modelField name="From">
              <model type="Party" id="party-1">
                <field name="Identifier">33612345678</field>
                <field name="Name">Alice</field>
              </model>
            </modelField>
          </model>
        </multiModelField>
      </model>
    </modelType>
    <modelType type="Call">
      <model type="Call" id="call-1">
        <field name="Direction">Incoming</field>
        <field name="Duration">00:01:12</field>
        <field name="TimeStamp">2024-03-12T15:00:00Z</field>
      </model>
    </modelType>
    <modelType type="Contact">
      <model type="Contact" id="contact-1">
        <field name="Name">Alice</field>
        <field name="Phone">33612345678</field>
      </model>
    </modelType>
    <modelType type="Location">
      <model type="Location" id="loc-1">
        <field name="Latitude">48.8566</field>
        <field name="Longitude">2.3522</field>
        <field name="TimeStamp">2024-03-12T14:21:00Z</field>
      </model>
    </modelType>
  </decodedData>
</project>
"""


def md5_of(data):
    return hashlib.md5(data).hexdigest()


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: mkufdr.py DEST.ufdr [JPEG]\n")
        return 2
    dest = sys.argv[1]
    jpeg_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "assets", "base.jpg")
    with open(jpeg_path, "rb") as handle:
        jpeg = handle.read()
    db = b"SQLite format 3\x00fixture"
    notes = b"UFDR fixture notes\n"
    report = REPORT.format(
        db_size=len(db),
        db_md5=md5_of(db),
        jpg_size=len(jpeg),
        jpg_md5=md5_of(jpeg),
        txt_size=len(notes),
    ).encode("utf-8")
    os.makedirs(os.path.dirname(os.path.abspath(dest)) or ".", exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.xml", report)
        archive.writestr("files/Database/msgstore.db", db)
        archive.writestr("files/Image/photo.jpg", jpeg)
        archive.writestr("files/Text/notes.txt", notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
