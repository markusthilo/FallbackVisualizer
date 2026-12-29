#!/usr/bin/env python3
"""Check the review server against a case built from test/fixtures.py.

    test/webcheck.py http://127.0.0.1:8080

The server must already show a case whose export was made from the synthetic
evidence (test/fixtures.py, then test/mkexport.py, then fv-process). The script
asks for the chart, the map, the graph, the CSV export, file content and hex
pages, and compares the answers with what the fixtures contain.
"""

import concurrent.futures
import csv
import io
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

failed = []


def fetch(base, path, headers=None):
    """Status, headers and body of one GET. An HTTP error status is returned, not raised."""
    request = urllib.request.Request(base + path, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def get_json(base, path):
    status, _, body = fetch(base, path)
    if status != 200:
        raise RuntimeError("%s answered %d" % (path, status))
    return json.loads(body)


def check(name, ok, detail=""):
    if ok:
        print("ok   %s" % name)
    else:
        print("FAIL %s %s" % (name, detail))
        failed.append(name)


def first_of(base, case, artefact_type):
    page = get_json(base, "/api/cases/%d/artefacts?type=%s&limit=1" % (case, artefact_type))
    if not page["artefacts"]:
        raise RuntimeError("the case has no %s artefact; was it built from test/fixtures.py?" % artefact_type)
    return page["artefacts"][0]


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    base = sys.argv[1].rstrip("/")
    cases = get_json(base, "/api/cases")["cases"]
    if not cases:
        print("the server shows no case", file=sys.stderr)
        return 1
    case = cases[0]["id"]
    root = "/api/cases/%d" % case

    modules = get_json(base, "/api/modules")["modules"]
    kinds = {item["artefact_type"]: item.get("view") for item in modules}
    check("modules declare a view kind", kinds.get("jpeg-image") == "image" and kinds.get("email-message") == "email"
          and kinds.get("video-file") == "video", str({k: kinds.get(k) for k in ("jpeg-image", "email-message", "video-file")}))

    # Chart: the buckets add up to the total, and a main category splits into its sub categories.
    chart = get_json(base, root + "/histogram")
    check("histogram totals", chart["total"] > 0 and sum(item["n"] for item in chart["buckets"]) == chart["total"],
          "total %s" % chart.get("total"))
    check("histogram splits by main category", "Communication" in chart["categories"], str(chart["categories"]))
    part = get_json(base, root + "/histogram?main=Communication")
    check("histogram splits a main category by sub category", "Messages" in part["categories"], str(part["categories"]))
    day = chart["buckets"][-1]["t"]
    listed = get_json(base, root + "/artefacts?from=%d&to=%d&limit=1" % (day, day + 86400))
    check("time range filter matches the bar", chart["unit"] != "day" or listed["total"] == chart["buckets"][-1]["n"],
          "%s listed, bar holds %s" % (listed["total"], chart["buckets"][-1]["n"]))

    # Map: the pictures, the video and the WhatsApp location message of the fixtures.
    points = get_json(base, root + "/map")["points"]
    places = {(round(item["lat"], 2), round(item["lon"], 2)) for item in points}
    for place in ((52.52, 13.38), (48.86, 2.29), (38.69, -9.22), (-22.95, -43.21)):
        check("map position %s" % (place,), place in places, str(sorted(places)))
    check("map holds a video and a message", {"video-file", "whatsapp-message", "gps-location"} <= {item["artefact_type"] for item in points})

    # Graph: parties and an exact party filter.
    graph = get_json(base, root + "/graph")
    labels = {node["label"] for node in graph["nodes"]}
    check("graph parties", {"(this device)", "+4917098765432", "alice.meyer@example.org"} <= labels, str(sorted(labels)))
    edge = next((item for item in graph["edges"] if {item["a"], item["b"]} == {"(this device)", "+4917098765432"}), None)
    check("graph edge between the device and a number", edge is not None and edge["n"] >= 2, str(edge))
    quoted = urllib.parse.quote("+4917098765432")
    with_party = get_json(base, root + "/artefacts?linked=1&party=%s&limit=1" % quoted)
    check("party filter lists what the edge counts", edge is not None and with_party["total"] == edge["n"],
          "%s listed" % with_party["total"])
    partial = get_json(base, root + "/artefacts?linked=1&party=%s&limit=1" % urllib.parse.quote("+49170987654"))
    check("party filter does not match a part of a number", partial["total"] == 0, "%s listed" % partial["total"])

    # Typed columns need the attributes in the list.
    sms = get_json(base, root + "/artefacts?type=android-sms&limit=5")["artefacts"]
    check("list carries attributes for one type", bool(sms) and "from" in (sms[0].get("attributes") or {}))
    check("list carries the event name", bool(sms) and sms[0].get("event") == "message sent", str(sms[0].get("event") if sms else None))

    # CSV export.
    status, headers, body = fetch(base, root + "/export.csv?type=android-sms")
    rows = list(csv.reader(io.StringIO(body.decode("utf-8-sig"))))
    check("csv export", status == 200 and headers.get_content_type() == "text/csv" and len(rows) >= 3
          and {"from", "to", "body", "time_utc"} <= set(rows[0]), str(rows[:1]))
    status, _, body = fetch(base, root + "/export.csv?type=crypto-wallet-hit")
    check("csv export of another type", status == 200 and b"currency" in body.split(b"\n", 1)[0])

    # Content: ranges, the forms a browser may show, and downloads for everything else.
    video = first_of(base, case, "video-file")
    content = "/api/artefacts/%d/content" % video["id"]
    status, headers, body = fetch(base, content + "?as=inline", {"Range": "bytes=4-7"})
    check("range request", status == 206 and body == b"ftyp" and headers.get("Content-Range", "").startswith("bytes 4-7/"),
          "%s %r %s" % (status, body, headers.get("Content-Range")))
    check("video is shown inline", headers.get_content_type() == "video/mp4" and headers.get("X-Content-Type-Options") == "nosniff",
          headers.get("Content-Type"))
    status, headers, body = fetch(base, content, {"Range": "bytes=-4"})
    check("suffix range", status == 206 and len(body) == 4, "%s %d" % (status, len(body)))
    status, headers, _ = fetch(base, content, {"Range": "bytes=999999999-"})
    check("range past the end", status == 416, str(status))
    status, headers, _ = fetch(base, content)
    check("content downloads by default", status == 200 and headers.get_content_type() == "application/octet-stream"
          and "attachment" in headers.get("Content-Disposition", ""), headers.get("Content-Disposition"))

    page = first_of(base, case, "html-document")
    status, headers, _ = fetch(base, "/api/artefacts/%d/content?as=html" % page["id"])
    policy = headers.get("Content-Security-Policy", "")
    check("web page is sandboxed", status == 200 and headers.get_content_type() == "text/html"
          and "sandbox" in policy and "default-src 'none'" in policy, policy)
    status, headers, _ = fetch(base, "/api/artefacts/%d/content?as=inline" % page["id"])
    check("web page is never inline", headers.get_content_type() == "application/octet-stream"
          and "attachment" in headers.get("Content-Disposition", ""), headers.get("Content-Type"))

    pdf = first_of(base, case, "pdf-document")
    status, headers, body = fetch(base, "/api/artefacts/%d/content?as=inline" % pdf["id"])
    check("pdf is shown inline", status == 200 and headers.get_content_type() == "application/pdf" and body.startswith(b"%PDF-"))

    # Hex pages, for a file and for a record inside a database.
    status, _, body = fetch(base, "/api/artefacts/%d/hexpage?offset=0&length=16" % pdf["id"])
    page = json.loads(body)
    check("hex page of a file", status == 200 and bytes.fromhex(page["hex"]).startswith(b"%PDF-") and page["size"] > 16, str(page))
    message = first_of(base, case, "whatsapp-message")
    status, _, body = fetch(base, "/api/artefacts/%d/hexpage?length=16" % message["id"])
    check("hex page of a record's source file", status == 200 and bytes.fromhex(json.loads(body)["hex"]) == b"SQLite format 3\x00")
    status, _, _ = fetch(base, "/api/artefacts/%d/hexpage?offset=x" % pdf["id"])
    check("bad offset is refused", status == 400, str(status))

    # Viewer files.
    torrent = first_of(base, case, "torrent-file")
    table = get_json(base, "/api/artefacts/%d/table" % torrent["id"])
    check("table file", table["columns"] == ["file", "bytes"] and len(table["rows"]) == 3, str(table)[:200])
    view = get_json(base, "/api/artefacts/%d/view" % message["id"])
    check("view file marks a record", view["kind"] == "record" and view["entry"] is True, str(view))

    status, _, _ = fetch(base, "/api/artefacts/999999999/content")
    check("unknown artefact", status == 404, str(status))
    status, _, _ = fetch(base, root + "/artefacts?from=yesterday")
    check("bad time is refused", status == 400, str(status))

    # Several clients at once: eight requests in parallel must all be answered.
    paths = [root + "/graph", root + "/map", root + "/histogram", root + "/export.csv?type=android-sms"] * 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(paths)) as pool:
        answers = list(pool.map(lambda path: fetch(base, path)[0], paths))
    check("eight clients at once", answers == [200] * len(paths), str(answers))

    for name in ("views.js", "viewers.js", "world.json"):
        status, _, body = fetch(base, "/static/" + name)
        check("static %s" % name, status == 200 and len(body) > 1000, str(status))

    if failed:
        print("%d checks failed" % len(failed), file=sys.stderr)
        return 1
    print("all web checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
