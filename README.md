# FallbackVisualizer

Web review tool for forensic images. It runs as one Podman container on Arch Linux. Several browsers can open the same server at once. PostgreSQL stays on localhost inside the container, next to the Python process that serves the page.

Each parser is an independent native command. A C processor, `fv-process`, first runs the in-tree image exporter `fv-export` to write logical data from an image into a work folder. Every module then walks that export and writes the data needed to visualize its hits later. A module is a C program. It only has to answer `--info` and `--export`. Python serves the web UI and does not parse the evidence. FallbackVisualizer does not need FallbackMounter, IPED, Autopsy, Sleuth Kit, or another forensic program on the host.

## Work folder

For a case, the work folder looks like this:

```
/work/
  case.json
  tree.json
  tags.json
  bookmarks.json
  hashsets/
  disk/p1/
    export/               image export of the partition
    jpeg-image/
      000001/
        artefact.json     metadata for the hit
        view.json         how the UI should show it
        hex.txt           leading bytes
        preview           image or audio bytes
        preview.txt       extracted text
        table.json        rows a decoder found, when it has a table to show
        content           link to the exported file
    file-record/
    files.json
    process.json
```

The module folder is named after the module. Each hit gets its own subfolder. The web UI reads those files. It does not parse the export itself.

## Artefact model

Every hit has three names, in the same shape as a result tree in Autopsy and a category tree in IPED:

| Level | Role | Example |
| --- | --- | --- |
| Main category | Area of the examination | Multimedia |
| Sub category | Group inside that area | Image |
| Artefact type | What one module searches for | jpeg-image |

IPED and Autopsy process an image into a case, then let an examiner browse categories, files, a table, a gallery, metadata, hex, text, tags, keyword hits, and a timeline. FallbackVisualizer keeps that review shape, and keeps it in the browser so more than one client can look at the same case.

```sh
fv-mod-jpeg-image --info
fv-mod-jpeg-image --export /path/to/export --work /path/to/work
fv-process --image disk.E01 --work /path/to/work
```

`--info` prints the three names and a one-line description. `--export` prints one JSON object per hit. `--work` writes `WORK/<artefact-type>/<id>/`. `fv-process` runs `fv-export export` when the source is an image, then runs every module. `fv-ingest` indexes those work folders in PostgreSQL.

Modules shipped now:

| Main category | Sub category | Artefact type | What it matches |
| --- | --- | --- | --- |
| Data Source | Layout | volume | One exported volume |
| File System | Metadata | file-record | File recorded in the export |
| File System | Metadata | directory | Directory in the export tree |
| File System | Metadata | symbolic-link | Symbolic link |
| Operating System | NTFS | ntfs-system-file | NTFS file whose name starts with `$` |
| Operating System | Android | nomedia-marker | Android `.nomedia` file |
| Multimedia | Image | jpeg-image | JPEG start-of-image marker |
| Multimedia | Image | png-image | PNG signature |
| Multimedia | Metadata | exif | EXIF segment inside a JPEG |
| Multimedia | Cache | thumbnail-cache | Android `.thumbnails` or a Windows thumbcache |
| Multimedia | Audio | mpeg-audio | ID3v2 tag or an MPEG frame header |
| Documents | Plain Text | text-file | Leading bytes that look like text |
| Carving | Signature | pronom-carve | File carved and labelled with a PRONOM id |
| Analysis | Integrity | unhashed-file | File with no MD5 |
| Analysis | Integrity | hash-duplicate | File whose MD5 is shared with another file |
| Analysis | Integrity | hash-hit | File whose MD5 or SHA1 is listed in a case hash set |
| Analysis | Keyword | keyword-hit | Email address, URL, or IPv4 address in a text file |
| Analysis | Interesting | interesting-file | Document, archive, program, credential, or mailbox by name |
| Analysis | Interesting | extension-mismatch | Extension that does not match the signature of the file, for about fifty known formats |
| Analysis | Keyword | phone-hit | Telephone number in a text file |
| Analysis | Keyword | card-hit | Payment card number that passes the Luhn check |
| Analysis | Keyword | iban-hit | IBAN that passes the modulo 97 check |
| Analysis | Keyword | mac-hit | MAC address in a text file |
| Analysis | Integrity | edonkey-file | eDonkey hash of a file |
| Analysis | Keyword | language-file | Language of a text file |
| Multimedia | Image | image-hash | Perceptual hash of a JPEG, PNG, or bitmap |
| Multimedia | Videos | video-thumb | Still picture taken from a video for the gallery |
| Communication | Chats | telegram-message | Telegram message from the Android `cache4.db` database |
| Communication | E-mail | pst-mailbox | Message in an Outlook PST or OST store |
| Operating System | Recent Documents | registry-shellbag | Folder opened in Explorer, from BagMRU |
| Operating System | Program Execution | registry-shimcache | Program path from the application compatibility cache |
| Operating System | NTFS | usn-journal | Change recorded in the NTFS USN journal |
| Operating System | macOS | plist-file | XML or binary property list |
| Internet | File Sharing | emule-known | File known to eMule, from `known.met` |
| Internet | File Sharing | ares-share | File shared by Ares |
| Analysis | Interesting | entropy-high | High entropy, a common sign of compressed or encrypted content |
| Analysis | Interesting | executable-file | PE or ELF executable identified from its signature |
| Analysis | Integrity | sha256-file | SHA-256 of a file |
| Analysis | Integrity | sha512-file | SHA-512 of a file |
| Analysis | Keyword | money-hit | Money amount with a currency mark or a three-letter currency code |
| Analysis | Keyword | strings-file | Printable Latin-1 and UTF-16 strings from a file that is not plain text |
| Analysis | Keyword | ocr-text | Text recognised in a picture or PDF by Tesseract, when that program is installed |
| Analysis | Acquisition | read-error | Metadata row the image exporter could not copy |
| Multimedia | Image | gif-image | GIF signature, with size and whether it is animated |
| Multimedia | Image | webp-image | WebP signature, with size and coding |
| Multimedia | Image | bmp-image | Windows bitmap header, with size and colour depth |
| Multimedia | Videos | video-file | MP4, QuickTime, 3GPP, Matroska, WebM, AVI, Flash, ASF or MPEG video: duration, size, codecs, recording time, place |
| Multimedia | Locations | gps-location | Picture with an EXIF GPS block: latitude, longitude, altitude, satellite time |
| Documents | Office | office-document | Word, Excel, PowerPoint and OpenDocument files with author, save times and text; Office 97-2003 summary and body text |
| Documents | PDF | pdf-document | PDF version, document information, page count, encryption, scripts, attachments, page text |
| Documents | Web Pages | html-document | HTML page: title, description, saved-from address, counts of links and scripts, readable text |
| Documents | Archives | zip-archive | ZIP container and its members, with sizes, times and whether a member is encrypted |
| Databases | SQLite | sqlite-database | SQLite database with its tables, columns, row counts and schema |
| Internet | Browser History | chromium-history | Page visit in the History database of Chrome, Edge, Brave, Opera |
| Internet | Browser History | firefox-history | Page visit in `places.sqlite` of Firefox |
| Internet | Browser History | safari-history | Page visit in `History.db` of Safari |
| Internet | Browser Downloads | chromium-download | Download in a Chromium History database, with source address and target path |
| Internet | Browser Downloads | firefox-download | Download recorded by Firefox |
| Internet | Browser Searches | chromium-search | Search term kept in a Chromium History database |
| Internet | Browser Bookmarks | chromium-bookmark | Bookmark from a Chromium `Bookmarks` file |
| Internet | Browser Bookmarks | firefox-bookmark | Bookmark in `places.sqlite` |
| Internet | Browser Cookies | browser-cookie | Cookie of a Chromium or Gecko browser, with host, name and times |
| Internet | Browser Form Data | chromium-autofill | Form field value in a Chromium `Web Data` database |
| Internet | Browser Form Data | firefox-form | Form field value in `formhistory.sqlite` |
| Internet | Browser Logins | chromium-login | Saved login in `Login Data`: site, user name, dates. The password stays encrypted |
| Internet | File Sharing | torrent-file | BitTorrent metainfo file: info hash, magnet link, trackers, shared files |
| Communication | E-mail | email-message | Message from an EML file, an mbox mailbox (one hit per message) or an Outlook MSG file |
| Communication | Messages | android-sms | Text message from `mmssms.db` |
| Communication | Messages | ios-sms | Text message or iMessage from `sms.db` or `chat.db` |
| Communication | Chats | whatsapp-message | WhatsApp message from `msgstore.db` or `ChatStorage.sqlite` |
| Communication | Chats | skype-message | Chat message from the Skype `main.db` |
| Communication | Calls | android-call | Call from the Android call log |
| Communication | Calls | ios-call | Telephone or FaceTime call from `CallHistory.storedata` |
| Communication | Calls | skype-call | Call from the Skype `main.db` |
| Communication | File Transfers | skype-transfer | File sent or received through Skype |
| Communication | Contacts | android-contact | Number or address of a contact in `contacts2.db` |
| Communication | Contacts | vcard-contact | Contact from a vCard file, one hit per card |
| Operating System | Windows Shortcuts | windows-shortcut | LNK file: target path, target times, volume serial, machine name, network card address |
| Operating System | Windows Jump Lists | jump-list | File or folder a program opened, from an automatic or custom jump list |
| Operating System | Program Execution | prefetch | Prefetch file: program, run count, last runs, loaded files. Windows 10 and 11 files are unpacked |
| Operating System | Program Execution | registry-userassist | Program started through Explorer, from UserAssist: run count, focus time, last run |
| Operating System | Program Execution | registry-program-run | Program recorded by the activity moderator keys or in `Amcache.hve` |
| Operating System | Deleted Files | recycle-bin | File in the recycle bin, from a `$I` file or `INFO2`: original path, size, deletion time |
| Operating System | Windows Timeline | windows-activity | Activity from `ActivitiesCache.db` of Windows 10 and 11 |
| Operating System | Windows Registry | registry-hive | Registry hive: which hive, key and value counts, last write, keys as a table |
| Operating System | System Information | registry-os-info | Windows product, build, owner, install date, computer name, time zone, last shutdown |
| Operating System | User Accounts | registry-user-account | Local account from the SAM hive: name, RID, logins, password date, disabled or not |
| Operating System | Attached Devices | registry-usb-device | USB or storage device: model, serial number, install, connect and removal times |
| Operating System | Attached Devices | registry-mounted-device | Drive letter or mount point with the disk signature or device path behind it |
| Operating System | Autostart | registry-autorun | Program started at boot or login, from the Run keys and Winlogon values |
| Operating System | Services | registry-service | Service or driver: image path, start mode, account |
| Operating System | Installed Programs | registry-installed-program | Program under the Uninstall keys: name, version, publisher, location |
| Operating System | Networks | registry-network | Network the computer joined, or an interface with its addresses and DHCP lease |
| Operating System | Recent Documents | registry-recent-document | Document opened or saved, from RecentDocs, the dialog lists and the Office lists |
| Operating System | Typed Entries | registry-typed-entry | Typed addresses, paths, Run commands, searches and remote desktop hosts |
| Operating System | Windows Event Logs | event-log | EVTX file: channel, computer, record count, period, records by provider and event id |
| Operating System | Windows Event Logs | event-record | One EVTX record decoded from binary XML |
| Analysis | Keyword | crypto-wallet-hit | Bitcoin, Litecoin, Dogecoin, Dash, Zcash, TRON, XRP, Ethereum or Monero address or key whose checksum is correct |
| Analysis | Encryption | encrypted-file | File its own format marks as encrypted: archives, Office and PDF documents, LUKS, BitLocker, KeePass, PGP, OpenSSL, age, Android backups, private keys |
| Analysis | Interesting | filled-file | File of at least 4096 bytes that repeats one byte, such as a wiped file |

A JPEG in `.thumbnails` is a `jpeg-image`, a `thumbnail-cache` hit, and a `file-record`. That overlap is deliberate: each module answers one question.

The review page follows the IPED category tree in the browser: a result tree, a table, a gallery, a timeline, a file browser, a data-source summary, and a content viewer with Preview, Text, Hex, and Metadata tabs. The table, gallery, and timeline load the next rows as the list is scrolled. The files/folder tree opens one folder at a time. Search uses the PostgreSQL full-text index of names, paths, hashes, extracted text, and decoded fields. A regular expression can be used instead. Search hits are marked in the text viewer. The list can be limited by size, carved files, hidden duplicates, hidden hash-set hits, and any decoded metadata field. The list can be grouped by type, MD5, language, or picture hash. Similar documents are ranked by trigram similarity of the extracted text. Similar pictures are ranked by the Hamming distance of their perceptual hashes. Examiners can tag items as Bookmark, Follow Up, Notable, or a custom name, add a comment, filter by tag, and download an HTML report of the tagged results. Hash sets are MD5, SHA-1, SHA-256, SHA-512, or eDonkey lists, including CSV, in the case folder under `hashsets`. After export, `fv-expand` writes ZIP, gzip, tar, RAR, and 7z members, and mail attachments, under `__expanded__` so every module can walk them. Processing profiles are forensic, triage, and fast. Finished partitions are kept when processing is started again, unless restart is checked. Processing runs in the background. Other clients can keep browsing while a case is processed.

## Views and viewers

Seven views show the artefacts that pass the current filter. Table, Gallery, Timeline, and Files list them. The other three draw them:

| View | What it shows | What a click does |
| --- | --- | --- |
| Chart | Artefacts per hour, day, week, month, or year, stacked by category | A bar limits the list to that span. Shift-click widens the span |
| Map | Every artefact with a position, on country outlines stored with the page | A point opens the artefact. A cluster zooms in, or lists what shares the spot |
| Graph | Who exchanged messages, calls, and mails with whom. Line width follows the count | A party or a line limits the list to what was exchanged |

The map needs no network. Its outlines come from Natural Earth, which is in the public domain, and are kept in `web/static/world.json`.

When one artefact type is selected, the table shows what its decoder found as columns: sender, recipient, and body for messages; address and title for page visits. The CSV link downloads the filtered list with every decoded field as a column. A cell that a spreadsheet would run as a formula is written with a leading apostrophe.

The Preview tab follows the view kind a module declares in `--info` and writes to `view.json`:

| Kind | Viewer |
| --- | --- |
| image, audio, video | The browser's own player. Video and audio are read in byte ranges, so a large file starts at once |
| pdf | The browser's PDF viewer |
| html | The page in a sandboxed frame, with no scripts, no forms, and no requests to the network |
| email | Header fields, body, and the list of attachments |
| table | The rows of `table.json`, with a filter |
| record | The decoded fields of one record |
| text | The extracted text |
| hex | The bytes |

The Hex tab pages through the whole file, 4096 bytes at a time, and jumps to an offset. For a record decoded from inside a file, such as one message in a database, the panel links to that source file.

A file from the evidence is sent to the browser as a download. It is shown inline only in a form the viewer asked for, and only when its leading bytes are of that form.

## Run

Both starters use the same container image. `fallbackproc` creates and fills a case. `fallbackvis` opens that case for review.

```sh
./fallbackproc -p 8080 -i /data/images -i /data/more-images /data/case
./fallbackproc --stop
./fallbackvis -p 8080 /data/case
./fallbackvis --stop
./fallbackproc -h
./fallbackvis --help
```

`-p` / `--port` is optional on both commands and defaults to 8080. `-h` / `--help` prints the usage text. `fallbackproc` takes image folders with `-i` or `--image`. Each image folder must contain EWF/E01 images or Cellebrite UFDR files at the first level, or in folders directly under it. Several sources at that second level are fine. Only one case folder is accepted.

The processing page creates the case, lists the mounted images and UFDR files, and starts the C processor. `fv-process` hashes each source. An E01 is exported with the in-tree `fv-export` program. A `.ufdr` archive is opened by `fv-ufdr`, which restores original paths from `report.xml` and writes the same export layout. Then every native module runs, including the UFDR decoders for chats, messages, calls, contacts, and the other Cellebrite models. The review tree uses IPED category names. Each selected partition is exported into its own folder under the case. Processing writes files only. It does not build the review database. The case folder then holds everything `fallbackvis` needs, including a files/folder tree for each partition:

```
/data/case/
  case.json
  process.json
  request.json
  tree.json
  tags.json
  bookmarks.json
  hashsets/
  disk/p1/
    files.json
    process.json
    export/                 image export of this partition
    file-record/
    jpeg-image/
      000001/
        artefact.json
        view.json
        hex.txt
        preview
        preview.txt
        content
  disk/p2/
  other/p1/
```

Case folders created by FallbackVisualizer use visible names. Each partition folder keeps the full image export, including content, metadata, carved files, and the image info files. Each artefact folder stores the preview files the review page needs: `preview` for images and audio, `preview.txt` for text, `hex.txt`, and `view.json`.

Partition contents stay in those folders. `fallbackvis` mounts only the case folder and does not need the image folders. The case must contain `case.json`, `process.json`, and at least one partition with `files.json`, `process.json`, and `export/`. On start it builds the review database from the prepared case files. When processing of that case has finished, `fallbackvis` runs `fallbackproc --stop` for the processor that is still serving the same case folder. If processing is still running, `fallbackvis` exits and leaves the processor in place. The review page can assemble any combination of partitions for the table, gallery, timeline, files/folder tree, chart, map, and graph.

PostgreSQL stays on localhost inside the container. Image export opens NBD devices, so the starter uses rootful Podman when passwordless `sudo podman` is available. The container already contains `fv-export`, the PRONOM signature file, and the readers needed for EWF, partitions, filesystems, BitLocker, and LUKS. The host does not need FallbackMounter or `dislocker`.

The image also contains the NVIDIA userspace driver, OpenCL, and CUDA. The NVIDIA kernel module stays on the host, because a container shares that kernel. On start, `fallbackproc` and `fallbackvis` check that an NVIDIA GPU is present and that `fv-gpu-check` can use it inside Podman. If that check succeeds, hashing uses `fv-hash-gpu`. If the GPU, the device nodes, or the driver check fails, hashing stays on the CPU.

## Build the modules on the host

The modules do not need PostgreSQL headers:

```sh
make
make check
```

The modules need the SQLite and zlib libraries and their headers. Building `fv-export` also needs Linux kernel headers.

`make check` builds a synthetic export with `test/fixtures.py`, runs every module against it, and compares what each one reports and writes. Registry hives, event logs, prefetch files, and jump lists cannot be made up faithfully. Those decoders are checked against real files when `FV_SAMPLES` names a folder laid out like the test data of the plaso project:

```sh
FV_SAMPLES=/path/to/plaso/test_data make check
```

`test/webcheck.py http://127.0.0.1:8080` checks the chart, map, graph, CSV, content, and hex endpoints of a running server that shows that synthetic case.

`make install PREFIX=/usr` also builds `fv-ingest`, which links libpq, and installs `fv-process`.

## Install

To install the launchers, man pages, and container sources on an Arch or Debian host:

```sh
./make-bin.sh
sudo ./install-linux.sh
```

That puts `fallbackproc` and `fallbackvis` in `/usr/bin`, the man pages in `/usr/share/man`, and the container sources, `LICENSE`, and `DISCLAIMER` in `/usr/share/fallbackvisualizer`. `PREFIX` and `DESTDIR` work as usual (`PREFIX=/usr/local sudo ./install-linux.sh`). After install, `man fallbackproc` and `man fallbackvis` are the command references.

`./make-bin.sh` compiles the host modules, `fv-process`, and `fv-export`, so the build host needs a C compiler, SQLite, zlib, libjpeg, libpng, and Linux kernel headers. The installed package itself only needs Podman, Python, curl, and Bash. The first start builds the container image if it is missing. That image build needs network access and installs the compilers and libraries inside Arch Linux.

Arch AUR: `packaging/arch/PKGBUILD` is a `fallbackvisualizer-git` package (`makepkg -si` from that directory after the PKGBUILD is on the AUR). When you want to publish: `./packaging/arch/push-aur.sh` (`--dry-run` prepares the files and does not push). Debian and Ubuntu: `./make-bin.sh --deb`, then `sudo apt install ./dist/fallbackvisualizer_*.deb`. Building the Debian package needs `dpkg-deb`, SQLite headers, zlib headers, and Linux kernel headers. Image export is built into the container.

## Add a module

1. Copy `src/modules/jpeg-image.c`.
2. Set `main_category`, `sub_category`, and `artefact_type`. `accept` decides which records match. `enrich` adds fields for that type.
3. Name the binary `fv-mod-<artefact-type>`. Add the C file to `MOD_NAMES` in the `Makefile`.
4. Set `view` to the kind of viewer the hits need. A module that decodes records inside a file emits one hit per record with `fv_emit_hit`.

The views read a few attribute names. A module that uses them gets its hits into the view with no other work:

| Attribute | Read by | Meaning |
| --- | --- | --- |
| `from`, `to` | Graph | Sender and recipient as bare addresses or numbers. Several recipients are separated by a comma. The examined device is `(this device)` |
| `latitude`, `longitude` | Map | Position in degrees, as JSON numbers |
| `event` | Timeline, Chart | What the time of the hit records, such as `message sent` or `program last run` |

A module is any executable that prints one JSON object for `--info` and one JSON object per hit for `--export DIRECTORY [--work WORKDIR]`. Java and other interpreters are not used for modules.

The shared library walks the image export. The current layout is `IMAGE/p1` with `files.csv` and `files.sqlite`. Older `MD5_meta_p1` / `MD5_content_p1` pairs and `meta-*` / `content-*` names still load. A module does not open the export itself unless it needs a custom pass, as `volume` and `hash-duplicate` do. Rebuild the image so the new command is installed under `/usr/lib/fallbackvisualizer/modules`. `fv-process` and `fv-ingest` pick up every `fv-mod-*` binary there.

The program is free software under the GNU General Public License, version 3 or later. See `LICENSE`.

## What is not covered

FallbackVisualizer follows the parsers, tasks, and analysis views of IPED where they can be written as independent native modules. These parts of IPED have no counterpart yet:

- Audio transcription, face recognition, and named-entity recognition. Optical character recognition uses Tesseract. Language detection uses common words. Similar pictures use a perceptual hash.
- Files embedded in a document are listed. ZIP, gzip, tar, RAR, 7z, and mail attachments are extracted and processed.
- Chat applications other than WhatsApp, Skype, and Telegram. Signal and Threema stores stay encrypted without the device keys.
- ESE databases, which hold the history of Internet Explorer and the first Edge, and the resource usage monitor of Windows.
- Replay of registry transaction logs.
- Shareaza libraries.
- Text of PDF pages whose fonts use their own encoding, and the content of encrypted PDF files.
- Nudity detection, PhotoDNA, and law-enforcement hash sets for child sexual abuse material.

Autopsy 4 is Apache License 2.0, IPED is GNU GPL version 3 or later, and TRACE is MIT. Those projects were used as references for forensic workflow and review ideas. FallbackVisualizer does not include their source code, libraries, or Java modules, and it does not need them installed. Ideas, file formats, and publicly described techniques are not copied as code. If source from one of those projects is added later, its copyright and license notices must be kept, and the combined work must stay under a license compatible with GNU GPL version 3 or later.

The image engine under `vendor/fallbackmounter` is FallbackMounter source, included so the container can probe and export images on its own. FallbackMounter is GNU GPL version 2 or later. Its copyright and license notices stay with those files. The PRONOM signature file keeps the Open Government Licence notice in `vendor/fallbackmounter/share/PRONOM-NOTICE`. FallbackVisualizer as a whole stays GNU GPL version 3 or later.
