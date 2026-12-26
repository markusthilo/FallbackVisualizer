# FallbackVisualizer

Web review tool for forensic images. It runs as one Podman container on Arch Linux. Several browsers can open the same server at once. PostgreSQL stays on localhost inside the container, next to the Python process that serves the page.

Each parser is an independent native command. A C processor, `fv-process`, first asks FallbackMounter to export logical data from an image into a work folder. Every module then walks that export and writes the data needed to visualize its hits later. A module may be written in C, Rust, or another compiled language. It only has to answer `--info` and `--export`. Python serves the web UI and does not parse the evidence.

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
    export/               FallbackMounter export of the partition
    jpeg-image/
      000001/
        artefact.json     metadata for the hit
        view.json         how the UI should show it
        hex.txt           leading bytes
        preview           image or audio bytes
        preview.txt       extracted text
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

`--info` prints the three names and a one-line description. `--export` prints one JSON object per hit. `--work` writes `WORK/<artefact-type>/<id>/`. `fv-process` runs FallbackMounter `export` when the source is an image, then runs every module. `fv-ingest` indexes those work folders in PostgreSQL.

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
| Analysis | Interesting | extension-mismatch | Extension that does not match a JPEG, PNG, or MPEG signature |
| Analysis | Keyword | phone-hit | Telephone number in a text file |
| Analysis | Keyword | card-hit | Payment card number that passes the Luhn check |
| Analysis | Keyword | iban-hit | IBAN that passes the modulo 97 check |
| Analysis | Keyword | mac-hit | MAC address in a text file, from the Rust module |
| Analysis | Interesting | entropy-high | High entropy, a common sign of compressed or encrypted content |
| Analysis | Interesting | executable-file | PE or ELF executable identified from its signature |
| Analysis | Integrity | sha256-file | SHA-256 of a file |
| Analysis | Acquisition | read-error | Metadata row FallbackMounter could not copy |

A JPEG in `.thumbnails` is a `jpeg-image`, a `thumbnail-cache` hit, and a `file-record`. That overlap is deliberate: each module answers one question.

The review page follows the Autopsy layout in the browser: a result tree, a table, a gallery, a timeline, a file browser, a data-source summary, and a content viewer with Preview, Text, Hex, and Metadata tabs. Search covers names, paths, hashes, and extracted text. Examiners can tag items as Bookmark, Follow Up, Notable, or a custom name, add a comment, filter by tag, and download an HTML report of the tagged results. Hash sets are plain MD5 or SHA1 lists in the case folder under `hashsets`. Processing runs in the background. Other clients can keep browsing while a case is processed.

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

`-p` / `--port` is optional on both commands and defaults to 8080. `-h` / `--help` prints the usage text. `fallbackproc` takes image folders with `-i` or `--image`. Each image folder must contain EWF/E01 images at the first level, or in folders directly under it. Several images at that second level are fine. Only one case folder is accepted.

The processing page creates the case, lists the mounted images, and starts the C processor. `fv-process` hashes each image, checks the hashes stored in an E01, exports each selected partition with FallbackMounter, then runs every native module. Each selected partition is exported into its own folder under the case. Processing writes files only. It does not build the review database. The case folder then holds everything `fallbackvis` needs, including a files/folder tree for each partition:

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
    export/                 FallbackMounter export of this partition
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

Case folders created by FallbackVisualizer use visible names. Each partition folder keeps the full FallbackMounter export, including content, metadata, carved files, and the image info files. Each artefact folder stores the preview files the review page needs: `preview` for images and audio, `preview.txt` for text, `hex.txt`, and `view.json`.

Partition contents stay in those folders. `fallbackvis` mounts only the case folder and does not need the image folders. On start it builds the review database from the prepared case files. When processing of that case has finished, `fallbackvis` runs `fallbackproc --stop` for the processor that is still serving the same case folder. If processing is still running, `fallbackvis` exits and leaves the processor in place. The review page can assemble any combination of partitions for the table, gallery, timeline, and files/folder tree.

PostgreSQL stays on localhost inside the container. Image export opens NBD devices, so the starter uses rootful Podman when passwordless `sudo podman` is available. If the host has `dislocker`, `fallbackproc` mounts it into the container so BitLocker partitions can be exported.

## Build the modules on the host

The modules do not need PostgreSQL headers:

```sh
make
make check
```

`make check` runs each module against a FallbackMounter sample export and checks that the work folders were written. `make install PREFIX=/usr` also builds `fv-ingest`, which links libpq, and installs `fv-process`.

## Install

To install the launchers, man pages, and container sources on an Arch or Debian host:

```sh
./make-bin.sh
sudo ./install-linux.sh
```

That puts `fallbackproc` and `fallbackvis` in `/usr/bin`, the man pages in `/usr/share/man`, and the container sources, `LICENSE`, and `DISCLAIMER` in `/usr/share/fallbackvisualizer`. `PREFIX` and `DESTDIR` work as usual (`PREFIX=/usr/local sudo ./install-linux.sh`). After install, `man fallbackproc` and `man fallbackvis` are the command references.

Arch AUR: `packaging/arch/PKGBUILD` is a `fallbackvisualizer-git` package (`makepkg -si` from that directory after the PKGBUILD is on the AUR). When you want to publish: `./packaging/arch/push-aur.sh` (`--dry-run` prepares the files and does not push). Debian and Ubuntu: `./make-bin.sh --deb`, then `sudo apt install ./dist/fallbackvisualizer_*.deb`. The first start builds the Podman image if it is missing. Image export needs FallbackMounter.

## Add a module

1. Copy `src/modules/jpeg-image.c`, or write a native program in another compiled language such as Rust.
2. Set `main_category`, `sub_category`, and `artefact_type`. `accept` decides which records match. `enrich` adds fields for that type.
3. Name the binary `fv-mod-<artefact-type>`. Add a C file to `MOD_NAMES`, or a Rust file to `RUST_MODS`, in the `Makefile`.

A module is any executable that prints one JSON object for `--info` and one JSON object per hit for `--export DIRECTORY [--work WORKDIR]`. Java and other interpreters are not used for modules.

The shared library walks the FallbackMounter export, including the current `MD5_meta_p1` / `MD5_content_p1` layout and the older `meta-*` / `content-*` names. A module does not open the export itself unless it needs a custom pass, as `volume` and `hash-duplicate` do. Rebuild the image so the new command is installed under `/usr/lib/fallbackvisualizer/modules`. `fv-process` and `fv-ingest` pick up every `fv-mod-*` binary there.

The program is free software under the GNU General Public License, version 3 or later. See `LICENSE`.

Autopsy 4 is Apache License 2.0, IPED is GNU GPL version 3 or later, and TRACE is MIT. Those projects were used as references for forensic workflow and review ideas. FallbackVisualizer does not include their source code, libraries, or Java modules. Ideas, file formats, and publicly described techniques are not copied as code. If source from one of those projects is added later, its copyright and license notices must be kept, and the combined work must stay under a license compatible with GNU GPL version 3 or later.
