# FallbackVisualizer

Web review tool for a FallbackMounter export. It runs as one Podman container on Arch Linux. PostgreSQL stays on localhost inside that container, next to the Python process that serves the page. Finding artefacts is done by small C programs, one program for each artefact type. The browser UI is JavaScript.

An export is the directory FallbackMounter writes with `export`: `content-*` holds file bytes, and `meta-*` holds a JSON file for each of those paths. Carved files live in `content-carved` and `meta-carved`.

## Artefact model

Every hit has three names, in the same shape as a result tree in Autopsy and a category tree in IPED:

| Level | Role | Example |
| --- | --- | --- |
| Main category | Area of the examination | Multimedia |
| Sub category | Group inside that area | Image |
| Artefact type | What one module searches for | jpeg-image |

Autopsy runs ingest modules inside one process and posts hits to a blackboard. IPED runs a task per format and files the result under a category. Here the same split is a command you can run on its own:

```sh
fv-mod-jpeg-image --info
fv-mod-jpeg-image --export /path/to/export
```

`--info` prints the three names and a one-line description. `--export` prints one JSON object per hit. `fv-ingest` runs every module in `/usr/lib/fallbackvisualizer/modules` and stores the lines in PostgreSQL. The web UI only reads that database.

Modules shipped with the first cut, checked against `FallbackMounter/test/exported`:

| Main category | Sub category | Artefact type | What it matches |
| --- | --- | --- | --- |
| Data Source | Layout | volume | One `content-*` / `meta-*` pair |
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
| Carving | Signature | pronom-carve | File carved and labelled with a PRONOM id |
| Analysis | Integrity | unhashed-file | File with no MD5 |
| Analysis | Acquisition | read-error | Metadata row FallbackMounter could not copy |

A JPEG in `.thumbnails` is a `jpeg-image`, a `thumbnail-cache` hit, and a `file-record`. That overlap is deliberate: each module answers one question.

Further types follow the same command. Communication and web history, the areas Autopsy groups as extracted content and IPED covers with chat and browser parsers, are further modules of this shape. They are not included until an export contains those files.

## Run

From this directory, with Podman:

```sh
podman build -t fallbackvisualizer -f Containerfile .
podman run --rm --name fallbackvisualizer \
  -p 8080:8080 \
  -v /home/neo/Public/FallbackMounter/test/exported:/evidence:ro \
  -v fallbackvisualizer-pg:/var/lib/fallbackvisualizer/pgdata \
  fallbackvisualizer
```

`scripts/podman-run.sh` builds the image the first time and runs that sample export. Open `http://127.0.0.1:8080`. The export path inside the container is `/evidence`. Create a case and ingest it.

PostgreSQL is not published. The page and `fv-ingest` connect to `127.0.0.1` inside the container. Case data is the `fallbackvisualizer-pg` volume.

The tool reads an export you already made. It does not image a disk.

## Build the modules on the host

The modules do not need PostgreSQL headers:

```sh
make
make check
```

`make check` runs each module against the FallbackMounter sample export. `make install PREFIX=/usr` also builds `fv-ingest`, which links libpq.

## Add a module

1. Copy `src/modules/jpeg-image.c`.
2. Set `main_category`, `sub_category`, and `artefact_type`. `accept` decides which records match. `enrich` adds fields for that type.
3. Name the file after the artefact type and add that name to `MOD_NAMES` in the `Makefile`.

The shared library walks `meta-*`, parses the FallbackMounter JSON, and pairs it with `content-*`. A module does not open the export itself unless it needs a custom pass, as `volume` does. Rebuild the image so the new command is installed under `/usr/lib/fallbackvisualizer/modules`. `fv-ingest` picks up every `fv-mod-*` binary there.

The program is free software under the GNU General Public License, version 3 or later. See `LICENSE`.
