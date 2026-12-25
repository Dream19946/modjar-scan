# modjar-scan

A read-only static scanner that points out jar files (Java programs and Minecraft mods) with
traits used by trojanized mods. It is a triage aid for people who check mods, not an antivirus.

It was built with help from Claude, Anthropic's AI model.

## What it looks at

- Data appended after the end of PNG, GIF and JPEG images, and files named like images that are
  really classes, archives or native programs.
- Classes, archives and native programs stored under unrelated file names.
- Class constant pools: runtime class definition, process launch, network, encryption, scripting,
  reflection, and the Minecraft session token accessor.
- Number of primitive array elements a class writes one by one, a sign that data is assembled at
  runtime instead of stored as readable text.
- `MANIFEST.MF` Java agent attributes.
- Web addresses, Discord webhooks, paste services and the locations of credential stores, also
  inside base64 constants. Matched values are never written to a report.
- Nested archives, up to two levels deep.

## What it does not do

- It never executes, loads, extracts to disk, modifies, deletes or uploads anything, and makes no
  network connections. The only files it writes are the reports you name.
- It does not decrypt or deobfuscate. A payload that is encrypted, hidden in pixel values, or
  downloaded at runtime is not seen; only traits of the code around it may be.
- It does not follow data flow. It cannot tell what a program does with an API it references.
- String rules miss packed, obfuscated and novel techniques.
- It does not know which mods are genuine. Legitimate updaters and launchers can score high, and
  malicious files can score low.

A low or clean result does not mean a file is safe. A high result is a reason to have someone
examine the file, not proof that it is malicious. Only a small, inert, synthetic test set has been
measured so far (see `eval/REPORT.md`); those numbers are preliminary and are not a real-world
detection or false-positive rate. The scanner has not been tested against real, unseen malware or
a labelled corpus.

## How scoring works

Each rule that matches adds its weight once per jar, however many places it matched.

- Common traits (reflection, web addresses, class loading on its own, and similar) are capped at
  40 points together, so they can never reach "suspicious" by themselves.
- Specific traits and combinations are added on top, for example data appended to an image in a
  jar that can also load classes, or one class that both loads classes and assembles hidden data.
- Total is limited to 100: clean below 15, low 15-49, suspicious 50-79, high 80 and above.

Every finding names the entry it came from. MITRE ATT&CK IDs are given only where they apply.
"Coverage gaps" list everything that could not be read or parsed.

## Usage

Python 3.10 or newer, standard library only. Without installing, from the `src` folder:

    python -m modjarscan scan PATH [PATH ...] [--json FILE] [--html FILE] [--min-level LEVEL]

`PATH` is a jar or a folder searched recursively for `*.jar`. After `pip install .` the command
`modjar-scan` is also available.

Exit codes: `0` nothing at or above suspicious, `1` something was, `2` usage or fatal error, or a
file could not be scanned at all.

Limits: 512 MiB per jar file, 40,000 entries and 512 MiB uncompressed per jar including nested
archives, 32 MiB per entry. Anything over a limit is reported as a coverage gap.

## Tests

From the project folder:

    python -m unittest discover -s tests

All test files are built at runtime from harmless bytes.

## License

MIT

## Project page

`site/index.html` is a self-contained page about the project, ready for GitHub Pages. It loads
nothing from other hosts and reads fine without JavaScript.

"Deploy from a branch" can only publish the repository root (`/`) or `/docs`, not `/site`. To use
it, copy `site/index.html` to `docs/index.html`, push, then open Settings > Pages, choose
"Deploy from a branch", pick your branch and the `/docs` folder, and save. To publish `site/`
directly instead, set the Pages source to "GitHub Actions" and use a workflow that uploads `site`
as the Pages artifact.

Before publishing, replace the `#` in the page footer with the repository address.
