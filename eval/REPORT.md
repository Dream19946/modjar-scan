# modjar-scan evaluation

## What these numbers do and do not mean

- The synthetic positives are inert reproductions of known techniques. They are not obfuscated, so
  they **overstate** real-world detection: real malware renames, encrypts and restructures code
  and will slip past string and structure rules.
- This is a held-out set only in that these exact files were not used for tuning. Its author had
  read the scanner's rules, so it is **not a blind test**.
- False positives are measured on synthetic benign files only, until real known-good mods are
  added to `eval/corpus/benign_real/`. Synthetic benign files are far smaller and simpler than
  real mods.
- The scanner has **not** been evaluated against real, unseen malware, because we do not collect
  malware samples. No detection rate for real-world threats is claimed.

## Summary

- Detection recall (synthetic malicious scored >= 50, suspicious): 6/9 (67%)
- False-positive rate, all benign: 1/10 (10%)
  - basic synthetic benign: 0/5 (0%)
  - harder synthetic probes (`hard_*`): 1/5 (20%)
  - real known-good mods (`benign_real/`): n/a (no files)

The sets are tiny; each file moves a rate by many points.

## Missed malicious files

- javaagent_manifest.jar: score 15 (low), rules: MJ-AGENT
- jpeg_appended_zip.jar: score 45 (low), rules: MJ-IMG-PAYLOAD
- png_appended_class.jar: score 45 (low), rules: MJ-IMG-PAYLOAD

## Benign files at or above suspicious

- hard_script_engine_loader.jar: score 70 (suspicious), rules: MJ-C-BUILT-LOAD, MJ-LOADER, MJ-BUILT

## Malicious (synthetic, inert)

| file | label | score | level | rules | coverage gaps |
|---|---|---|---|---|---|
| combo_agent_fetch.jar | malicious | 100 | high | MJ-C-BUILT-LOAD, MJ-C-FETCH-LOAD, MJ-LOADER, MJ-AGENT, MJ-BUILT, MJ-NET, MJ-BUILT-NET | 0 |
| combo_stego_loader.jar | malicious | 100 | high | MJ-IMG-PAYLOAD, MJ-C-BUILT-LOAD, MJ-C-STEGO-LOAD, MJ-LOADER, MJ-BUILT | 0 |
| credstealer_text.jar | malicious | 100 | high | MJ-CREDPATH, MJ-C-EXFIL, MJ-WEBHOOK-REF, MJ-URL | 0 |
| ext_mismatch_pe.jar | malicious | 58 | suspicious | MJ-MISMATCH, MJ-HIDDEN-NATIVE | 1 |
| fetch_and_load_class.jar | malicious | 100 | high | MJ-C-BUILT-LOAD, MJ-C-FETCH-LOAD, MJ-LOADER, MJ-BUILT, MJ-NET, MJ-BUILT-NET | 0 |
| javaagent_manifest.jar | malicious | 15 | low | MJ-AGENT | 0 |
| jpeg_appended_zip.jar | malicious | 45 | low | MJ-IMG-PAYLOAD | 0 |
| png_appended_class.jar | malicious | 45 | low | MJ-IMG-PAYLOAD | 0 |
| reflective_loader_class.jar | malicious | 70 | suspicious | MJ-C-BUILT-LOAD, MJ-LOADER, MJ-BUILT | 0 |

## Benign (synthetic)

| file | label | score | level | rules | coverage gaps |
|---|---|---|---|---|---|
| config_with_url.jar | benign | 2 | clean | MJ-URL | 0 |
| hard_addon_loader.jar | benign | 15 | low | MJ-LOADER | 0 |
| hard_bundled_library.jar | benign | 0 | clean | - | 0 |
| hard_discord_bridge.jar | benign | 10 | clean | MJ-WEBHOOK-REF, MJ-NET, MJ-URL | 0 |
| hard_lookup_table.jar | benign | 15 | low | MJ-BUILT, MJ-REFLECT | 0 |
| hard_script_engine_loader.jar | benign | 70 | suspicious | MJ-C-BUILT-LOAD, MJ-LOADER, MJ-BUILT | 0 |
| real_png_icon.jar | benign | 0 | clean | - | 0 |
| reflection_only.jar | benign | 5 | clean | MJ-REFLECT | 0 |
| update_checker.jar | benign | 5 | clean | MJ-NET, MJ-URL | 0 |
| vanilla_like.jar | benign | 0 | clean | - | 0 |
