# Alien: Isolation Mixed Input 0.7 — KBM Prompts

This is the keyboard/mouse-prompt variant of Mixed Input 0.7. It retains mixed
keyboard, mouse and controller gameplay input, including native raw mouse motion,
while preferring keyboard/mouse interaction prompts.

## Choosing a variant

Install **one** `AlienIsolation.MixedInput.asi` variant:

- **Controller prompts:** prompts prefer controller bindings and glyphs even
  while keyboard or mouse input is used.
- **KBM prompts:** prompt preference remains on keyboard/mouse even while using
  the controller.

Both variants use the same installed filename and must not be installed together.
To switch, close the game and replace `AlienIsolation.MixedInput.asi` with the
file from the other package.

Actions without a usable keyboard/mouse binding retain the game's normal fallback
and can still display a controller binding. The mod does not invent bindings or
replace the game's UI.

## Installation

Copy `AlienIsolation.MixedInput.asi` beside `AI.exe`. An ASI loader is required.
If you do not already have one, download `xinput1_3.dll` from the same release
and copy it beside `AI.exe` too. If `xinput1_3.dll` already exists, keep the
existing loader rather than overwriting it.

The provided loader is the unmodified x86 build of Ultimate ASI Loader 9.0.0 by
ThirteenAG. If you would rather obtain it from its author, download it from the
official release instead:

<https://github.com/ThirteenAG/Ultimate-ASI-Loader/releases/tag/v9.0.0>

`THIRD_PARTY_NOTICES.md` lists the official archive and binary hashes.

This distribution build is always enabled. It reads no INI file and creates no
log file. Remove the ASI while the game is closed to disable it.

## Status

This x86 build passed 546 isolated synthetic hook tests at two relocation bases.
It has not been launched or gameplay-tested by the development tools. Manual
testing is still required for gameplay, menus, controller hotplug and special UI.

Supported `AI.exe` SHA-256:

```text
dde66521798aae8c39ed4e7a3400f561fcecfff83619d1426b9e0cedf5819a90
```
