# Web UI design

The look follows the owner's **Sentora "Modern" template** (RusTus/sentora-core-2027, `etc/styles/Modern`):
clean, flat, cards on a soft background, one accent colour per card. We match the *look*; the CSS is written
fresh (modern CSS: custom properties, grid/flex, no Bootstrap).

## Variations

- **Dark** (default), **Light**, and **Auto** (follows the computer's light/dark setting via
  `prefers-color-scheme`). Each user picks theirs; the login page follows the admin's choice.
- All colours are CSS variables; a variation is only a palette. Adding one = adding a palette.

## Palettes

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#f4f6f9` | `#12171d` | page background |
| `--card` | `#ffffff` | `#1b222b` | cards, panels |
| `--chrome` | `#ffffff` | `#171d24` | top bar, sidebar |
| `--hover` | `#f4f6f9` | `#232c36` | hover rows / menu items |
| `--stripe` | `#fafbfc` | `#1f2730` | table zebra |
| `--line` | `#e6e9ee` | `#2c3540` | borders, dividers |
| `--ink` | `#1f2933` | `#e6e9ee` | text |
| `--muted` | `#6b7785` | `#9aa5b1` | secondary text, menu links |
| `--input` / `--input-line` | `#ffffff` / `#cfd6de` | `#12171d` / `#3a4552` | form fields |
| `--link` / `--link-hover` | `#447fb3` / `#3a6d9a` | `#79aedb` / `#a3c8e8` | links |
| `--blue` | `#447fb3` | `#5b97cc` | primary accent, buttons |
| `--green` | `#2db87d` | `#3cc98d` | accent / OK |
| `--amber` | `#f5a623` | `#f7b545` | accent / warning |
| `--red` | `#ff6854` | `#ff7a68` | accent / danger |
| `--purple` | `#8e6bd8` | `#a184e6` | accent |
| `--teal` | `#1fa2b5` | `#2fb6c9` | accent / info |
| `--ok-ink` / `--warn-ink` / `--bad-ink` / `--info-ink` | `#1e8a4c` / `#a86b00` / `#c62f2b` / `#2f6f9f` | `#3cc98d` / `#f7b545` / `#ff8a7a` / `#79aedb` | status text |
| `--shadow` | `0 1px 3px rgba(20,30,40,.08)` | `0 1px 3px rgba(0,0,0,.35)` | card shadow |

Soft status backgrounds: `color-mix(in srgb, <accent> 13%, var(--card))` (Light) / `18%` (Dark).

## Layout and components

- **Top bar** in `--chrome` with a bottom border and shadow; menu links `--muted`, active/hover `--ink`.
- **Left sidebar** in `--chrome` with a right border; links `--muted`; hover = `--blue` text, `--hover`
  background and a 3 px blue bar on the left edge.
- **Dashboard cards:** `--card`, 6 px radius, `--shadow`, a **4 px coloured top edge**; titles bold,
  uppercase, 14 px, slight letter spacing. Cards take the accents in turn: blue, green, amber, purple, teal,
  red.
- **Icons:** Lucide (ISC licence), one per section, drawn in the link or card colour.
- **Buttons:** primary = `--blue` with a `--blue`-dark border, 4 px radius, white text.
- **Forms:** `--input` background, `--input-line` border, 4 px radius.
- **Status:** OK / warning / danger / info as coloured text (`--*-ink`) on the soft background.

Every UI change gets screenshots (both Light and Dark) - see CLAUDE.md.
