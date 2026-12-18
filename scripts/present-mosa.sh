#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source_file="$repo_root/docs/presentations/mosa-intro.qmd"
html_file="$repo_root/docs/presentations/mosa-intro.html"

if ! command -v quarto >/dev/null 2>&1; then
  printf 'Quarto is required to build the mosa presentation.\n' >&2
  exit 1
fi

quarto render "$source_file" --to revealjs

if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$html_file" >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then
  open "$html_file"
else
  printf 'Presentation rendered to %s\n' "$html_file"
  printf 'Open that file in a web browser.\n'
fi
