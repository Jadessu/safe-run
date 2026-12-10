#!/bin/bash
# Installs safe-run from this folder. Run it again after "git pull" to update. Safe to run more than once.
set -e
command -v node >/dev/null 2>&1 || echo "Note: Node.js was not found. safe-run will only do a basic check until Node is installed."
HERE="$(cd "$(dirname "$0")" && pwd)"
SR="$HOME/.safe-run"
mkdir -p "$SR/bin" "$SR/state"

cp "$HERE/safe-run.sh" "$SR/safe-run.sh"
cp "$HERE/scanner.mjs" "$SR/scanner.mjs"
cp "$HERE/shell.sh" "$SR/shell.sh"
chmod +x "$SR/safe-run.sh"
ln -sf "$SR/safe-run.sh" "$SR/bin/safe-run"
for t in npm npx pnpm pnpx yarn bun bunx pip pip3 uv uvx poetry pipx; do
  printf '#!/bin/bash\nexec "$HOME/.safe-run/safe-run.sh" exec "%s" "$@"\n' "$t" > "$SR/bin/$t"
  chmod +x "$SR/bin/$t"
done

# Shell settings files to add safe-run to:
#  - ~/.zshrc (created on a Mac, where zsh is the default)
#  - ~/.bashrc if it exists
#  - for bash on a Mac, the login file bash actually reads (~/.bash_profile or ~/.bash_login), if one exists
RCS=("$HOME/.zshrc")
[ -f "$HOME/.bashrc" ] && RCS+=("$HOME/.bashrc")
for f in "$HOME/.bash_profile" "$HOME/.bash_login"; do [ -f "$f" ] && { RCS+=("$f"); break; }; done

LINE='[ -f "$HOME/.safe-run/shell.sh" ] && . "$HOME/.safe-run/shell.sh"'
added=""
for rc in "${RCS[@]}"; do
  if [ "$rc" = "$HOME/.zshrc" ] && [ ! -f "$rc" ] && [ "$(uname)" = Darwin ]; then touch "$rc"; fi
  [ -f "$rc" ] || continue
  # remove any older safe-run lines, then add one at the very end (it must come after nvm/fnm/volta/conda)
  grep -v '\.safe-run/' "$rc" | grep -v '^# safe-run:' \
    | awk '{a[NR]=$0} END {n=NR; while (n>0 && a[n]=="") n--; for (i=1;i<=n;i++) print a[i]}' > "$rc.safe-run-tmp" || true
  cat "$rc.safe-run-tmp" > "$rc"; rm -f "$rc.safe-run-tmp"
  printf '\n# safe-run: malware check before npm, pnpm, yarn, npx, bun, pip, uv and poetry (keep this as the LAST line)\n%s\n' "$LINE" >> "$rc"
  added="$added $rc"
done

echo "safe-run installed (shell setup added to:$added)."
echo "Open a NEW Terminal window, restart VS Code, then run:  safe-run status"
