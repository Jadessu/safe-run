#!/bin/bash
# Installs safe-run from this folder. Run it again after "git pull" to update.
set -e
command -v node >/dev/null 2>&1 || echo "Note: Node.js was not found. safe-run will only do a basic check until Node is installed."
HERE="$(cd "$(dirname "$0")" && pwd)"
SR="$HOME/.safe-run"
mkdir -p "$SR/bin" "$SR/state"

cp "$HERE/safe-run.sh" "$SR/safe-run.sh"
cp "$HERE/scanner.mjs" "$SR/scanner.mjs"
chmod +x "$SR/safe-run.sh"
ln -sf "$SR/safe-run.sh" "$SR/bin/safe-run"
for t in npm npx pnpm pnpx yarn bun bunx pip pip3 uv uvx poetry pipx; do
  printf '#!/bin/bash\nexec "$HOME/.safe-run/safe-run.sh" exec "%s" "$@"\n' "$t" > "$SR/bin/$t"
  chmod +x "$SR/bin/$t"
done

LINE='export PATH="$HOME/.safe-run/bin:$PATH"'
added=""
for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
  if [ "$rc" = "$HOME/.zshrc" ] && [ ! -f "$rc" ] && [ "$(uname)" = Darwin ]; then touch "$rc"; fi
  [ -f "$rc" ] || continue
  # remove an older safe-run line, then add it again at the very end (it must come after nvm/fnm/volta)
  grep -v '\.safe-run/bin' "$rc" | grep -v '^# safe-run:' \
    | awk '{a[NR]=$0} END {n=NR; while (n>0 && a[n]=="") n--; for (i=1;i<=n;i++) print a[i]}' > "$rc.safe-run-tmp" || true
  cat "$rc.safe-run-tmp" > "$rc"; rm -f "$rc.safe-run-tmp"
  printf '\n# safe-run: malware check before npm, pnpm, yarn, npx, bun, pip, uv and poetry (keep this as the LAST line)\n%s\n' "$LINE" >> "$rc"
  added="$added $rc"
done

echo "safe-run installed (shell setup added to:$added)."
echo "Open a NEW Terminal window, restart VS Code, then run:  safe-run status"
