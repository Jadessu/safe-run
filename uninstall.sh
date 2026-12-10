#!/bin/bash
# Removes safe-run completely.
for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
  [ -f "$rc" ] || continue
  grep -v '\.safe-run/bin' "$rc" | grep -v '^# safe-run:' \
    | awk '{a[NR]=$0} END {n=NR; while (n>0 && a[n]=="") n--; for (i=1;i<=n;i++) print a[i]}' > "$rc.safe-run-tmp" || true
  cat "$rc.safe-run-tmp" > "$rc"; rm -f "$rc.safe-run-tmp"
done
rm -rf "$HOME/.safe-run"
echo "safe-run removed. Open a new Terminal window."
