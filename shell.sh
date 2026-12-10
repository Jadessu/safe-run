# safe-run shell setup. Loaded from ~/.zshrc or ~/.bashrc by the installer.
# Puts safe-run first in PATH, and puts it back first before every prompt, because tools like
# nvm, a Python virtual environment (source .venv/bin/activate), conda and direnv add their own
# folders in front of it. safe-run still uses the npm, node or pip those tools chose.
[ -n "${BASH_VERSION:-}${ZSH_VERSION:-}" ] || return 0 2>/dev/null

_safe_run_front() {
  local b="$HOME/.safe-run/bin" p
  case ":$PATH:" in ":$b:"*) return 0 ;; esac
  p=":$PATH:"
  while case "$p" in *":$b:"*) true ;; *) false ;; esac; do p="${p/":$b:"/:}"; done
  p="${p#:}"; p="${p%:}"
  PATH="$b${p:+:$p}"; export PATH
}
_safe_run_front

if [ -n "${ZSH_VERSION:-}" ]; then
  autoload -Uz add-zsh-hook 2>/dev/null && add-zsh-hook precmd _safe_run_front
else
  case "${PROMPT_COMMAND:-}" in
    *_safe_run_front*) ;;
    *) PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND
}_safe_run_front" ;;
  esac
fi
