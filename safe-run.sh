#!/bin/bash
# safe-run: checks a JavaScript or Python project for malware before npm, npx, pnpm, yarn, bun,
# pip, uv, poetry, uvx or pipx runs it. Only scans again when the project changed since the last clean check.
#   safe-run check     full scan of the current project and its installed packages, right now
#   safe-run approve   you reviewed what it found and trust the project as it is now
#   safe-run status    show whether the guard is active
# Skip once (only after you reviewed it yourself):  SAFE_RUN_SKIP=1 npm run dev
# Work offline (skip the online package lookups):   SAFE_RUN_OFFLINE=1

SR="${SAFE_RUN_HOME:-$HOME/.safe-run}"
STATE="$SR/state"
mkdir -p "$STATE"

say() { printf '\033[1;36m[safe-run]\033[0m %s\n' "$*" >&2; }
red() { printf '\033[1;31m[safe-run] %s\033[0m\n' "$*" >&2; }
yel() { printf '\033[1;33m[safe-run] %s\033[0m\n' "$*" >&2; }
hsh() { if command -v shasum >/dev/null 2>&1; then shasum | cut -d' ' -f1; else sha1sum | cut -d' ' -f1; fi; }

# Drop every safe-run folder from PATH (not just this one), so a second install with a
# different HOME (tests, sudo) can't make safe-run call itself in an endless loop.
clean_path() { printf '%s' "$PATH" | tr ':' '\n' | grep -vE '/\.safe-run/bin/?$' | paste -sd: -; }
real_bin() { PATH="$(clean_path)" command -v "$1"; }
node_bin() { PATH="$(clean_path)" command -v node; }

project_root() { # never your home folder itself: a dotfiles repo or a stray ~/package.json there
  local top d home                      # would otherwise make every folder under it "one big project"
  home=$(cd "$HOME" 2>/dev/null && pwd -P) || home="$HOME"   # real paths: on a Mac /var is really /private/var
  top=$(git -c core.fsmonitor=false rev-parse --show-toplevel 2>/dev/null)
  if [ -n "$top" ] && [ "$top" != "$home" ] && [ "$top" != / ]; then echo "$top"; return 0; fi
  d=$(pwd -P)
  while [ -n "$d" ] && [ "$d" != "/" ] && [ "$d" != "$home" ]; do
    for f in package.json pyproject.toml requirements.txt setup.py Pipfile; do
      [ -f "$d/$f" ] && { echo "$d"; return 0; }
    done
    d=$(dirname "$d")
  done
  return 1
}

# A project's own .git/config can tell git to start programs (core.fsmonitor, filters, diff
# programs). safe-run never lets those run: fsmonitor is switched off for every git command it
# uses, submodules are left alone, and if the project sets filters or diff programs it skips the
# git commands that would start them (the project is then scanned on every run instead).
G() { local r="$1"; shift; git -c core.fsmonitor=false -c core.untrackedCache=false -C "$r" "$@"; }
risky_git() {
  G "$1" config --local --includes --get-regexp '^(filter\..*\.(clean|smudge|process)|diff\..*\.(textconv|command))$' 2>/dev/null \
    | grep -vqE '^filter\.lfs\.(clean git-lfs clean -- %f|smudge git-lfs smudge -- %f|process git-lfs filter-process)$'
}

state_file() { echo "$STATE/$(printf '%s' "$1" | hsh | cut -c1-20).json"; }

fingerprint() { # empty when not a git repo (then every run is scanned)
  local r="$1" gd
  gd=$(G "$r" rev-parse --absolute-git-dir 2>/dev/null) || return 0
  [ -n "$gd" ] || return 0
  [ "$(G "$r" rev-parse --show-toplevel 2>/dev/null)" = "$r" ] || return 0 # project inside a bigger repo (e.g. a home-folder repo)
  risky_git "$r" && return 0
  {
    G "$r" rev-parse HEAD 2>/dev/null
    G "$r" status --porcelain=v1 -uall --ignore-submodules=all 2>/dev/null
    G "$r" diff HEAD --no-ext-diff --no-textconv --ignore-submodules=all 2>/dev/null
    G "$r" ls-files -o --exclude-standard 2>/dev/null | while IFS= read -r f; do
      case "$f" in *.js|*.mjs|*.cjs|*.jsx|*.ts|*.mts|*.cts|*.tsx|*.json|*.vue|*.svelte|*.yaml|*.yml|*.lock|*.sh|*.py|*.pth|*.toml|*.txt|*.cfg|.npmrc)
        cat "$r/$f" 2>/dev/null;; esac
    done
    G "$r" config --local --list 2>/dev/null
    ls -la "$gd/hooks" 2>/dev/null
    cat "$r"/.npmrc 2>/dev/null
    ls -la "$r/node_modules/.package-lock.json" "$r/node_modules/.modules.yaml" "$r/node_modules/.yarn-state.yml" 2>/dev/null
    for v in "$r"/.venv "$r"/venv "$r"/env "$r"/*/.venv "$r"/*/venv; do ls "$v"/lib/python*/site-packages 2>/dev/null; done
  } | hsh
}

run_scanner() { # root statefile [extra flags]
  local r="$1" sf="$2"; shift 2
  local node; node=$(node_bin)
  if [ -z "$node" ]; then legacy_scan "$r"; return $?; fi
  env -u NODE_OPTIONS -u NODE_PATH SAFE_RUN_FP="$FP" "$node" --no-warnings "$SR/scanner.mjs" scan "$r" "$sf" "$@"
}

legacy_scan() { # used only if node is missing
  local r="$1" hits
  hits=$(find "$r" \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .venv -o -name venv \) -prune -o -type f \
    \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' -o -name '*.json' -o -name '*.py' \) -print0 2>/dev/null \
    | xargs -0 grep -lE "5-2095-(d)u| {200,}[^ ]|exec\((base64|zlib|marshal)" /dev/null 2>/dev/null)
  if [ -n "$hits" ]; then red "STOPPED. Possible malware:"; echo "$hits" | sed 's/^/   - /' >&2; return 20; fi
  yel "Node is not installed, so only a basic check was done."; return 0
}

commit_state() { local node; node=$(node_bin); [ -n "$node" ] && [ -f "$1.pending" ] && env -u NODE_OPTIONS "$node" "$SR/scanner.mjs" commit "$1"; }

ask_continue() { # returns 0 to go on
  if [ -t 0 ] && [ -t 2 ]; then
    printf '\033[1;33m[safe-run]\033[0m Continue? [y/N] ' >&2
    local ans; read -r ans < /dev/tty
    case "$ans" in y|Y|yes) return 0 ;; *) red "Cancelled. Nothing was run."; return 1 ;; esac
  fi
  return 0
}

check() { # root [force] -> 0 ok, 1 blocked
  local r="$1" force="$2" sf old code
  sf=$(state_file "$r")
  FP=$(fingerprint "$r")
  old=$(grep -oE '"fp":"[^"]*"' "$sf" 2>/dev/null | cut -d'"' -f4)
  if [ -z "$force" ] && [ -n "$FP" ] && [ "$FP" = "$old" ]; then return 0; fi
  if [ -n "$FP" ]; then say "Project changed since the last check. Scanning $(basename "$r")..."; else say "Scanning $(basename "$r")..."; fi
  run_scanner "$r" "$sf"; code=$?
  case "$code" in
    0) commit_state "$sf"; return 0 ;;
    10) ask_continue || return 1; commit_state "$sf"; return 0 ;;
    20) return 1 ;;
    *) yel "The scanner had a problem, running the basic check instead."; legacy_scan "$r" >/dev/null 2>&1 && return 0 || return 1 ;;
  esac
}

# ---------------------------------------------------------------- command parsing
positionals() { local a; for a in "$@"; do case "$a" in -*) ;; *) echo "$a";; esac; done; }
sub_of() { positionals "$@" | head -1; }
nth_pos() { local n="$1"; shift; positionals "$@" | sed -n "${n}p"; }

eco_of() { case "$1" in pip|pip3|uv|uvx|poetry|pipx) echo pypi;; *) echo npm;; esac; }

needs_check() { # tool args...
  local tool="$1"; shift
  local sub; sub=$(sub_of "$@")
  case "$tool" in
    npx|pnpx|bunx|uvx) return 0 ;;
    pip|pip3)
      [ -z "$sub" ] && return 1
      case "$sub" in list|show|freeze|help|config|cache|debug|check|inspect|index|hash|completion|search) return 1;; esac; return 0 ;;
    uv)
      [ -z "$sub" ] && return 1
      case "$sub" in help|version|self|cache|python|tree|venv|init|generate-shell-completion|export|publish) return 1;;
        pip) case "$(nth_pos 2 "$@")" in list|show|freeze|check|tree|"") return 1;; esac;; esac
      return 0 ;;
    poetry)
      [ -z "$sub" ] && return 1
      case "$sub" in about|help|list|show|config|env|cache|check|search|self|source|version|debug|completions) return 1;; esac; return 0 ;;
    pipx)
      case "$sub" in install|run|inject|upgrade|upgrade-all|reinstall|reinstall-all) return 0;; esac; return 1 ;;
  esac
  if [ -z "$sub" ]; then [ "$tool" = yarn ] && return 0; return 1; fi
  case "$sub" in
    help|config|c|get|set|list|ls|ll|la|outdated|why|view|info|v|show|search|s|find|login|logout|whoami|adduser|\
    owner|team|token|profile|ping|doctor|root|prefix|bin|cache|store|env|completion|fund|docs|home|repo|bugs|explain|licenses|audit) return 1;;
  esac
  return 0
}

install_like() {
  local tool="$1"; shift
  local sub; sub=$(sub_of "$@")
  case "$tool" in
    pip|pip3) [ "$sub" = install ] && return 0; return 1 ;;
    uv) case "$sub" in add|sync|remove|run|pip) return 0;; esac; return 1 ;;
    poetry) case "$sub" in install|add|update|remove|run) return 0;; esac; return 1 ;;
    npx|pnpx|bunx|uvx|pipx) return 1 ;;
  esac
  [ -z "$sub" ] && [ "$tool" = yarn ] && return 0
  case "$sub" in install|i|ci|add|update|up|upgrade|rebuild|isntall|remove|rm|uninstall) return 0;; esac
  return 1
}

# package names typed on the command line (checked before anything is downloaded)
pkg_names() {
  local tool="$1"; shift
  local mode="" a skip=0 take=0 sub="" sub2="" npos=0
  case "$tool" in npx|pnpx|bunx|uvx) mode=first;; esac
  for a in "$@"; do
    if [ $take = 1 ]; then echo "$a"; take=0; continue; fi
    if [ $skip = 1 ]; then skip=0; continue; fi
    case "$a" in
      -p|--package) [ "$tool" = npx ] || [ "$tool" = pnpx ] && { take=1; continue; } ;;
      --from|--with) [ "$tool" = uvx ] || [ "$sub" = tool ] && { take=1; continue; } ;;
    esac
    case "$a" in
      -r|--requirement|-c|--constraint|-e|--editable|-i|--index-url|--extra-index-url|-t|--target|--prefix|--root|-f|--find-links|\
      --src|--platform|--python-version|--implementation|--abi|--cache-dir|--log|--proxy|--cert|--client-cert|--group|-G|--optional|\
      --extra|-E|--extras|--index|--python|--directory|--project|--source|--registry|--tag|-w|--workspace|--filter|-C|--dir|--cwd|\
      --spec|--pip-args|--suffix|--only-group|--package) skip=1; continue ;;
      -*) continue ;;
    esac
    npos=$((npos+1))
    if [ "$mode" = first ]; then echo "$a"; return; fi
    if [ $npos = 1 ]; then sub="$a"
      case "$tool:$sub" in
        npm:install|npm:i|npm:add|npm:isntall|pnpm:add|pnpm:install|pnpm:i|yarn:add|bun:add|bun:install|bun:i|\
        pip:install|pip:download|pip3:install|pip3:download|uv:add|poetry:add|pipx:install|pipx:inject) mode=all ;;
        npm:exec|npm:x|pnpm:dlx|yarn:dlx|pipx:run) mode=first ;;
        uv:pip|uv:tool) mode=second ;;
        *) return ;;
      esac
      continue
    fi
    if [ "$mode" = second ]; then sub2="$a"
      case "$sub:$sub2" in pip:install) mode=all ;; tool:install|tool:run) mode=first ;; *) return ;; esac
      continue
    fi
    [ "$mode" = all ] && echo "$a"
  done
}

precheck_names() { # tool args... -> 0 ok, 1 blocked
  local tool="$1"; shift
  local node names code
  [ "$SAFE_RUN_OFFLINE" = 1 ] && return 0
  node=$(node_bin); [ -z "$node" ] && return 0
  names=$(pkg_names "$tool" "$@")
  [ -z "$names" ] && return 0
  # tools already installed in this project don't need a lookup
  if [ "$(eco_of "$tool")" = npm ]; then
    local keep="" n base
    while IFS= read -r n; do
      base="$n"; case "$n" in @*/*@*) base="${n%@*}";; @*) ;; *@*) base="${n%%@*}";; esac
      [ -d "node_modules/$base" ] || keep="$keep$n
"
    done <<EOF
$names
EOF
    names=$(printf '%s' "$keep" | grep -v '^$'); [ -z "$names" ] && return 0
  fi
  # shellcheck disable=SC2086
  env -u NODE_OPTIONS -u NODE_PATH "$node" --no-warnings "$SR/scanner.mjs" pkgcheck "$(eco_of "$tool")" $names; code=$?
  case "$code" in 20) return 1 ;; 10) ask_continue || return 1 ;; esac
  return 0
}

cmd="${1:-status}"; [ $# -gt 0 ] && shift
case "$cmd" in
  exec)
    tool="$1"; shift
    real=$(real_bin "$tool")
    [ -z "$real" ] && { red "$tool is not installed."; exit 127; }
    cp_=$(clean_path)
    if [ -n "$SAFE_RUN_ACTIVE" ] || [ "$SAFE_RUN_SKIP" = 1 ] || ! needs_check "$tool" "$@"; then
      PATH="$cp_" exec "$real" "$@"
    fi
    precheck_names "$tool" "$@" || exit 1
    case "$tool" in uvx|pipx) PATH="$cp_" exec "$real" "$@";; esac
    root=$(project_root) || { SAFE_RUN_ACTIVE=1 PATH="$cp_" exec "$real" "$@"; }
    check "$root" || exit 1
    if install_like "$tool" "$@"; then
      before="$FP"
      SAFE_RUN_ACTIVE=1 PATH="$cp_" "$real" "$@"; rc=$?
      if [ $rc = 0 ]; then
        sf=$(state_file "$root"); FP=$(fingerprint "$root")
        if [ -z "$FP" ] || [ "$FP" != "$before" ]; then
          say "Checking the downloaded packages..."
          run_scanner "$root" "$sf" --post-install; code=$?
          case "$code" in
            20) red "Do NOT run this project until you have looked at the packages above."; exit 1 ;;
            *) commit_state "$sf" ;;
          esac
        fi
      fi
      exit $rc
    fi
    SAFE_RUN_ACTIVE=1 PATH="$cp_" exec "$real" "$@"
    ;;
  check)
    root=$(project_root) || { red "Not inside a project."; exit 1; }
    sf=$(state_file "$root"); FP=$(fingerprint "$root")
    run_scanner "$root" "$sf" --full; code=$?
    [ "$code" = 0 ] && commit_state "$sf"
    [ "$code" = 20 ] && exit 1; exit 0
    ;;
  approve)
    root=$(project_root) || { red "Not inside a project."; exit 1; }
    sf=$(state_file "$root"); FP=$(fingerprint "$root")
    run_scanner "$root" "$sf" --approve >/dev/null 2>&1
    commit_state "$sf" && say "Approved $(basename "$root") as it is right now. It will be checked again after the next change."
    ;;
  status)
    if [ "$(command -v npm 2>/dev/null)" = "$SR/bin/npm" ]; then say "Active. npm, npx, pnpm, yarn, bun, pip, uv, poetry, uvx and pipx are checked before they run."
    elif [ ! -f "$SR/shell.sh" ]; then yel "This is an older setup. Run ./install.sh again from the safe-run folder, then open a new Terminal window."
    else case ":$PATH:" in *":$SR/bin:"*) yel "Installed, but another tool comes before it in this window. Press Enter once (it fixes itself at the next prompt), or open a new Terminal window.";;
      *) yel "Installed but not active in this window. Open a new Terminal window.";; esac; fi
    ;;
  *) say "Usage: safe-run check | approve | status";;
esac
