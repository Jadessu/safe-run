# safe-run

A malware check that runs automatically before `npm`, `npx`, `pnpm`, `yarn`, `bun`, `pip`, `uv`, `uvx`, `poetry` and `pipx`.

Many attacks today don't need you to download anything suspicious. They hide malicious code inside a project's own files (a build config like `vite.config.js`, a `setup.py`, an install script, or a package it depends on) and it runs the moment someone types `npm install`, `npm run dev` or `pip install`. A leaked token, a compromised package, or one bad commit is all it takes. safe-run checks the project first, so the code never gets the chance to run.

## How it works

Every time you run something like `npm install`, `npm run dev`, `pip install`, `uv run` or `npx ...` inside a project, safe-run first checks whether the project changed since the last clean check.

- **Nothing changed:** it stays silent and adds no delay.
- **Something changed** (a `git pull`, new code, a new branch): it scans before anything runs. This usually takes under a second.
- **After an install:** it looks inside the packages that were just downloaded. The first time on a big project (35,000 files) this takes about 3 seconds.
- **When you name a package** (`npm install foo`, `pip install foo`, `npx some-tool`, `uvx some-tool`): it looks that package up in the malware database *before* anything is downloaded. About half a second.

It works the same in Terminal, in VS Code, and for AI coding tools, because it sits in front of the commands themselves.

## What it checks

**Your project's code**
- Markers from known attack campaigns, and code hidden after long runs of spaces or tabs
- Invisible characters that hide code: GlassWorm variation selectors, Trojan Source text-direction characters, invisible tag characters, zero-width runs, and look-alike invisible variable names
- Deliberately scrambled (obfuscated) code, long hex-encoded text, huge encoded blobs, and single hidden super-long lines
- Code that goes after passwords, browser logins, crypto wallets, keychains, SSH/AWS/npm tokens
- Code that sends data to drop sites (Discord/Telegram webhooks, pastebin, ngrok and similar) or bare IP addresses
- Build config files (`vite`, `postcss`, `tailwind`, `next`, `eslint`, `webpack`...) that run decoded code, talk to a blockchain, open raw network connections, collect secrets or start programs
- Scripts that download and run code (`curl ... | sh`, encoded PowerShell)
- Program files (Mac, Linux or Windows) dropped inside the project
- Any **new** line of code since the last check that runs programs, decodes code, reads your home folder or credentials, or phones home (shows you the file and line)

**Python**
- `setup.py`, `conftest.py`, `sitecustomize.py` and `.pth` files (they run automatically) that connect to the internet, start programs, or run hidden code
- Code that decodes and runs hidden code (`exec(base64.b64decode(...))` and similar), or loads compiled/pickled code from data
- Python code that reads credentials, collects all your environment secrets, or sends data to drop sites
- Packages in `requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, `Pipfile.lock` and in your project's virtual environment, checked like npm packages (see below)
- After an install: the new packages' files inside `.venv`, plus every `.pth` file in it

**npm scripts and settings**
- `preinstall`, `postinstall`, `prepare` and other npm scripts that download or run hidden code
- Dependencies installed from GitHub or a URL instead of the npm registry
- `.npmrc` files that swap the script shell, point to another package server, or turn install scripts back on

**Packages**
- Every package in your lockfiles and virtual environments is checked against the public database of known **malicious** npm and Python packages (OSV / OpenSSF)
- Packages you name on the command line are checked *before* they are downloaded
- New packages are looked up on npm or PyPI: removed or replaced for malware, marked compromised or yanked, brand-new versions (under 3 days old, when most hijacked releases happen), brand-new packages (under 30 days), and new packages that run their own install code
- Package names that look like copies of popular ones (typo-squats like `raect` or `reqeusts`)
- After an install, the downloaded package code itself: known attack markers, hidden code, invisible payloads, wallet and password stealers, and known worm files (the Shai Hulud npm worm)

**Git and editor traps**
- History rewritten since the last check (what a force-push attack looks like)
- Commits from someone new to the project
- Git hooks, and git settings that quietly run programs (`core.fsmonitor`, filters)
- VS Code tasks that run by themselves when you open the folder
- GitHub workflows that dump all secrets, send secrets to a web address, or run untrusted pull request code
- Any new non-code file is run through ClamAV if you have it installed (`brew install clamav`)

**What happens**
- **Stop:** anything that looks like malware. Nothing runs, and you see the file and line.
- **Warn:** things worth a look. In Terminal you're asked `Continue? [y/N]`; AI tools see the warning in their output. Once you continue, the same warning won't ask again.

## Install

Mac or Linux (Windows: use WSL). Needs Node.js to run the scanner, even for Python-only projects (`brew install node`).

```bash
git clone https://github.com/Jadessu/safe-run.git ~/Code/safe-run
cd ~/Code/safe-run && ./install.sh
```

Then open a **new** Terminal window, restart VS Code, and check:

```bash
safe-run status
```

It should say **Active**.

## Update

```bash
cd ~/Code/safe-run && git pull --ff-only && ./install.sh
```

`--ff-only` refuses an update whose history was rewritten, so a tampered version can't slip in.

## Everyday use

You don't need to do anything. Use `npm`, `pnpm`, `yarn`, `npx`, `pip`, `uv` and `poetry` like normal.

| Command | What it does |
|---|---|
| `safe-run status` | Shows whether the check is active |
| `safe-run check` | Full scan of the current project and all its packages, right now |
| `safe-run approve` | You looked at what it found and trust the project as it is now |
| `SAFE_RUN_SKIP=1 npm run dev` | Skips the check once (only after you reviewed it yourself) |
| `SAFE_RUN_OFFLINE=1 npm run dev` | Skips the online package lookups (for planes and bad Wi-Fi) |

It keeps working when you switch Node versions (`nvm use`) or turn on a Python virtual environment (`source .venv/bin/activate`): safe-run stays in front and still uses the Node or Python you picked. Without internet it waits at most about 8 seconds, says it couldn't reach the database, and still checks the project's own files. A failing command keeps its exit code, so CI still sees failures.

## Test it yourself

The repo includes 68 tests: fake attacks in JavaScript and Python, checks that normal code is not flagged, and real-world situations (safe-run installed twice, a project's own git settings trying to start a program, two terminals at once, no internet, folder names with spaces, projects without git, a Python virtual environment switched on, installing and removing). This runs them all in a throwaway folder without touching your setup:

```bash
cd ~/Code/safe-run && bash tests/run-tests.sh
```

## Remove

```bash
cd ~/Code/safe-run && ./uninstall.sh
```

## Good to pair with

```bash
npm config set ignore-scripts true                    # packages can't run their own install scripts
pnpm config set minimum-release-age 1440 --global     # pnpm waits a day before using a brand-new version
```

On GitHub, turn on branch protection for `main` and `develop` (Settings → Branches → block force pushes) so a stolen token can't rewrite history.

## How this repo is protected

A malware checker is only useful if nobody can slip malware into it, so the `main` branch is locked down:

- **Every change must be signed.** Each commit is signed with a key that lives in the maintainer's Mac's Secure Enclave and needs a fingerprint to use. GitHub rejects anything unsigned, so a stolen password alone can't change the code.
- **No force-pushes and no deleting branches.** The history can't be rewritten or wiped.
- **You can check before you update.** On GitHub, every commit in the history shows a green **Verified** badge. In Terminal:

```bash
curl -s "https://api.github.com/repos/Jadessu/safe-run/commits?per_page=5" | grep -o '"verified": *[a-z]*'
```

Every line should say `"verified": true`. If any says `false`, don't update, and tell the maintainer.

## Limits

No scanner catches everything. A brand-new attack written to avoid all of these patterns could still get through, so keep reviewing code you didn't write.

- For Python, the check runs on `pip`, `uv`, `poetry`, `uvx` and `pipx`. Running a file directly with `python app.py`, or installing with `python -m pip`, skips it. Use `uv run` or run `safe-run check` after pulling new code.
- It protects commands typed in a terminal that loads your shell settings (Terminal, iTerm, the VS Code terminal, and AI coding tools that use your shell). If you switch Node or Python and run npm in the same line (`nvm use 18 && npm i`), that one line isn't checked; it is from the next line on.
- Your home folder itself is never treated as one big project. Running `npm install foo` directly in your home folder checks `foo` by name but doesn't scan the whole home folder.
- If a project's own git settings start programs (filters, `core.fsmonitor`), safe-run never runs them; it reports them and scans that project fully every time.
- It checks the code of packages after they are installed into a project. One-off tools run with `npx` or `uvx` are checked by name against the malware database, but their code is not scanned.
