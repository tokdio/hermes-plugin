# The guide

Everything the audit does, needs, reads and sends. For the short version see the [README](README.md).

## What it does

1. **Gets the code**: clones a repository from your list, or copies a folder. Links are removed.
   No hook, filter, submodule or install script runs.
2. **Ignores the code's own scanner settings**: `.gitleaks.toml`, `.gitleaksignore`,
   `.trivyignore`, `.trivyignore.yaml`, `trivy.yaml` and `gitleaks:allow` comments hide nothing.
   Neither does a `.gitattributes`: each file is read as it is stored.
   The report names the files it did not follow.
3. **Scans** with [gitleaks](https://github.com/gitleaks/gitleaks) (keys and passwords) and
   [Trivy](https://github.com/aquasecurity/trivy) (vulnerable packages). On macOS both run with
   the network blocked by `sandbox-exec`; on Linux by `bwrap` when it is installed. The report
   says which.
4. **Asks more questions by code**, and says for each finding what to do:
   - Is a key still in the git history? Only keys of a known form are told. In the files that AI coding tools write,
     also a password in a database address, and a key in a header or an argument.
   - Does anything check a change? No check on pull requests, a check that cannot fail, a build
     told to ignore errors.
   - Can strangers see my customers' data? Supabase migrations, Firebase rules, and secrets under
     a name the browser gets (`NEXT_PUBLIC_`, `VITE_`). Also who can change or delete them, and a rule that believes
     `user_metadata`, which users write about themselves. A rule on a table that no migration makes, such as
     storage's, is not seen.
   - Are my users' passwords kept readable? Code that compares the stored one with the typed one. A field with another
     name, such as `pwd`, is not seen.
   - Does the build put a key into the page? A `define` in Vite's settings that copies an AI service's key into code the
     browser gets.
   - Does my site hand out its own source code? The source map setting of Next.js. Other build tools are not read.
   - Can AI keep working on this? Copied code, with [jscpd](https://github.com/kucherenko/jscpd),
     and very large files. The copies whose files changed most often come first.
   - Could this run anywhere but my laptop? Settings the code needs and nobody wrote down, and no
     build from a clean copy.
   - Would I know if it broke? No error alerts, and no word of a backup of your own database.
   - Can I leave the builder that made my app? Supabase tables the app uses and no file here creates, and parts that work
     only with Lovable or Base44. Other builders, and what is stored in their cloud, are not seen.
   - Can I delete a person who asks for it? An app where people sign up and no code deletes one. Whether a deletion that
     is there removes everything is not seen. This is no legal advice.
   - May I keep my code closed? Packages whose licence may forbid it, from what Trivy reads in the lockfiles of npm and
     Composer. Other lockfiles are named as not read. This is no legal advice.
   - Can a stranger say that somebody paid? Stripe's messages whose signature nobody checks. The check
     counts when it is in the file that takes the message, or in one that file names or is named by.
   - Are the settings of my server safe? Docker, Kubernetes and Terraform files, with Trivy.
   - Can a stranger misuse my GitHub workflows? With [zizmor](https://docs.zizmor.sh), when it is installed.
   - Does my Python code do something risky? With [bandit](https://bandit.readthedocs.io), when it is installed.
   - Do my tests check anything? Tests that compare nothing, are switched off, or compare true with true. Python and
     Ruby by our own reading (in Ruby not the ones that compare nothing), JavaScript and TypeScript with
     [oxlint](https://oxc.rs), when it is installed. Tests that drive a browser are left out. No test is run.
   - Is what my app stands on getting too old? A runtime, database, image or framework whose support ended or ends within
     180 days, with the dates of [endoflife.date](https://endoflife.date); two files that name two versions of the same thing;
     a deploy file that names no version. Read from Dockerfiles, compose and Kamal files, workflows, `mise.toml`,
     `.tool-versions`, files such as `.nvmrc`, and lockfiles. Known: Node.js, Python, Ruby, Go, PHP, Java (Temurin), PostgreSQL, MySQL,
     MariaDB, MongoDB, Redis, Valkey, nginx, Ubuntu, Debian, Alpine, Next.js, Nuxt, Angular, Django, Rails and Laravel. A package that is
     only behind its newest version is not told.
   - Did I install malware? The names and versions in your npm and Python lockfiles, compared on your machine with
     [OpenSSF's list of malicious packages](https://github.com/ossf/malicious-packages). A package from git, from a
     folder or from a registry of your own is not compared. A package that was taken out of the lockfile before the
     audit is not seen.
   - Are these packages real? Only when you set `ask_public_registries` to true.
5. **Has your Hermes model read the code** against [a short security checklist](checklist.md):
   missing authorization, untrusted input reaching a query, command, path or page, secret
   handling, CI that runs untrusted code. What only you can know comes as a question, such as
   "Should anyone be able to see orders without signing in?" or "Should customers be able to set the price they pay?" Each
   finding must copy the line that shows it. Code looks for that line in the file, drops the finding when it is not there, and
   throws the copy away. The model has no tools. It can order the
   scanners' findings, explain one that has no explanation yet, and add its own, marked as its own. It cannot
   remove one, or change its title.

   When the model stops part of the way, what it had read stays in the result, which says that only a part was read, and
   no earlier finding of the model is taken to be gone. When your model was busy, too slow or not reached, the tick reads
   that repository again later: up to three times, at least half an hour apart, and only when Kata asks for nothing else.
   This is for a connected computer with the scheduled tick.

   A key that only a guess found (a name such as `api_key` beside a value) in a test or example file is most likely a
   sample: it is marked low, with the words to check that it was never a real key. A key in a maker's own form, such as
   one of AWS, Stripe or GitHub, stays high wherever it stands.
6. **Writes** `findings.json` (format `findings/1`) and `report.html` to
   `<hermes home>/plugin-data/tokdio/audits/`.

## Install

The scanners are open tools made by others. Install the ones that are needed, and any of the rest:

| Tool | Looks for | |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) 8.19 or newer | Keys and passwords, in the files and in the git history | Needed |
| [Trivy](https://trivy.dev) | Packages with known holes; unsafe Docker, Kubernetes and Terraform settings | Needed |
| [zizmor](https://docs.zizmor.sh) | GitHub workflows a stranger can misuse | Optional |
| [bandit](https://bandit.readthedocs.io) | Risky Python code | Optional |
| [oxlint](https://oxc.rs) | JavaScript and TypeScript tests that check nothing | Optional |
| [jscpd](https://jscpd.dev) | The same code copied in many places, 60 lines or more | Optional |
| `git` | Gets a copy of your code | Needed |
| [bubblewrap](https://github.com/containers/bubblewrap) | Cuts the scanners off from the network, on Linux | Recommended |

Without an optional tool the report says that its check did not run. Tried with gitleaks 8.30.1,
Trivy 0.77.0, zizmor 1.33.1, bandit 1.9.4, oxlint 1.99.0 and jscpd 5.4.4. There is no version for Windows.

**On a Mac, or on Linux with [Homebrew](https://brew.sh)**

```sh
brew install git gitleaks trivy
brew install zizmor bandit oxlint jscpd   # optional
```

**On Ubuntu or Debian without Homebrew**

```sh
sudo apt-get install -y git bubblewrap wget gnupg pipx

# Trivy, from its makers' own package source
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy

# gitleaks, from its release: Ubuntu 24.04's own package is too old. On an ARM computer write arm64 for x64.
cd "$(mktemp -d)"
wget https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
wget https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt
sha256sum --check --ignore-missing gitleaks_8.30.1_checksums.txt   # must say OK
tar -xzf gitleaks_8.30.1_linux_*.tar.gz gitleaks && sudo install gitleaks /usr/local/bin/

pipx install zizmor && pipx install bandit   # optional
pipx ensurepath                              # then open a new terminal, or Kata cannot find those two
sudo npm install -g jscpd oxlint             # optional, needs Node.js; no sudo if you use nvm or mise
```

Without `bubblewrap` the scanners run with the network open, and the report says so. Ubuntu 24.04
stops it from working unless you allow it.

**The plugin**

It needs Hermes 1.1 or newer. `hermes --version` says which one you have, and `hermes update` gets the newest.

```sh
hermes plugins install tokdio/hermes-plugin --force --enable
```

Without Hermes, see [below](#without-hermes).

Hermes scans a plugin before it installs one from an address. For this one it says `BLOCKED` and asks
"Install anyway?". It names four files:

- `process.py` starts git and the scanners.
- `named_settings.py` searches your code for `process.env`. It does not read your settings.
- `GUIDE.md` and `README.md` hold install commands for you to type, some with `sudo`. The plugin runs none of them.

Read them, then decide. `--enable` switches the plugin on, and `--force` also replaces an older one. Hermes may
then list the settings and ask to edit them: press Enter.

## Use

```sh
hermes tokdio audit ~/code/my-app              # with your model
hermes tokdio audit ~/code/my-app --no-model   # scanners only
```

Or ask in a chat: "audit ~/code/my-app".

### Without Hermes

The same audit runs from a terminal, or from a coding agent such as Claude Code. It needs Python
3.11 or newer and the scanners above, and uses scanners only:

```sh
git clone --branch v0.10.0 --depth 1 https://github.com/tokdio/hermes-plugin ~/.tokdio/plugin
python3 -I ~/.tokdio/plugin audit ~/code/my-app
```

The first audit downloads Trivy's vulnerability database, about 2 GB on disk, and needs a few minutes.
It also downloads the list of known malware, about 270 MB, and again
in a later audit when its copy is older than a day. Let the first audit finish before you start a second one.

The report goes to `~/.tokdio/audits/`. No setting and no token is read, and Kata is not contacted.
`-I` keeps Python from loading a file of the audited app as a part of itself; without it the audit
does not start. An audit that could not finish says so and ends with exit code 1. What a coding
agent reads, of the report or of your code, its own provider sees: tell it not to open a file in which
a key was found.

To have a coding agent do all of it, copy the text in the [README](README.md#let-your-coding-agent-do-it).

### By name

To audit by name, set `repositories` with `hermes plugins config tokdio`:

```json
[{"name": "me/my-app", "clone": "git@example.com:me/my-app.git"}]
```

git runs without your user settings, so use an SSH address for a private repository.

## Advice before a merge

When a fix waits in Kata, the tick also advises whether to merge its pull request. It compares
the code before and after, scans both, and gives the model the change, a few files of the
repository and what the pull request says about itself. For an npm package it downloads the
published source of up to three packages that ask for the changed one from `registry.npmjs.org`,
so their names and versions are seen there. That source is read, never installed or run. Kata
gets the advice, not the code. Code can only make the model's advice stricter.

List a repository for this by its address on the server, not by a folder on your disk: a folder
left on a branch would hide what that branch changed before.

## What is read and what leaves your machine

- **registry.npmjs.org, api.npmjs.org, rubygems.org and pypi.org**, only with
  `ask_public_registries`: the names of the packages your lists ask for, private ones too. Lists that
  use another registry are left out.
- **endoflife.date**: one request for its whole list of products and dates, when a file names a version. The list is searched on
  your machine, so nobody there learns what your app uses. Without an answer the report says "not run".
- **registry.npmjs.org**, for advice before a merge: the names and versions of up to three
  packages that ask for the changed one, private ones too.
- **Read:** the files of the folder or commit you name, including files git ignores in a folder
  audit. Nothing else of yours.
- **Trivy** downloads its vulnerability database from its official registry before each scan.
  No code is involved in that step, and the scan itself is offline.
- **The list of known malware** is downloaded whole from `storage.googleapis.com`, where
  [OSV](https://google.github.io/osv.dev/data/) puts it, at most once a day. Only names and versions are kept, and
  they are searched on your machine.
- **Your model provider** gets, unless you use `--no-model`: the scanners' findings, the file
  list, and the files the model asks for (at most 40 kB each, 400 kB in all, six calls). Lines
  where gitleaks found a secret are blanked, and `.env*`, `*.pem`, `*.key` and `id_*` files are
  never sent. A secret that neither gitleaks nor Hermes's redaction recognises can be sent with
  the file it is in.
- **git** contacts the address of a repository you listed.
- **Kata**, when you run `hermes tokdio connect` or set both its address and token: at connect it
  sends the name of this computer and the long secret of the connection, and receives the token once
  approved. After that it sends the findings file of a listed repository or of one in your connected
  accounts, which holds no source code and no secret, the advice a model wrote, and one fixed word
  when an audit it asked for failed. `hermes tokdio doctor`, and so connect, also sends the names of the
  repositories Kata listed that it tried to read, each with yes or no, and no error text or folder of yours. HTTPS only, except `localhost`. Without an address and token
  the plugin talks to no server of ours or anyone's besides the ones above.
- A found secret's value is never written, shown, logged or sent.
- No telemetry.

For a customer's message your model provider gets the message without email addresses, numbers of seven digits or
more, keys that gitleaks knows and what a web address says about one customer, the file list, and the files the model asks for, at most four calls, with the same
blanking. Kata gets the brief, never the message. A name, or a password no pattern knows, can still be in either:
read the message before you give it, and the brief before you approve it.

For advice your model provider also gets the change, a file list, small files that name the package,
the workflows, and the pull request's own text, with the same blanking.

## Optional: a Kata server

### Connect this Hermes

**Before you connect**, this computer must be able to clone your repositories with git, over SSH or
with [gh](https://cli.github.com). Test it with one of them in place of `OWNER/REPO`:

```sh
git ls-remote git@github.com:OWNER/REPO.git HEAD       # with an SSH key
git ls-remote https://github.com/OWNER/REPO.git HEAD   # with gh, after gh auth login and gh auth setup-git
```

It prints a line that ends in `HEAD`, without asking for a password or a passphrase. Else add an SSH key
at https://github.com/settings/keys, or run `gh auth login` and `gh auth setup-git`.

Run this in Hermes on the computer that will audit:

```sh
hermes tokdio connect                # names it "hermes", and uses https://kata.tokdio.com
hermes tokdio connect --name laptop  # another name; --kata http://127.0.0.1:8080 for a local Kata
```

It asks Kata for a connection and prints a link and a short code, such as `BCDF-GHJK`. Open the link and
press Connect. The page fills the code in when your browser is on the same network as that computer;
otherwise type the code there. Only go on with a code you see on your own computer right now, never with
a code or link that somebody sent you: whoever has this Hermes sees the names of your repositories and
can change what Kata says about them.

Hermes fetches its own token once it is approved and never shows it. It keeps the token where Hermes
keeps secrets. When Hermes does not let a plugin write there, it writes
`<hermes home>/plugin-data/tokdio/kata-token`, which only you can read (0600). `TOKDIO_KATA_TOKEN`
still wins when it is set. It saves Kata's address as `kata_url`; without `--kata` it uses the
address already set, or `https://kata.tokdio.com`. Only https is allowed, except on this computer.

It first makes one call, so Kata's page shows Connected with the time it called. Then it does the rest
and says what it did, asking only where it says so below:

1. It adds the GitHub accounts connected in Kata to `connected_accounts`, beside the ones already there,
   and prints the command that changes them. Kata may then have any repository of theirs audited that
   this computer can read. A name that is not a GitHub login is dropped, and names Kata sends later change
   nothing. Only when Kata suggests none does it ask you to type them.
2. It adds the job that calls Kata every two minutes and installs missing scanners with `brew`, each
   only when missing.
3. If Hermes's gateway is stopped it asks before starting it: the gateway is Hermes's own service and
   also runs your other scheduled jobs and chat connections.
4. It tries to read each repository connected in Kata, names those this computer cannot read, and
   tells Kata which it can and cannot read.
5. It asks your model one small test question, which holds nothing of your code.
6. It offers the optional scanners that are missing, with one question. No is fine.

Then it runs the same seven checks as `hermes tokdio doctor` (below), each one plain line. It ends with an
error while anything is still missing, so connect does not report success while nothing will call Kata.

Any member of the organization can disconnect a Hermes on the Hermes page in Settings. Its next call is
refused, and what it had taken goes back to waiting. The name of a disconnected Hermes can be used
again. An older plugin with a token from `kata agent add` keeps working.

### Check and repair: `hermes tokdio doctor`

Run this to see why a connected Hermes is not doing Kata's work, or after moving your scanners:

```sh
hermes tokdio doctor
```

It checks seven things, one plain line each, and exits 0 only when all seven pass:

1. **Kata is reached with the kept token.** One authenticated call that takes no work and copies no
   key or login. If the token is refused or missing it says to run `hermes tokdio connect`.
2. **The job exists.** Hermes has the job that runs `tokdio-tick.sh` every two minutes. If it is
   missing, one yes adds it with `hermes cron create` (the same as `hermes tokdio schedule`).
3. **The gateway runs.** Hermes's gateway is running so the job fires. If it is stopped, one yes
   installs and starts it with `hermes gateway install --start-now` (then `hermes gateway start` if it
   is still stopped).
4. **`connected_accounts` holds the accounts.** At least one valid GitHub account is set. If not, one
   yes asks the same account question as connect.
5. **The repositories can be read.** Each repository Kata names is reached with this computer's own
   sign-in, without fetching its code. Kata is told which can and cannot be read. This is not repaired
   for you: the lines give the test and the ways to sign in.
6. **The model answers.** Hermes has a model configured, and it answers one small test question, asked
   the way an audit asks. When it does not, the line says whether the model is busy, the sign-in was
   refused or no answer came in time. With no second model set, it names `hermes fallback add`. This is
   not repaired for you, and no key or login is read or copied.
7. **The scanners are installed.** `git`, `gitleaks` and `trivy` are found. Missing required scanners
   are installed with one yes through `brew install` when Homebrew is present; otherwise the line
   gives the exact install commands. For the optional scanners that are missing it says what each adds
   and asks one question, or gives the install commands without Homebrew. No is fine.

### A round with Kata

With `kata_url`, `kata_token` and, for a private certificate authority, `ca_file` set (by
`hermes tokdio connect` or by hand), `hermes tokdio tick` does one round: prints the server's
notices and runs one audit it asks for, or else gives the advice it asks for, with your model. An
audit of a named commit, to prove a fix, uses no model. A look at a repository, asked for with a
button in Kata, uses your model. Run it from a scheduled Hermes job without a model, which this
command sets up once:

```sh
hermes tokdio schedule                      # a round every 2 minutes; notices stay on this computer
hermes tokdio schedule --deliver telegram   # or where Hermes should bring them
```

It writes `scripts/tokdio-tick.sh` in Hermes's own folder and adds one job to `hermes cron list`. A job that runs that script
already stays as it is. The script remembers where your scanners are now: when you move them, remove the job and set it up again.
The tick prints nothing when there is nothing to do.

It reads only repositories on your list, until you set `connected_accounts`:

```json
["me"]
```

Then your server may also name any repository of these GitHub accounts. Hermes builds the address
itself, always on `github.com`, and clones a private one with the sign-in your own git has for
github.com (its `credential.helper`), or with your SSH key where that gives nothing. What you
accept with this: whoever controls that server can have any repository of these accounts that you
can read audited, and get its findings. Not its code, and no found secret.

## Optional: a customer's message

With a Kata server set, give Hermes what a customer wrote about a fault:

```sh
pbpaste | hermes tokdio report me/my-app     # or without pbpaste: paste it, then press Control-D
```

Your model reads it beside the code of that listed repository. Either it writes a short brief, which then waits
in Kata for you to correct and approve, or the message says too little and you get a question to send back; then
Kata gets nothing. Kata writes to no customer, and neither does the plugin. The agent in your chat has no
such tool, because a stranger wrote the message. Kata makes an issue from it only for a private repository.

## Optional: who merges, chosen in Kata

With `policy_repository` set, the tick also reads `autonomy.toml` (the factory's policy) from
your Forgejo and sends Kata the level of each `github:` repository named there, and the default.
No other repository's name leaves your machine. A level a person asks for in Kata force-pushes a
branch to `policy_copy` and opens or updates a pull request there that changes only `ceiling` and
`start` of that repository and keeps every comment. You merge it on Forgejo, or nothing changes.
L3 is refused for GitHub.

Set `forgejo_url`, `policy_repository`, `policy_copy` and the token of a user that may only read
the policy repository and write to its own copy. Make the copy once, by hand.

## What it does not check

- Risky patterns in code (SAST) in any language but Python. There, flaws come from the model's
  reading alone and need a person to confirm them.
- Every rule of the scanners. For server settings, workflows and Python only a chosen few are told,
  where a person should act.
- Helm charts, CloudFormation and Docker Compose files, and which user a container's base image sets.
- In workflows: `pull_request_target` as such, and actions that are not pinned to a commit.
- In Python: database queries built from text, and passwords written into the code beyond what gitleaks finds.
- In the git history: a password without a known form, unless it stood in an `.env` file, and
  a key in a test. A shallow clone is reported as not searched.
- Your provider's web console and the live database: whether a migration was applied is not seen.
- Checks that run at a service other than GitHub or Forgejo Actions are named, not judged.
- A file over 1 MB, in the checks of point 4. The report names it.
- Packages in a list without exact versions, such as `package.json` without its lockfile or `flask>=2` in
  `requirements.txt`, and lists Trivy cannot read, such as `build.gradle`, `.csproj` or `setup.py`. The report names them.
- Payment services other than Stripe by the checks of point 4, and alerts or backups set up outside the repository.
- Every fault with payments. The model misses some, and may not ask twice. No question does not mean that your payments are safe.
- What a Google key may open. Only Google's console says that.
- Whether a Stripe check runs for a handler that neither names its file nor is named by it (a
  middleware, a file of the same Go or Java package). The step then says that it could not tell.
- Which table holds rows that belong to somebody. Everybody who signs in reading a whole table is
  asked about only when a column names an owner or a person (`user_id`, `created_by`, `email`, a
  reference to `auth.users` and the like). Other tables of this kind are not told.
- Whether something is meant to be public. A storage bucket, a table or a rule that anybody can
  read is told as a question, also for product pictures or a menu. Leave it with that reason.
- gitleaks skips some paths by its default rules (lockfiles and vendored code among them).
- Two files whose names differ only in capital letters, on a Mac: the audit stops and says so.
- In the git history: a file that git takes for binary.
- The scanners are not in a container. A flaw in a scanner's parser could read your files, so
  audit code you have some reason to trust.
- A report with no findings does not mean the code is safe.
