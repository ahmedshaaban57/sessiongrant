# 5. Everything done on GitHub, step by step

> **Note:** PR and commit numbers here belong to the original development repository, which is private. You will not find them
> in the public copy.

This chapter is for anyone who opens the project's GitHub page, sees words like Releases, Draft, Pre-release and Merged, and
red and green marks, and does not know what they are or who made them.

Part one explains the words from zero. Part two walks through every step in order: **what** we did, **how**, **why**, and
**where to see it**. Part three answers quick questions. Times are Cairo time, taken from GitHub's own records.

## Part one: the words from zero

### Git and GitHub are not the same thing

**Git** is a program on your computer that keeps the history of files, like save points in a game. **GitHub** is a website
that hosts that history and adds reviews, automatic tests and a download page. Git works without GitHub, and for its first two
days this project used only Git.

### Where code and history live

**Repository (repo).** The project's folder with its whole history. Ours is called `pacp`.

**Private and public.** A private repo is visible only to its owner and people they allow. A public one shows the code **and
its full history** to everyone, including things deleted later. That is why it needs a check before going public.

**Commit.** One save: what changed, who, when, and a short message. Each has a long number; we write the first 7 characters,
such as `87d9abb`.

**Hash.** That number is calculated from the commit's content. Change one letter and the number changes. It is a fingerprint,
not a counter.

**Diff.** The difference between two versions. Green (+) was added, red (-) removed. `+350 -7` means 350 lines added, 7 removed.

**Push, pull, clone.** Push uploads your saves. Pull downloads new ones. Clone downloads the whole repo the first time.

### Branches and merging

**Branch.** A side copy where you work without touching the main version. If it goes badly, throw it away.

**Master.** The name of our main branch. Other projects call it `main`; it is the same thing.

**Merge.** Bringing one branch's work into another.

**Merge commit.** A special commit with **two parents**: the main version before, and the branch that came in. It keeps the
history of who came in when.

**Conflict.** When two branches change the same line, Git cannot choose, so it stops and asks a person.

### Pull requests

**Pull request (PR).** A page that says: "I have work on this branch and want it in the main branch. Please look first." It
shows a description, the commits, the diff, comments and test results. A PR is the **request**; the merge is the **approval
and the act**.

**Why not put work in directly?** So there is a place to review first, and a page to read months later that says why.

| State | Meaning |
|---|---|
| **Open** (green) | Waiting |
| **Merged** (purple) | It is in |
| **Closed** (red) | Closed without going in |
| **Draft** (grey) | Still being written |

A **draft PR** and a **draft release** share a word but are different things. Releases come below.

**Base and head.** The head is the branch with the work; the base is the branch it will enter.

### Stacked PRs

For big work you can open one huge PR (nobody can review it), or wait for each small PR to be merged before starting the next
(slow), or build each small PR **on top of** the previous one without waiting. The last is a stack, like floors of a building:
the second floor's base is the first floor, not the ground.

```mermaid
flowchart BT
  M[master] --> A["#3 rename"] --> B["#4 tables"] --> C["#5 OIDC logic"] --> D["#6 web pages"]
```

Merging must go from the bottom up. After a floor is merged, the next PR is told that its base is now master. That is called
**retargeting**.

### Actions and CI

**CI**, continuous integration, means tests run **by themselves** on every change, on a clean machine that isn't yours. It
catches "but it works on my computer". **GitHub Actions** is GitHub's service for it, driven by a **workflow** file; ours is
`.github/workflows/ci.yml`.

A **run** is one execution of the workflow. A **job** is one part of it, on its own machine. A **step** is one command in a
job. A **runner** is the temporary machine GitHub lends you.

| Mark | Meaning |
|---|---|
| ✅ green | Everything passed |
| ❌ red | Something failed, **or the test never started** |
| 🟡 yellow | Running |
| ⚪ grey | Cancelled |

The second meaning of red matters here; see step 10.

**Minutes.** A private repo gets some free minutes a month, and a macOS minute counts as ten. Public repos use standard
runners for free.

### Tags and releases

**Tag.** A fixed name stuck on one commit. Instead of `631a59d` we say `v0.3.0-rc1`. A branch moves with every new commit; a
tag stays, like a bookmark.

**Release.** A download page built on a tag: a title, notes and ready-to-run files. This is the page called **Releases**.

In one sentence: **a tag says "this point in history has this name"; a release says "and people can download it here".**

**Assets.** The files attached to a release. We have one, `pacp-windows-amd64.zip`, the ready program for Windows.

**Two files we never uploaded:** `Source code (zip)` and `Source code (tar.gz)`. GitHub makes them for every release. They
hold the **code**, not the ready program.

**Draft release.** A saved release page that is **not published**. Only people who can edit the repo see it, like an email in
your drafts with its attachment, sent to no one.

**Pre-release.** A **published** page marked "not final". GitHub does not give it the **Latest** label. Like a dress rehearsal
with an audience.

| | Published? | Who sees it | Meaning |
|---|---|---|---|
| **Draft** | No | People who can edit the repo | Still preparing |
| **Pre-release** | Yes | Everyone who can see the repo | Try it, not final |
| **Normal release** | Yes | Everyone who can see the repo | Final, can be Latest |

While the repo is private, "published" means published to people with access, not to the world.

### Reading `v0.3.0-rc1`

`v` is version. `0` (major) means still in development. `3` (minor) is the set of features. `0` (patch) counts small fixes.
`rc1` is release candidate 1. If rc1 is good, it becomes `v0.3.0`. If not, we fix it and make `v0.3.0-rc2`.

### SHA-256

A file's fingerprint: 64 characters for a file of any size. One changed byte changes all of it. Comparing the uploaded file's
fingerprint with the original's shows that it arrived intact.

## Part two: what we did, in order

An honest note first: Claude worked on GitHub **through the owner's account**. PRs and merges therefore carry the account's
name even when Claude did them. Most commits themselves are signed `Claude`.

### Step 1: Git only, on one machine (12 and 13 December)

- **What:** the first 10 commits, `87d9abb` to `f58f80b`.
- **How:** `git commit` after each working stage.
- **Why:** to be able to go back, and to give each decision a date.
- **Where:** repo page, **Commits** above the file list, last page.

### Step 2: creating the GitHub repo (14 December, 9:02 pm)

- **What:** a new **private** repo called `pacp`.
- **How:** created on GitHub, then the existing history was uploaded with `git push`. That is why some commits are older than
  the repo.
- **Why:** the code had been moving around as zip files, and nobody can tell which zip is the right one. Now there was **one
  source**. Private, because it was unfinished and unreviewed.

### Step 3: the `v0.2-laptop` branch

- **What:** new work (HTTPS, `pacp up`, ready binaries) went on its own branch.
- **How:** commits `44477bc`, `c27f040` and `72297f5` there, not on master.
- **Why:** its first commit, `ca14bec`, says "NOT BUILT OR TESTED" in its message. Unfinished work saved so it isn't lost
  belongs on a branch.

### Step 4: first PR and first CI (PR #1, 15 December)

- **What:** branch `ci-docker-systemd`: automatic tests, Docker and systemd. 704 new lines in 16 files.
- **How:** its base was `v0.2-laptop`, not master, so this was already a stacked PR.
- **Why:** from here every change is tried on Linux, Windows and macOS without anyone remembering to.

| Job | What it does |
|---|---|
| `test` | Formatting, tests and two demos on Linux |
| `test-os` | The tests on real Windows and macOS machines |
| `live-wg` | Real blocking with WireGuard and nftables |
| `release` | Builds the ready files for every system |
| `docker` | Runs both containers together |
| `systemd` | Tries both services on a real systemd |
| `live-oidc` | Sign-in with a real Dex (added in PR #7) |

- **Result:** a fully green run on the branch before the PR was opened. After opening it, GitHub cancelled the macOS machine
  before it started, so the run shows red although no test failed.
- **A small choice:** tests run on PRs and master, not on every branch push. Otherwise the same work is tested twice.
- **Where:** the **Actions** tab.

### Step 5: bringing it into master (PR #2, 16 December)

- **What:** merged `v0.2-laptop` into `master`, 7 commits. **How:** a merge commit, `2ea58ae`.
- **Why:** it had been tested. The macOS check was cancelled here too, and the owner approved the merge knowing that.

### Step 6: six PRs in one day (#3 to #8)

- **What:** the module rename (#3), sign-in in four parts (#4 to #7), and the confirmation fix (#8).
- **How:** #4 to #7 stacked on #3. #8 also sits on #3, but **to the side**, because it is another subject.
- **Why four parts?** Together they are over 2,200 lines. Tables, then logic, then pages, then the real trial can each be
  understood alone.

```mermaid
flowchart BT
  M[master] --> P3["#3"]
  P3 --> P4["#4"] --> P5["#5"] --> P6["#6"] --> P7["#7"]
  P3 --> P8["#8"]
  P7 --> P9["#9"]
  P8 --> P9
```

### Step 7: a PR that joins two paths (PR #9, 20 December)

- **What:** #9 joined #8 and #7 in a branch called `overnight-base`. **How:** one merge commit, no manual edits, no conflict.
- **Why:** the night's work needed both.

### Step 8: the night's tower of PRs (#10 to #29, 20 and 21 December)

- **What:** 20 PRs, one subject each. **How:** each branch starts from the one below, and says "Stacked on" in its description.
- **Why not merge along the way?** The agreement was no merge without the owner's word. A stack let work go on without breaking it.

| PRs | Subject |
|---|---|
| #10 | Cleanup: 6,287 lines removed, 315 added |
| #11 | Study of 12 competitors |
| #12 to #16 | Five security improvements |
| #17 | The hard tests |
| #18 to #24 | Bug fixes, one fix per PR |
| #25 | Hard tests run again |
| #26 | Simple interface |
| #27 | One-click start on Windows |
| #28 | README and release candidate |
| #29 | More independent judges for the tests |

One PR per fix means you can point at a bug and say "this is it, and these lines fixed it", and undo one fix alone.

### Step 9: CI catches something (PR #23)

- **What happened:** its first run was red at `gofmt`: code formatting, not logic. A second commit fixed it and the next run
  was green.
- **Why tell it:** that is exactly what CI is for.

### Step 10: GitHub's tests stop (from PR #25, 21 December)

- **What happened:** every job turned red within seconds, with no step executed.
- **The message:** `The job was not started because recent account payments have failed or your spending limit needs to be
  increased`.
- **Meaning:** GitHub would not lend a machine. The test **never started**, so the result says nothing about the code.
- **Likely cause:** the month's free minutes ran out, as macOS counts ten times. That is a **guess we did not confirm**.
- **Decision:** the owner chose to go on without GitHub's tests; Claude ran the same suites on a cloud Linux machine.
- **Price:** no automatic Windows or macOS test for changes from #25 on, partly covered by a trial on a Windows laptop.

To tell the two reds apart, open the run. Steps with a ❌ on one of them is a real failure. No steps and a payments message
means it never started.

### Step 11: 27 PRs merged in 3 minutes (21 December, 10:50 to 10:53 pm)

- **What:** #3 to #29 went into master after the owner's word.
- **Order:** #3, #8, #4, #5, #6, #7, then #9 upwards. #8 went early because #9 needs both it and #7.

For each PR: set its base to `master`, wait a few seconds while GitHub checks for conflicts, merge with a **merge commit**,
move up.

- **Why not squash?** Squash presses a PR's commits into one new commit with a new number. It looks tidier, but in a stack the
  PR above still carries the old commits, so Git sees different work and may report conflicts.
- **How we checked:** before merging, that each PR really was inside the branch above it. After, all tests again on master:
  349 hard checks, 347 passed, 0 failed, 2 skipped.
- **Why so many "cancelled" runs then?** Each merge starts a run on master, and our workflow tells a new run to cancel the old
  one (`cancel-in-progress`). The last one stopped on the minutes problem.

### Step 12: one command for merging (PR #30)

- **What:** a small script, `merge-stack.sh`, did those steps (deleted later, when the stack was finished). `merge-stack.sh 32 33` merges; adding `--dry-run` first only
  shows the plan.
- **Why:** by hand it is dull and easy to get wrong. It stops at the first problem.
- **Tried how?** PR #30 was merged with the script it contains.

### Step 13: the tag and the release (21 December, 11:15 pm)

- **What:** `v0.3.0-rc1`, with a tag of the same name on commit `631a59d`.
- **Who:** the owner, by hand on the website. Claude tried and GitHub answered **403**: "I know you, but you may not". Its
  permission covered code and PRs, not tags and releases.
- **Why a pre-release?** Automatic Windows and macOS tests were stopped, there was no outside review, and no license yet.
  "Candidate" is the honest word.

| Field on the New release page | Meaning | Ours |
|---|---|---|
| **Choose a tag** | The tag's name; created on publishing if new | `v0.3.0-rc1` |
| **Target** | Which branch's latest commit gets the tag | `master` |
| **Release title** | The title people see | `v0.3.0-rc1` |
| **Describe this release** | Notes | Empty |
| **Attach binaries** | Where files are dropped | The zip |
| **Set as a pre-release** | "Not final" | Ticked |
| **Save draft** | Save without publishing | |
| **Publish release** | Publish | |

- **Where:** repo page, right-hand side, **Releases**.

### Step 14: two copies

- **What happened:** two entries with the same name: a **published** pre-release without the zip, and a **draft** with it.
- **In practice:** a visitor would find a version with no program, while the program sat in a draft nobody could see.
- **Why?** **We did not establish the cause.** GitHub allows drafts with a repeated name, so it is not a malfunction.
- **How we found out:** by asking GitHub's API for all releases, their draft and pre-release flags, and their files.

Two fixes were possible: publish the draft and delete the other, or upload the file to the published one and delete the draft.
Both are right; the second was done.

### Step 15: uploading the file (21 December, 11:45 pm)

1. Open the published release and press the pencil (**Edit**).
2. Drop the zip on **Attach binaries**.
3. The first try said **"This file is empty"**: the file on the computer had zero size, probably an unfinished download.
4. Download it again and check its size (5.05 MB) before uploading.
5. Upload again and wait for it to finish.
6. Press **Update release**. Without this the change is not saved.

The size appears as 5.05 or 5.3 MB. It is the same 5,298,001 bytes, divided by 1024 × 1024 or by a million.

### Step 16: checking the file

- **What:** compared the uploaded file's SHA-256 with the original's. **Result:** identical,
  `946e2f575d895d1c769db56593c03ba45b8693e7534028664db3a922d5c58aca`.
- **Why:** after an empty file, "it looks uploaded" is not enough.
- **Try it on Windows:** in PowerShell, in your downloads folder, `Get-FileHash pacp-windows-amd64.zip`.

A detail someone may notice: the zip was built from commit `f53fc32`, before the merge, while the tag is on `631a59d`. We
checked the difference: tests, documents and the merge script only, and no line of the program's code.

### Step 17: deleting the draft

- **What:** the owner deleted it, and we confirmed that one release with its file, and the tag, remained.
- **Why:** two entries with one name confuse whoever edits next.
- **Was it risky?** No. The draft was unpublished and the file was already on the other. Deleting a release does not delete
  its tag.

### Step 18: correcting a wrong sentence (PR #31)

- **What:** the README said Linux and macOS files were on the release. They were not. A 5-line PR fixed it.
- **Why a PR for 5 lines?** One rule for everything, so you can always see what changed and why.
- **Note:** it went in **after** the tag. The tag stays where it was, as tags should.

### Step 19: GitHub's tests become manual (22 December)

- **What:** `ci.yml` now runs only when someone presses a button, not on every PR.
- **How:** the word `on:` near the top says when to run. It listed `push`, `pull_request` and `workflow_dispatch`. Only the last
  one is left, and it means "by hand".
- **Why:** the owner does not want to use GitHub's tests. Left on, every PR would carry a red mark unrelated to its code.
- **Why not delete the file?** Two lines bring it back, and it can still be run once before an important version: **Actions**,
  **CI**, **Run workflow**.

### Step 20: the PR for this explanation

The files you are reading came in the same way: a branch called `docs-explained`, then a PR.

### Step 21: a new tower of PRs (from #32, 22 December)

As in step 8, each PR has one subject and sits on the one before. From the bottom up:

| PR | Branch | Subject |
|---|---|---|
| #32 | `new-console` | The new interface and the name |
| #34 | `manage-directory` | The Setup page |
| #33 | `docs-explained` | This explanation |
| #35 | `device-config` | A WireGuard file for each device |
| #36 | `backup-restore` | Backup and restore |
| #37 | `signing-key-file` | The signing key in its own file |
| #38 | `docs-improvements` | This explanation, updated for the three above it |

**Why is #34 below #33?** A PR's number says which was **opened** first, not which is underneath. This explanation was opened
first and then moved on top of the Setup page so it could describe it. The **base** decides the order.

### Step 22: merging the second tower (22 December, 9:07 pm)

- **What:** all seven went into master in this order: #32, #34, #33, #35, #36, #37, #38.
- **How:** from the bottom up, as in step 11. Point the PR's base at master, merge it, then move to the one above.
- **Why the wait?** The work was ready that morning, but merging into master is the owner's decision. It happened once they
  agreed.
- **Checked how?** We compared the files in master after the merge with those on the tower's last branch, using `git diff`.
  There was no difference, so the code in master is the code that was tested.

### Step 23: choosing the license: MIT

- **What:** the owner chose the **MIT** license.
- **Meaning:** anyone may use, change and even sell the code, on one condition: they keep the license text and the name in it.
  There is no warranty, so the author is not liable if something goes wrong.
- **How is it applied?** A file called `LICENSE` in the project's top folder. GitHub reads it and shows the license's name on
  the repo page.
- **Why MIT?** It is short, widely known, and fits the libraries we use, which are all MIT, BSD or Apache-2.0.
- **The alternative:** Apache-2.0 is similar and adds a clause about patents, but is longer.

### Step 24: making a clean copy

- **The problem:** Git keeps **everything** that ever entered the project. Delete a file today and anyone can still open an old
  commit and see it. Every commit also carries its author's email. Making this repo public would publish all of that history.
- **The decision:** a **new** repo holding only the final code, with a history that starts fresh. The old repo stays private
  with its full history.
- **First alternative:** publish the repo as it is. Easier, but the email and old files would be visible.
- **Second alternative:** rewrite the history in the same repo. That changes every commit's number, is hard to undo, and
  GitHub may still hold old copies.
- **Left out of the public copy:** REA's raw results (they contain parts of other people's programs), the competitor study, and
  old reports and plans. They are working notes, and the program does not need them.
- **What we give up:** visitors to the public copy cannot see the old PRs and commits. That is why the story is written here.

How it was made, in order:

1. A script copies only the allowed files into a new folder.
2. The same script searches the copy for personal emails, private links, paths from a personal computer and broken links, and
   stops if it finds any. It found none.
3. The **module path** was changed. This is the address Go knows a project by, and it has to match the new repo's address. The
   command itself is still `pacp`.
4. The tests ran **on the copy itself**: Go tests, `make demo` (31 of 31), `make live` (28 of 28), `make live-wg` (63 of 63),
   the interface in Chrome (51 of 51) and the attack tests. All passed.
5. The copy went to a new repo as a single commit, **private** at first so it could be reviewed.
6. A fresh clone from GitHub was compared with what had been tested. They were identical.

- **Not repeated on the copy:** the chaos, enforcement, load and OIDC suites. They passed on the original, and the code differs
  only in the module path.
- **Did anything go wrong?** One attack test failed at first because it was given the wrong location for the `nebula-cert`
  program. With the right location it passed, so the mistake was in how it was run, not in the code.

### Step 25: merging the fix with squash (PR #42, 23 December)

- **What:** the fix in step 38 of [the story](04-the-story.md) went into PR #42 and was merged once the owner agreed.
- **What is new?** This time we used **Squash and merge**: the PR's commits were pressed into one commit on master.
- **Why squash here and not in the tower?** This was a single PR with nothing built on top, so squashing breaks nothing and the
  history gets one clear line.

### Step 26: an email got into the clean copy, so it was made again

- **What happened:** the same fix was merged into the clean copy on GitHub. That merge recorded the **account owner's email**, which
  is exactly what the clean copy exists to prevent.
- **Why?** Every commit carries an email. When a merge is done with your account, GitHub uses your main address unless the setting
  **Keep my email addresses private** is on. Then it uses a stand-in ending in `noreply.github.com`.
- **Why not just delete the commit?** GitHub keeps a PR's page and its commit even after the commit leaves the branch.
- **The decision:** that repo was renamed and stayed private, and the public copy was made again by the same script, from the
  development repo, as one clean commit.
- **The lesson:** a clean copy is not a one-time step. Any later merge can spoil it, so check it right before publishing.

### Step 27: a PR for the gap (PR #43, 24 December)

- **What:** the fix in step 39 of the story has its own PR, with this explanation in another on top.
- **Why not together?** Whoever reviews a security fix should see only the code, without hundreds of lines of explanation.

### Step 28: the project goes public (24 December)

- **What:** the clean copy is in a repo called `sessiongrant`, which anyone can open without an account.
- **How, in order:**
  1. The script made the copy from master, once the fix in #43 was in it.
  2. It went to a new **private** repo as one commit carrying a stand-in email.
  3. It was checked again: no personal email and no private links.
  4. The owner opened it personally: **Settings**, then **Danger Zone** at the bottom, then **Change visibility**.
  5. We checked from outside, signed out: the new repo opens, and the development repo answers **404**.
- **Why 404 and not "forbidden"?** So that GitHub does not tell a stranger that a private repo of that name exists.
- **Why "Danger Zone"?** Anyone can copy a public repo in seconds. Making it private again does not bring those copies back.
- **Later updates:** every change goes into the development repo first, and the script carries it to the public copy. That way the
  check happens every time.
- **The download:** the first public version is `v0.4.0-rc3`, because `rc2` lacks the fix in #43. The owner makes the release by
  hand, as in step 13.

### Step 29: a PR corrected before its merge (PR #46, 24 December)

- **What:** the fix in step 41 of the story: the protection returns after the whole gateway machine restarts.
- **How:** the PR was opened and the owner approved it. Before merging we reviewed it again and found the two mistakes described in
  step 41, so we added a commit that corrects them to the same branch, ran the tests again, and then merged.
- **Why not a new PR?** A PR follows its branch: any new commit on the branch appears in it by itself.
- **The type:** a **squash merge**, so the 4 commits entered master as one.
- **The lesson:** while a PR is open it can still be reviewed, and that is the cheapest time to find a mistake.

### Step 30: a second public version, and a private way to report problems (28 December)

- **What:** `v0.4.0-rc4`, which carries the fix from step 29. The first public version, `rc3`, was built before that fix.
- **How:** the documentation first, then the public copy, then the files are built from exactly that copy. The owner publishes the
  release by hand, as in step 13.
- **Why not replace the file inside `rc3`?** Someone may already have downloaded it. One version number must always mean one file,
  or nobody can tell what they are running. So a change gets a new number, and the old release stays as it was.
- **Why does no code go in between building and publishing?** GitHub puts the tag on the newest commit at the moment of publishing.
  If something had gone in after the build, the tag would point at code the file does not contain.
- **Reporting a security problem:** the owner turned on **Private vulnerability reporting** in the repo's settings. A **Report a
  vulnerability** button then appears under **Security**, and only the owner sees the report.
- **Why not an ordinary issue?** An issue is public, so an attacker would read about the problem before it is fixed.

### Step 31: version `v0.5.0` (29 December)

- **What:** all the work of the last review on one branch, `finish-v0.5`, with one pull request.
- **Why one large pull request?** The features depend on each other, and the last tests ran on all of them together. Its commits are
  divided by subject for reviewing.
- **Why 0.5 and not 0.4?** Because there are new features, not only fixes.
- **Merging and publishing:** the owner's decision. This was written before them.

### Step 32: a small PR after the release (29 December)

- **What:** the gateway-in-Docker file and the results of [step 46](04-the-story.md), on a branch called `close-gaps`.
- **Why no new version?** The program did not change. The download on the Releases page stays the same.

### Step 33: one PR for `v0.6.0` (29 December)

- **What:** UDP and IPv6, removing services and gateways, and the fixes from the review ([steps 47 to 49](04-the-story.md)), on one branch.
- **Why together?** The review attacked the new code too, and some fixes touch the same files. Testing the parts apart would not test what is released.
- **Why was the review not public at first?** It describes a hole in the version people are using. First the fix comes out, then the
  explanation. This is called responsible disclosure.

### Step 34: one PR for `v0.6.1` (30 December)

- **What:** the smaller program, the faster page and the two new chapters ([step 50](04-the-story.md)), on a branch called `final-pass`.
- **Why 0.6.1 and not 0.7?** Nothing new for the person who uses it. The last number is for small improvements and fixes.

## Part three: quick questions

**Why so many red marks?** Two causes that are not the code: macOS machines cancelled by GitHub before starting, and tests
that never started from #25 on. The only real failure in the runs we reviewed was formatting in #23, since fixed.

**How can code from #25 on be trusted?** All suites ran on a cloud Linux machine on the merged version, with results in
`HARD_TESTS_REPORT.md`. Automatic Windows and macOS runs are what is missing.

**Tag or branch?** Both are names for a commit. A branch moves; a tag stays.

**Draft or pre-release?** A draft is unpublished. A pre-release is published and marked not final.

**How will the final version come out?** Try the rc, fix what is found, publish the final tag (that was `v0.5.0`) without the pre-release mark.
GitHub then labels it **Latest**.

**Why are old branches still there?** They were kept on purpose during the merge, as deleting one can close the PR built on it.
The merged ones can now go without losing anything.

**The merges carry the owner's name. Did they write the code?** No. A merge is recorded under the account that did it, and
Claude used that account. Commits say who wrote what, and most say Claude.

**Why are there two repos?** The development repo is private, because its history holds an email address and old files. The public
one is a clean copy of the final code (steps 24, 26 and 28).

Next: [6. Technologies and tools](06-technologies-and-tools.md)
