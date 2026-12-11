# Working on this repo from more than one session

Two agent sessions have shared this checkout. Three force-pushes in a row each
rewrote every SHA and left the *other* side's commits out of the branch, which
cost a merge every time. The notes below make that cheap to avoid.

## Integrating

* Prefer `git pull --rebase origin main` over `git fetch && git reset --hard`.
  A reset keeps only what is in the reset commit; a rebase keeps the local
  commits and replays them on top.
* Only `git push --force-with-lease` when the history really has to be rewritten.
  If the other side has pushed since, the lease will refuse - fetch and merge
  instead of forcing again.
* After any integration, run `cargo test` and `cargo clippy --release --all-targets`
  **before** pushing. A force-push of a tree that fails those is worse than a
  merge commit.

## When it has already gone wrong

`git merge -X ours origin/main` resolves in favour of the local tree and keeps
the remote's non-conflicting hunks, so nothing is lost in either direction and
the push stays a fast-forward. Verify afterwards by grepping for the features you
expect, not by trusting the merge output: compare subjects with
`git log --oneline HEAD..origin/main` and `git log --oneline origin/main..HEAD`.

## The release-binary trap

The rehearsal and the smoke both drive `target\release\...`, so `cargo build` alone
leaves them running yesterday's code. A brand-new route then answers **404** and looks
like a wiring bug rather than a stale binary - it cost two rounds here.

`scripts\build.ps1` builds release and stops the running server first; `verify-all.ps1`
calls it unless told `-NoBuild`. Use them, and if you do pass `-NoBuild`, build release
yourself first.

## Practical

* The two sessions share `state/` and port 8765, so only one process can hold the
  port. A second process with the same state dir is harmless: whichever logs in
  first writes `state/account.json`, and the other adopts it at runtime.
* `state/device.json` pins the installation device; do not regenerate it, or the
  service sees a new identity. `--device-type` rewrites the type only.
* `.wxapi/` is ignored on purpose: the challenge link and PNG are rewritten every
  few minutes.
