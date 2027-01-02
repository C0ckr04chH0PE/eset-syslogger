#!/usr/bin/env python3
"""release-gate.py - did the workflows of a commit pass? Asked before a release is built from it (RELEASING.md).

  scripts/release-gate.py [<commit>] [<owner>/<repository>]

The commit defaults to HEAD, the repository to the one "origin" names. GitHub is asked for the workflow runs of
exactly this commit: `checks` and `vm` must have ended with success (`vm` is started by hand for the commit), and
`agent-contract` too when it ran for the commit (it runs when the delivery code changed; its weekly run, which tests
the newest agent only, does not count; a run started by hand tests the newest agent too, and its result counts
whole). One line for each;
exit 0 when all are green, 1 when one failed, still runs or is missing, 2 when GitHub could not be asked.
A public repository needs no token; GH_TOKEN or GITHUB_TOKEN is sent when set.
"""
import json
import os
import subprocess
import sys
import urllib.request

REQUIRED = ("checks", "vm")
IF_RAN = ("agent-contract",)


def git(*args):
    return subprocess.run(("git",) + args, capture_output=True, text=True, check=True).stdout.strip()


def main():
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        sha = git("rev-parse", "--verify", (args[0] if args else "HEAD") + "^{commit}")
        repo = args[1] if len(args) > 1 else git("remote", "get-url", "origin")
    except (subprocess.CalledProcessError, OSError) as err:
        print("not a commit of this repository (or no git): %s" % err)
        return 2
    repo = repo.removesuffix(".git").removeprefix("https://github.com/").removeprefix("git@github.com:").strip("/")
    if repo.count("/") != 1:
        print("the repository: <owner>/<name>, or an origin on github.com")
        return 2
    url = "https://api.github.com/repos/%s/actions/runs?head_sha=%s&per_page=100" % (repo, sha)
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "release-gate"})
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            runs = json.load(answer).get("workflow_runs", [])
    except Exception as err:  # the network, the rate limit, an answer that is no JSON
        print("GitHub could not be asked: %s" % err)
        return 2
    newest = {}
    for run in sorted(runs, key=lambda r: r["created_at"]):
        # the weekly run of agent-contract tests the newest agent only, not the versions this release names
        if run["name"] in IF_RAN and run.get("event") == "schedule":
            continue
        newest[run["name"]] = run
    print("commit %s of %s" % (sha, repo))
    rc = 0
    for name in REQUIRED + IF_RAN:
        run = newest.get(name)
        if run is None:
            if name in IF_RAN:
                print("  %-15s did not run for this commit (the delivery code did not change)" % name)
            else:
                print("  %-15s MISSING: no run for this commit" % name)
                rc = 1
            continue
        print("  %-15s %s  %s" % (name, run["conclusion"] or run["status"], run["html_url"]))
        if run["conclusion"] != "success":
            rc = 1
    print("green: a release may be built from this commit" if rc == 0 else "NOT green: no release from this commit")
    return rc


if __name__ == "__main__":
    sys.exit(main())
