#!/usr/bin/env bash
# Update CyberWatch to the latest commit of its branch, or roll back to the previous deployment.
#
#   sudo bash /opt/cyberwatch/deploy/scripts/update.sh              # backup, pull, rebuild, migrate, health check
#   sudo bash /opt/cyberwatch/deploy/scripts/update.sh --rollback   # back to the commit deployed before the last update
#   options: --skip-backup (not recommended), --yes (no confirmation prompt)
#
# What it does, in order (it stops at the first problem):
#   1. checks the working copy is clean (no local edits that a pull would mix with);
#   2. shows the incoming commits and any database migrations they bring;
#   3. takes an encrypted backup (deploy/scripts/backup.sh) so a migration can be undone by restoring it;
#   4. fast-forwards to the branch (never merges or rewrites), records the old and new commit in .deploy-history;
#   5. rebuilds and restarts the containers (migrations run first, through the migrate service), passing the commit
#      to the application (CW_GIT_COMMIT, shown by the health check and Admin > System Health);
#   6. runs deploy/scripts/healthcheck.sh.
#
# --rollback checks out the previous commit from .deploy-history and rebuilds. It refuses when the commits in
# between added database migrations, because older code cannot run on a newer schema: restore the backup taken
# before the update (deploy/scripts/restore.sh) and then roll back. Run update.sh again later to return to the branch.
#
# The production server uses the base compose file only (behind the Cloudflare edge); this script detects that the
# same way healthcheck.sh does and never adds the Caddy edge file there.
set -euo pipefail

APP_DIR=${APP_DIR:-/opt/cyberwatch}
RUN_AS=${RUN_AS-cyberwatch}                 # account that owns the checkout and runs docker compose
HISTORY="$APP_DIR/.deploy-history"
HEALTHCHECK=${HEALTHCHECK:-"bash $APP_DIR/deploy/scripts/healthcheck.sh"}
BACKUP=${BACKUP:-"bash $APP_DIR/deploy/scripts/backup.sh"}

rollback=0; skip_backup=0; assume_yes=0
for arg in "$@"; do
  case "$arg" in
    --rollback) rollback=1 ;;
    --skip-backup) skip_backup=1 ;;
    --yes|-y) assume_yes=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (see --help)"; exit 2 ;;
  esac
done

say() { printf '\n== %s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }
as_app() { if [ -n "$RUN_AS" ]; then sudo -u "$RUN_AS" "$@"; else "$@"; fi; }
confirm() {
  [ "$assume_yes" -eq 1 ] && return 0
  read -r -p "$1 [y/N] " answer
  [ "$answer" = "y" ] || [ "$answer" = "Y" ] || die "cancelled"
}
envval() { grep -E "^$1=" "$APP_DIR/.env" 2>/dev/null | head -n 1 | cut -d= -f2-; }

[ "${CW_UPDATE_NO_ROOT:-0}" = "1" ] || [ "$(id -u)" -eq 0 ] || die "run with sudo"
cd "$APP_DIR" || die "$APP_DIR not found"
# Every git call runs as the account that owns the checkout: git refuses a repository owned by another user
# ("dubious ownership"), so root's own git would wrongly report that this is not a checkout.
if ! err=$(as_app git rev-parse --git-dir 2>&1 >/dev/null); then
  die "$APP_DIR is not a git checkout usable by '${RUN_AS:-$(id -un)}': ${err:-unknown error}"
fi

# Same compose-file choice as healthcheck.sh.
if [ -n "$(envval COMPOSE_FILE)" ]; then
  COMPOSE=(docker compose)
elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files cyberwatch-edge-only.service >/dev/null 2>&1 \
     && systemctl is-enabled --quiet cyberwatch-edge-only.service; then
  COMPOSE=(docker compose -f docker-compose.yml)
else
  COMPOSE=(docker compose -f docker-compose.yml -f deploy/docker-compose.edge.yml)
fi
[ -n "${COMPOSE_OVERRIDE:-}" ] && read -r -a COMPOSE <<< "$COMPOSE_OVERRIDE"

current=$(as_app git rev-parse HEAD)
branch=$(as_app git symbolic-ref --quiet --short HEAD || true)
if [ -z "$branch" ]; then  # detached after a rollback: return to the branch recorded then
  branch=$(awk -F'\t' '$4!="" {b=$4} END {print b}' "$HISTORY" 2>/dev/null || true)
  [ -n "$branch" ] || die "not on a branch and no branch recorded in $HISTORY; run: git checkout <branch>"
fi
[ -z "$(as_app git status --porcelain --untracked-files=no)" ] || die "the checkout has local changes (git status); commit or discard them first"

migrations_between() {  # files under backend/alembic/versions added from $1 to $2
  as_app git diff --name-only --diff-filter=A "$1" "$2" -- backend/alembic/versions | grep -E '\.py$' || true
}

deploy() {  # rebuild and restart at the checked-out commit
  local commit
  commit=$(as_app git rev-parse --short HEAD)
  say "Rebuilding and restarting at $commit (migrations run first)"
  as_app env CW_GIT_COMMIT="$commit" "${COMPOSE[@]}" up -d --build
  say "Health check"
  if $HEALTHCHECK; then echo "Deployed $commit."; else die "health check failed after deploying $commit (see above)"; fi
}

# .deploy-history: one tab-separated line per deployment: time, action (update|rollback), deployed commit, branch,
# replaced commit.
record() { printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$4" >> "$HISTORY"; }

if [ "$rollback" -eq 1 ]; then
  previous=$(awk -F'\t' '$2=="update" && $5!="" {p=$5} END {print p}' "$HISTORY" 2>/dev/null || true)
  [ -n "$previous" ] || die "no earlier deployment recorded in $HISTORY"
  [ "$previous" != "$current" ] || die "the previous deployment is the current commit; nothing to roll back"
  say "Rolling back from $(as_app git rev-parse --short "$current") to $(as_app git rev-parse --short "$previous")"
  as_app git log --oneline "$previous..$current" | sed 's/^/  undo: /'
  added=$(migrations_between "$previous" "$current")
  if [ -n "$added" ]; then
    printf '%s\n' "$added" | sed 's/^/  migration: /'
    die "these commits changed the database schema. Restore the backup taken before the update (deploy/scripts/restore.sh), then run --rollback again."
  fi
  confirm "Roll back?"
  as_app git checkout --quiet --detach "$previous"
  record rollback "$previous" "$branch" "$current"
  deploy
  echo "Rolled back. Run update.sh again to return to the latest $branch."
  exit 0
fi

say "Fetching $branch"
as_app git fetch --quiet origin "$branch"
target=$(as_app git rev-parse "origin/$branch")
if [ "$target" = "$current" ] && [ -n "$(as_app git symbolic-ref --quiet --short HEAD || true)" ]; then
  echo "Already up to date ($(as_app git rev-parse --short HEAD))."
  exit 0
fi
as_app git merge-base --is-ancestor "$current" "$target" || [ -z "$(as_app git symbolic-ref --quiet --short HEAD || true)" ] \
  || die "origin/$branch is not a fast-forward of the deployed commit; resolve this by hand"
echo "Incoming commits:"
as_app git log --oneline "$current..$target" | sed 's/^/  /'
added=$(migrations_between "$current" "$target")
if [ -n "$added" ]; then
  echo "Database migrations in this update (run automatically):"
  printf '%s\n' "$added" | sed 's/^/  /'
else
  echo "No database migrations in this update."
fi
confirm "Update?"

if [ "$skip_backup" -eq 0 ]; then
  say "Backup before the update"
  $BACKUP || die "the backup failed; nothing was changed. Fix it, or use --skip-backup at your own risk."
fi

say "Updating the code"
if [ -z "$(as_app git symbolic-ref --quiet --short HEAD || true)" ]; then
  as_app git checkout --quiet "$branch"
fi
as_app git merge --ff-only --quiet "origin/$branch"
record update "$(as_app git rev-parse HEAD)" "$branch" "$current"
deploy
