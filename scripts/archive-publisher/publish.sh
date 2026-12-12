#!/bin/sh
set -eu
set -o pipefail
umask 077
: "${MOSA_ARCHIVE_GIT_REMOTE:?Specify an SSH archive remote}"
: "${MOSA_ARCHIVE_AGE_RECIPIENT:?Specify the backup owner's age public recipient}"
case "$MOSA_ARCHIVE_AGE_RECIPIENT" in age1*) ;; *) echo "Expected an age public recipient" >&2; exit 1 ;; esac
branch=${MOSA_ARCHIVE_GIT_BRANCH:-main}
git check-ref-format --branch "$branch" >/dev/null
export GIT_ALLOW_PROTOCOL=ssh
export GIT_SSH_COMMAND='ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/ssh/known_hosts -i /ssh/deploy_key'
test -n "$(find /archive-tree -mindepth 1 -maxdepth 1 -print -quit)" || exit 0

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q
git remote add origin "$MOSA_ARCHIVE_GIT_REMOTE"
# Fetch only the destination branch. An empty remote is valid. Other
# transport failures abort the job before generating or publishing anything.
if git ls-remote --exit-code origin "refs/heads/$branch" >/dev/null; then
    git fetch -q origin "refs/heads/$branch"
    git reset --quiet --mixed FETCH_HEAD
else
    status=$?
    [ "$status" -eq 2 ] || exit "$status"
fi
git ls-files -- ':!project_archives.tar.age' > other-paths
if [ -s other-paths ]; then
    echo "Use a dedicated encrypted archive branch. Migrate historical plaintext separately." >&2
    exit 1
fi
tar -C /archive-tree -cf snapshot.tar .
head=$(git rev-parse --verify HEAD 2>/dev/null || true)
fingerprint=$(sha256sum snapshot.tar)
if [ -n "$head" ] && [ -f /state/last-push ] &&
    [ "$(cat /state/last-push)" = "$head $MOSA_ARCHIVE_AGE_RECIPIENT $fingerprint" ]; then
    exit 0
fi
age -r "$MOSA_ARCHIVE_AGE_RECIPIENT" -o project_archives.tar.age snapshot.tar
git add -- project_archives.tar.age
git -c user.name="$MOSA_ARCHIVE_GIT_AUTHOR_NAME" -c user.email="$MOSA_ARCHIVE_GIT_AUTHOR_EMAIL" commit -qm "Encrypted project archive snapshot"
git push origin "HEAD:refs/heads/$branch"
next=$(mktemp /state/last-push.XXXXXX)
printf '%s %s %s\n' "$(git rev-parse HEAD)" "$MOSA_ARCHIVE_AGE_RECIPIENT" "$fingerprint" > "$next"
mv "$next" /state/last-push
