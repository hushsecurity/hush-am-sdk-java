# Releasing

Releases go to Maven Central as `security.hush:hush-am-sdk`. A release is a
`v<version>` tag, pushed by a member of `terraform-releasers`, on a commit of
`main` whose `pom.xml` holds that version. A version on Central cannot be
removed or replaced, so check the public API and the CHANGELOG before tagging
one.

## One-time setup

1. A Central Portal account (https://central.sonatype.com) with the
   `security.hush` namespace verified: the Portal gives a TXT record to add to
   the `hush.security` DNS zone.
2. A GitHub environment `maven-central` that admits deployments from `v*` tags
   only, and a tag ruleset that lets only `terraform-releasers` create, move or
   delete `v*` tags. papa's `tf/zones/github` manages both. The secrets below
   go in this environment, not in the repository's secrets, so only a run from
   a release tag can read them.
3. A Central Portal user token, stored as `MAVEN_CENTRAL_USERNAME` and
   `MAVEN_CENTRAL_TOKEN`.
4. A GPG signing key for the project, its public key sent to a keyserver
   Central reads (`keys.openpgp.org` or `keyserver.ubuntu.com`), and the
   private key and passphrase stored as `MAVEN_GPG_PRIVATE_KEY` (armored,
   `gpg --armor --export-secret-keys <id>`) and `MAVEN_GPG_PASSPHRASE`.
## A release

1. In a PR: set `<version>` in `pom.xml` to the release (`0.1.0`), move the
   CHANGELOG's Unreleased entries under the version and date, and update the
   README's Installation section if it still says the version is not on
   Central.
2. Merge it, then tag the merge commit and push the tag:
   `git tag v0.1.0 <commit> && git push origin v0.1.0`.
3. The Publish workflow's `check` job stops unless the tag matches the
   `pom.xml` version, which is not a SNAPSHOT, and the commit is on `main`.
   The `publish` job then builds and tests with the `release` profile
   (sources, javadoc, signatures), uploads the bundle and waits for Central's
   validation.
4. In the Central Portal, under Deployments, check the validated deployment
   and press Publish. It reaches Maven Central within about 30 minutes.
5. In a PR: set `<version>` to the next SNAPSHOT (`0.1.1-SNAPSHOT`).

If the upload or validation fails, rerun the failed job. If the fix needs a
change, merge it, then move the tag to the new commit
(`git tag -f v0.1.0 <commit> && git push -f origin v0.1.0`) while the version
is not yet published. To retry a validated deployment that was dropped in the
Portal, rerun the run.

To check a release build locally without uploading:

```sh
./mvnw -P release verify -Dgpg.skip   # sources and javadoc jars, no signatures
```
