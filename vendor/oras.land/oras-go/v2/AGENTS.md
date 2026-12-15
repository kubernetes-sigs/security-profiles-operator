# Copilot Instructions

## Pull Request Titles

PR titles must follow [Conventional Commits](https://www.conventionalcommits.org/).
CI enforces this with `amannn/action-semantic-pull-request`.

- Use `feat:` only for user-visible additions.
- Use the appropriate type otherwise, such as `fix:`, `docs:`, or `ci:`.
- Use `!` before the colon (for example `feat(remote)!:`) to indicate a breaking change.
- `release:` is an accepted type for release PRs; its title supplies the version to tag (see [RELEASES.md](RELEASES.md)).

PRs are squash-merged with the PR title as the commit subject.
