# Repository Guidelines

## Project Structure & Module Organization

- `src/main.zig` is the CLI entry point and `src/backend.zig` routes shared backend behavior.
- `src/atrust/`, `src/easyconnect/`, and `src/qax/` contain backend-specific clients. Shared state, proxying, TLS, HTTP, CLI, and data types live in `src/common/`.
- `docker/` contains the multi-stage Dockerfile, Compose configuration, backend entrypoints, and ignored directories for user-supplied vendor packages.
- `scripts/package-release.sh` builds release archives and Debian packages. `.github/workflows/` defines CI and releases.
- Keep tests beside the Zig code they exercise.

## Build, Test, and Development Commands

Use Zig `0.17.1` or the version required by `build.zig.zon`.

```bash
zig build                         # Debug build to zig-out/bin/atrust-cli
zig build -Doptimize=ReleaseSafe  # Optimized local build
zig build test                    # Run all Zig unit tests
zig fmt src/ build.zig build.zig.zon
zig fmt --check src/ build.zig build.zig.zon
```

For integration, run `atrust-cli serve --mock-sdk` against both backends as documented in `README.md`. Shell changes should pass `bash -n` and `shellcheck -S error`.

## Coding Style & Naming Conventions

Run `zig fmt` before submitting Zig changes. Follow four-space indentation, `snake_case` for functions and locals, `PascalCase` for types, and explicit error handling with `try` and error unions. Keep backend code in its backend directory and shared behavior in `src/common/`. Use lowercase, hyphenated shell script names and descriptive CLI flags.

## Testing Guidelines

Unit tests use Zig `test` blocks and `std.testing`, with sentence-style names such as `test "parseUrl handles ..."`. Add regression tests beside the implementation and run `zig build test`. Changes affecting commands, proxies, or authentication should include a `--mock-sdk` smoke check. CI has no numeric coverage threshold, but new behavior should have focused tests.

## Commit & Pull Request Guidelines

Use concise Conventional Commit-style subjects seen in history, such as `feat(atrust): ...`, `fix(proxy): ...`, `chore(docker): ...`, or `refactor(src): ...`. Keep the subject imperative and scoped when useful. Pull requests should explain user-visible behavior, list tests and formatting checks run, identify configuration or packaging changes, and include screenshots or command output when changing the Web UI or CLI output. Do not commit credentials, `.env` files, proprietary `.deb` packages, generated binaries, or build caches.

## Security & Configuration Tips

Use `.env.example` as the configuration reference and keep credentials in environment variables or an untracked `.env`. Treat VPN passwords, webhook URLs, and captured authentication data as secrets. Put vendor installers in ignored `docker/packages/` directories and obtain them from official sources.
