# Stage 1 verification report

- Commit: `7b3900e1be1e8c3116ee751b606e7798ccfb3fb7`
- Generated: 2026-11-28T06:33:21.356Z
- Result: 12 passed, 0 failed, 0 open, 2 skipped, 0 informational

> This report describes vulnerabilities. Keep it out of public places.

| Stream | Check | Status | Detail |
|---|---|---|---|
| E1-4 | docker-compose.yml publishes no database port and has no default database password | PASS | no published port; POSTGRES_PASSWORD is required |
| E1-4 | docker compose refuses to render without POSTGRES_PASSWORD and renders without ports with it | skip | use --with-docker |
| E1-4 | No default database password in .env.example, docs and CLI help | PASS | none found |
| E1-4 | PAPERCLIP_REQUIRE_EXTERNAL_DATABASE makes startup refuse the embedded development database | PASS |  Test Files 1 passed (1) / Tests 7 passed (7) |
| E1-5 | The Go agent shim rejects unsafe commands (go test) | PASS | ok  	github.com/paperclipai/paperclip/tools/agent-shim	(cached) |
| E1-4 | The embedded database uses a random per-instance password (no fixed paperclip/paperclip in product code) | PASS |  Test Files 1 passed (1) / Tests 4 passed (4) |
| E1-4 | The real server starts on a fresh and on a legacy embedded database, serves the API, and moves the legacy password | skip | use --with-app |
| E1-5 | Security baseline: no Math.random, MD5/SHA-1 (outside documented protocol uses), shell spawning or built-in telemetry address | PASS | security baseline: ok |
| E1-5 | The baseline check has tests and they pass | PASS | ℹ pass 6 ℹ fail 0 |
| E1-12 | MCP Apps: no wildcard postMessage target; host talks to the view only through the guard's port | PASS |  Test Files 2 passed (2) / Tests 21 passed (21) |
| E1-12 | Request paths echoed into HTML (Vite render, OAuth interstitial) are same-origin paths only | PASS |  Test Files 2 passed (2) / Tests 17 passed (17) |
| E1-12 | Agent instruction routes refuse traversal paths before any file service runs | PASS |  Test Files 1 passed (1) / Tests 32 passed (32) |
| E1-12 | Summary slot routes parse scope and slot against fixed enums; webhook headers are read by literal name | PASS |  Test Files 2 passed (2) / Tests 15 passed (15) |
| E1-12 | VEX records the hyper and grpc-js false matches and covers every locked version | PASS | vex: ok (2 analysed findings); ℹ pass 3 ℹ fail 0 |
