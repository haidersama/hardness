# Contributing to `hardness`

Contributions—especially new hardening templates—are welcome. Please read
[docs/TEMPLATE_GUIDE.md](docs/TEMPLATE_GUIDE.md) before writing or modifying
a template.

## Before Opening a Pull Request

1. **Follow the template standard** in [docs/TEMPLATE_GUIDE.md](docs/TEMPLATE_GUIDE.md):
   - Use comparison bounds (`le`, `ge`, `between`, `max_mode`, `mask_covers`) instead of weakening stricter systems.
   - Set `if_missing: skip` for optional files/services.
   - Include `examples:` with pass, fail, and edge cases (comments, tabs, CRLF, leading zeros, missing file).
2. **Verify locally:**
   ```bash
   gofmt -l $(find . -name '*.go' -not -path './vendor/*')
   go vet -mod=vendor ./...
   go test -mod=vendor -race ./...
   go build -mod=vendor -o hardness .
   ./hardness lint --strict
   ```
3. **Test fix + rollback end-to-end** on a disposable Linux VM or container before submitting a `templates/fix/` change.
4. **Record architectural trade-offs** in [docs/DECISIONS.md](docs/DECISIONS.md) if you change engine or schema behavior.
