# Synchronize built-in RBAC permissions

This PostgreSQL command updates built-in role templates and canonical built-in
workspace role permission keys from the definitions in the binary. It also
migrates the retired editor `app.full_access` default to `app.can_edit` in global
policy-template bindings and workspace policy-role bindings.

The migration preserves existing edit bindings, custom/copied roles, other
roles, and resource/member grants. Missing built-in replacement policies abort
the operation. All updates and verification run in one serializable transaction;
errors roll back the entire transaction. If concurrent writes cause a
serialization failure, rerun the command.

Set `DB_HOST`, `DB_PORT`, `ENTERPRISE_DB_NAME`, `ENTERPRISE_DB_USER`,
`ENTERPRISE_DB_PASS`, `DB_SCHEMA`, and `DB_SSL_MODE` explicitly for the target.
Defaults are port `5432`, database `enterprise5`, schema `titok`, and TLS
`require`. The command does not read `DB_DATABASE` or `DB_EXTRAS`.

```sh
go run ./cmd/sync-rbac-role-permission -dry-run
go run ./cmd/sync-rbac-role-permission
```

`-dry-run` uses a read-only transaction, reports pending changes and validates
replacement policies. It does not perform writes. Normal runs report migrated
row counts and verify that obsolete bindings and role differences are zero
before committing. Repeating a completed migration does not add duplicate
bindings. This is a targeted migration, not a general reset of access policies.

PostgreSQL integration tests use a disposable database and isolated schemas:

```sh
TEST_POSTGRES_DSN='host=127.0.0.1 port=55439 dbname=postgres sslmode=disable' \
  go test ./cmd/sync-rbac-role-permission -count=1
```
