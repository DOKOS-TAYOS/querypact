# QueryPact

QueryPact verifies PostgreSQL SQL and migrations proposed by AI agents and other automated clients against operator policy and declared contracts. It provides bounded analysis and verification, returning structured decisions and attestations without returning real database rows.

QueryPact is a local CLI and MCP server over stdio. It is not a chatbot, text-to-SQL generator, database administration tool, or general SQL executor. There is no `execute_sql` command or MCP tool; clients provide configured target aliases rather than connection strings. QueryPact-authored code is MIT-licensed. Third-party files retain their own licenses and attributions.

## Safety and support

- PostgreSQL is the supported database.
- QueryPact currently supports running from source on Linux x64 with the .NET 10 SDK. No prebuilt QueryPact binaries are distributed.
- Windows x64 source compatibility has been validated for restore, build, and tests. Running or distributing a Windows binary is not currently a supported public release surface. macOS is unverified.
- `Sav.*` namespaces, `SAV_*` configuration keys, and `sav_ro_probe` are compatibility/internal contracts; they do not indicate platform support. Docker is required for migration, ephemeral-database, and Testcontainers tests.
- Real targets use checked read-only sessions. Migrations use an ephemeral database, never a real target alias.
- Unsupported, ambiguous, dynamic, and unparsable SQL fails closed.
- Responses, strict logs, and attestations exclude real row payloads. This does not imply zero server CPU/I/O, timing, NOTICE, or function-side effects.
- HMAC provides local tamper detection for redacted attestations; it is not a manufacturer signature or cross-host trust system.

Read the [security model](docs/product/02_SECURITY_MODEL.md) before connecting QueryPact to a sensitive database.

## Build from source on Linux

Linux x64 is the supported source runtime. Install Git and the .NET SDK selected by [global.json](global.json), currently SDK 10.0.302 with latest feature roll-forward. Docker is needed for migration and Testcontainers tests. This first analysis does not need Docker or PostgreSQL.

```bash
git clone https://github.com/DOKOS-TAYOS/querypact.git
cd querypact
dotnet --version
dotnet restore
dotnet build QueryPact.sln -c Release --no-restore
```

The version command should report the SDK selected by global.json. Then run the Release host from source.

## Offline first analysis

Use the repository's existing policy and contract fixtures. These commands do not connect to a database.

```bash
export SAV_MODE=AnalyzeOnly
export SAV_CONFIG_ROOT="$PWD/tests/fixtures"
dotnet run --project src/Sav.Host/Sav.Host.csproj -c Release --no-build -- --mode AnalyzeOnly analyze --sql 'SELECT 1' --policy policies/valid-basic.yaml --contract contracts/valid-basic.yaml
```

The expected result is redacted JSON with an allow decision for this simple SELECT. AnalyzeOnly parses SQL and checks policy and contract inputs. It does not open PostgreSQL, execute SQL, or create an attestation. A policy allow result is not proof of database behavior.

## MCP stdio without a database

Configure the MCP client to launch the built source project with absolute paths. Replace `/absolute/path/querypact` with the checkout's actual absolute path.

```json
{
  "mcpServers": {
    "querypact": {
      "command": "dotnet",
      "args": [
        "run",
        "--project",
        "/absolute/path/querypact/src/Sav.Host/Sav.Host.csproj",
        "-c",
        "Release",
        "--no-build",
        "--",
        "--mode",
        "AnalyzeOnly",
        "mcp",
        "serve"
      ],
      "env": {
        "SAV_MODE": "AnalyzeOnly",
        "SAV_CONFIG_ROOT": "/absolute/path/querypact/tests/fixtures"
      }
    }
  }
}
```

The client starts the stdio process. Use its `analyze_sql` tool with `SELECT 1` and policy path `policies/valid-basic.yaml`. AnalyzeOnly exposes only analysis. Close or disconnect the MCP client to stop the server process. Do not insert shell banners or other output into stdout, which carries the protocol.

## Modes and safety

`AnalyzeOnly` is suitable for offline parsing and policy analysis. `Full` is a separate mode for verification workflows. It requires explicitly configured targets and an HMAC key and may access PostgreSQL. Do not set Full for this example. Keep the read-only session checks, fail-closed behavior, disclosure limits, and other security controls enabled.

QueryPact runs from source on Linux x64. Windows source restore, build, and test compatibility has been validated, but Windows executable runtime and binary distribution are not supported public release surfaces. macOS support is unverified. No prebuilt binaries are distributed.
## Execution limits

These are protective defaults, not a performance SLA. End-to-end time depends on SQL complexity, database load, Docker image availability, network latency, and PostgreSQL configuration.

| Path | Default | Meaning |
| --- | --- | --- |
| Real alias | statement 5 s; lock 2 s | PostgreSQL work in a read-only session |
| Verification pipeline | 30 s wall-clock check | Later fingerprint check returns `schema_changed` when exceeded |
| Ephemeral session | statement 3 s; lock 1 s | Temporary PostgreSQL work |
| Migration use case | statement 5 s | Passed to shadow runner |
| Parsing/pure analysis | No numerical budget | Cancellation accepted; native parser cancellation is best-effort |

QueryPact provides no throughput, latency, or resource-use guarantee. Benchmark fixtures are security evidence, not a production performance baseline.

## Architecture

```mermaid
flowchart LR
  Client["Agent or operator"] --> Host["querypact CLI or MCP"]
  Host --> Parse["SQL parser and IR"]
  Parse --> Policy["YAML policy"]
  Policy -->|"deny / review"| Result["Redacted decision"]
  Policy -->|"allow"| Session["Checked RO session or ephemeral DB"]
  Session --> Catalog["Catalog and schema fingerprint"]
  Catalog --> Plan["Estimated EXPLAIN gate"]
  Plan --> Oracle["Contract property oracle"]
  Oracle --> Attest["Redact, HMAC, persist"]
  Attest --> Result
```

`analyze` stops after parsing and policy; it never opens PostgreSQL or attests. Verification short-circuits before session use on deny, review, or parse failure. One verified read-only session is reused for catalog, plan, oracle, and fingerprint work. See the [developer guide](docs/DEVELOPER_GUIDE.md) for algorithms, limitations, extension points, and tests.

## Documentation

- [CLI and MCP reference](docs/CLI_REFERENCE.md)
- [Developer guide](docs/DEVELOPER_GUIDE.md)
- [Read-only probe setup](docs/release/ro-probe-setup.md)
- [Security model](docs/product/02_SECURITY_MODEL.md)
- [Architecture decisions](docs/adr/)
- [Source redistribution records](redistribution/README.md)

## License and contribution

QueryPact-authored code is MIT-licensed; this does not relicense separately licensed third-party files. Preserve [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md), and files identified by the [`redistribution tooling`](redistribution/README.md). Release tooling can produce local evidence, but this repository does not distribute prebuilt binaries.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the developer guide before modifying code. Report vulnerabilities privately using [`SECURITY.md`](SECURITY.md).
