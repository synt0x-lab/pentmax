# Contributing to Pentmax

Thank you for your interest in Pentmax. The development setup and the task
targets are described in the [README](README.md).

## License and contributor license agreement

Pentmax is licensed under the [GNU AGPL-3.0-only](LICENSE); the command-line
client `pentmax-cli` and the packages it consists of (`cmd/pentmax-cli`,
`internal/api/internalclient`, `internal/buildinfo`, `internal/id`) are
licensed under the [Apache License 2.0](cmd/pentmax-cli/LICENSE), so that it
can be built into any toolchain. The license of a file is given by the
nearest `LICENSE` file above it.

Contributions need the [Individual Contributor License Agreement](CLA.md):
you keep your copyright and grant the project a license that includes the
right to relicense. Agree to it with the statement in the pull request
template. Until the agreement has been reviewed by a lawyer, external
contributions cannot be merged; issues and discussions are welcome.

Keep the license split intact: `pentmax-cli` may only import packages of the
four Apache directories (`cmd/pentmax-cli/license_test.go`), and every
dependency that ends up in a binary or image needs an allowed license
(`scripts/licenses`, run by `task licenses`, by CI and by every image build).

## Security issues

Please do not open public issues for vulnerabilities; [SECURITY.md](SECURITY.md)
says how to report them.
