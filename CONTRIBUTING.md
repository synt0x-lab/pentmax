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

## Adding a route

A route is a change in the contract, the policies and the handler; see
[api/README.md](api/README.md). The tests then ask who may use it:

1. In the contract, end the summary with `(admin)` if only admins may use the
   route. `TestAdminRoutesMatchContract` compares this with the policy.
2. `TestAuthorizationMatrix` fails. Run it with `-update` as its message says,
   and read the diff: it shows who gets in. If the path has an ID, add the
   route to `routeObjects` as well. For the objects of an engagement,
   `TestScopedRoutesOnTheRealStack` sends the request with IDs of other users
   too. If the route is not a GET, it first asks for a request in
   `scopedFixtures`.
3. `TestHardenx` attacks some of the routes with different logins. In
   `internal/server`, either write a rule and a proof for the new route
   (`hardenx_integration_test.go`), or add it to a group in `leftOut`
   (`hardenx_routes_integration_test.go`). Do that only if the reason of the
   group is true for the new route. If the route signs somebody in or ends
   logins, look at `endings` in `hardenx_login_integration_test.go` too.

`TestHardenx` needs Docker:

    go test -tags integration -run '^TestHardenx' -v ./internal/server

If it fails:

| The output says | What to do |
|---|---|
| `no rule that says who may use`, `LeftOut names a route`, `bad LeftOut` | A route is new or gone, or an entry in `leftOut` is wrong. See step 3. |
| `but no Proof names`, `reached code that the Proof does not name` | Complete `proofs` in `hardenx_integration_test.go`. |
| `BROKEN` with `GHX-SESSION` or `GHX-LOGIN` | A login did not end, it kept a session ID from before, or the answer tells whether an account exists. `endings` in `hardenx_login_integration_test.go` says what must end a login. If that is right, repair the application, not the test. If a released version has the problem, follow [SECURITY.md](SECURITY.md). |
| `BROKEN` with `GHX-SLOW` | The server has no time limit for a slow client. Look at `httpServer` in `server.go` and at the defaults in `internal/config`. Repair these, not the test. If a released version has the problem, follow [SECURITY.md](SECURITY.md). |
| another `BROKEN` in `TestHardenx/complete` | Somebody could do more than the rule allows. Read the rule first. If it is right, repair the application, not the test. If a released version has the problem, follow [SECURITY.md](SECURITY.md). |
| `INCONCLUSIVE` … `an allowed actor was turned away` | The policy is stricter than the rule, or the request needs other data. |
| `did not reach the code in its place`, `no attack reached the code in its place` | A query that the proof names in `Runs` did not run. It may have a new name, or something refuses the request earlier. |
| `INCONCLUSIVE` … `the form has a rate limit` | The attacks sign in more often than the limit in `newWeakStack` allows. Raise it there. |
| another `UNPROVEN` | The proof shows nothing yet. The message gives the reason. |
| `UNGUARDED` | One defence was removed, and no attack succeeded. Another defence may hold the route too. Find out which, and remove both in the proof. Do not delete the proof. |
| `has the check … times, want once` | A query was changed. Adapt `hardenx_off_integration_test.go`, which removes the check. |
| `the database never accepted New of` | The query without the check is not valid. Repair it in the same file. |
| `the stack has no` | Add the new service to `newStackOn`. |

A green run means that these attacks did not succeed. It does not mean that
the application is secure.

## Security issues

Please do not open public issues for vulnerabilities; [SECURITY.md](SECURITY.md)
says how to report them.
