# Contributing

```sh
make            # web interface and binary
make test       # unit tests, vet, formatting
make site       # product site with the documentation and guides, into _site
make image e2e  # container image and end-to-end tests, needs Docker
make image e2e BROWSER=1  # also opens every page in Chrome, after `make web`
```

For the web interface run `npm run dev` in `web/`; it proxies the API to a service on port 8484.

- On Linux run the tests with `CGO_ENABLED=0`, as `make test` does. With cgo the process that reads disks refuses to start.
- A bug fix comes with a test that fails without it.
- Every pull request runs all checks. After the merge, lint, tests and end-to-end tests are left out when main holds
  exactly the files the pull request was tested with; the search for secrets always runs. Once a week everything runs
  on main.
- Source adapters never write to a repository. The end-to-end test compares checksums before and after.
- No telemetry, no requests to third parties.
- New dependencies need a reason and a license compatible with Apache-2.0.
- `go run ./hack/demodata` writes a set of snapshot directories with an encryption event to try things out.
