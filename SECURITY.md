# Security

## Development practices

The privacyIDEA Keycloak provider is part of the login of Keycloak. These checks protect its code and its releases:

- Each pull request to `master` and each push to `master` runs the tests of the provider and of the `java-client`.
- CodeQL checks the Java code of each pull request to `master`, of each push to `master`, and once a week.
- zizmor checks the GitHub Actions workflows of each pull request to `master` and of each push to `master`.
- OpenSSF Scorecard checks the repository after each push to `master`, after a change of the branch protection, and
  once a week.
- Each workflow pins its GitHub Actions to a commit SHA.
- Dependabot updates the Maven dependencies and the GitHub Actions each week. It waits 7 days before it uses a new
  release. Dependabot security updates are on.
- Each GitHub release has the jar, its SBOM in CycloneDX JSON format and the file `SHA256SUMS`. Make sure that the
  checksum of the jar matches before you install it.

## How to report a security vulnerability

Do not report a security vulnerability in a GitHub issue. Send it to us directly.

Include these details:

- The version of the provider, of Keycloak and of privacyIDEA.
- The location of the problem, if you know it.
- The possible impact.
- The steps that reproduce the vulnerability.
- Your name, handle or alias for the disclosure and the hall of fame. This is optional.

Send the report to the privacyIDEA core development team at

    security@privacyidea.org

To stay anonymous or pseudonymous, upload your report to

    https://lancelot.netknights.it/owncloud/s/a6sVvOT0Fb3utd9

Thank you for your help and your discretion.
