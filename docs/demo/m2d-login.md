# Demo — M2d: `och login` (SSO / OIDC)

A human logs in via an external OIDC provider and receives a short-lived user
certificate, delivered by a sealed-box localhost callback (the browser only ever
carries ciphertext).

Needs an OIDC provider you control (Google, Okta, Keycloak, Dex, ...). Register an
application with redirect URI `http://127.0.0.1:8080/login/callback`, and note its
issuer URL, client id, client secret, and the claim carrying group membership.

## 1. Build

    make build      # bin/ochyros, bin/ochctl, bin/och

## 2. Start the control plane (with the login listener)

    bin/ochyros auth --trust-domain example.test --web-listen 127.0.0.1:8080

Bootstrap writes ./bootstrap/{admin.crt,admin.key,ca.crt}; auth listens on :8444
(mTLS), :8443 (join), :8080 (login HTTP).

## 3. Register the OIDC connector (admin)

    bin/ochctl connectors add \
      --name default \
      --issuer https://YOUR-IDP/ \
      --client-id YOUR_CLIENT_ID \
      --client-secret YOUR_CLIENT_SECRET \
      --redirect-url http://127.0.0.1:8080/login/callback \
      --username-claim email \
      --claim-to-role 'groups=engineering:developer'

    bin/ochctl connectors ls

## 4. Log in (human)

    bin/och login --web-address http://127.0.0.1:8080 --no-browser

Open the printed URL and authenticate at the IdP. On success:

    logged in as spiffe://example.test/user/you@example.com (expires 2026-...T...Z)

The identity is written to ./user-identity/{tls.crt,tls.key,ca.crt}. A user whose
claims match no --claim-to-role rule is denied:

    login: denied by control plane: access_denied

## What to notice

- The certificate is sealed to the CLI's ephemeral X25519 key; the browser only ever
  carries ciphertext.
- The CLI verifies the returned cert's public key equals the key it generated before
  persisting.
- The 12h user cert then authenticates mTLS calls to the control plane (:8444).

## In-repo end-to-end (no external IdP)

The integration test runs the whole flow against an in-process mock OIDC provider:

    go test -race ./internal/login/ -run TestLoginThenMTLSProof
