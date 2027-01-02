---
kind: howto
watches: crates/cofre/src/main.rs#Command, crates/cofre/src/main.rs#cmd_apply, crates/cofre/src/main.rs#cmd_verify
checked: 2027-01-02
seal: 0a987f9d6d97
---

# Run cofre

A plan names each secret, where it lives and how it is born. cofre makes what is
missing. Nobody sees a value.

```
plan ──► apply ──► verify          rotate = apply --rotate NAME
(reads)  (writes)  (reads)
```

## Before you start

| You need | For |
|---|---|
| `AKEYLESS_ACCESS_ID`, `AKEYLESS_ACCESS_KEY` in the environment | a plan with an Akeyless secret |
| `AKEYLESS_GATEWAY_URL` | a gateway that is not the default |
| `sops` on the `PATH`, or its path in `SOPS` | a plan with a SOPS secret |

Put the keys there with your secrets tool, never by hand in a shell history.

## The four commands

| Command | Does | Writes |
|---|---|---|
| `cofre plan --manifest PLAN` | lists each secret, its backend, how it is made, how often it turns | nothing; no backend is asked |
| `cofre apply --manifest PLAN` | makes each secret that is missing, skips each that is there | the backends |
| `cofre verify --manifest PLAN` | says for each Akeyless secret whether it is there | nothing |
| `cofre inventory --manifest PLAN` | prints the list as YAML; the hash fields are still empty | nothing |

`--mock` runs `apply` and `verify` in memory. `verify` does not open a SOPS file:
it says `?`, and a second `apply` is the proof there.

## Turn a secret

```bash
cofre apply --manifest PLAN --rotate NAME
```

Only this writes over a value that is there. A secret whose policy is `never` is
refused. Then deploy whatever reads the secret: it keeps the old value until it
reads again.

## What the exit says

| Exit | Means | Do |
|---|---|---|
| 0 | done | |
| 1 | a secret failed, or `verify` found one missing | read the line with `error:`, `×` or `!` |
| 2 | the plan can not be read, or is not valid | correct the plan |
| 4 | `--rotate` names a secret that is not in the plan or never turns; or a mock secret without `--mock` | correct the command |
| 5 | Akeyless refused the sign-in | look at the two variables above |

`×` after a good `apply`: you may be asking another account. Compare
`AKEYLESS_GATEWAY_URL`.

Why no value ever shows: [security-model.md](security-model.md). A store of your
own: [backends.md](backends.md).
