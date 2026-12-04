# Mirror

A Solana program that looks itself up.

Call it and it logs six lines about itself:

```
code   sha256 of its own deployed bytes, the same fingerprint solana-verify computes
slot   the slot those bytes were deployed in
source the repository its verification recipe names
commit the commit that recipe names
tool   the solana-verify version that wrote the recipe
authority  the key that may change the code, as hex
```

It also returns the sha256 as return data. It holds no state and moves no money.

It does not prove that the repository builds to those bytes. A program can't
build itself; that is the verifier's job.

Accounts, both read-only:

0. this program's ProgramData
1. the recipe: the otter-verify PDA `["otter_verify", upgrade authority, program id]`

Build: `solana-verify build --library-name mirror --arch v3` (devnet only accepts SBPF v3)
