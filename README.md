# Stack Defense Baseline Demos

Baseline demonstrations of stack canaries, NX stack, and ASLR, built against
the threat model defined in the project's System & Threat Description
section. Each script shows: the defense's mechanism, an example of the
defense working, and a circumvented (defense-disabled) case.

## Layout

```
stack_defense_demo/
├── common/
│   ├── vuln.c       # shared vulnerable program (one copy, used by all three)
│   └── banner.sh    # prints the threat-model summary at the top of each run
├── canary_demo.sh
├── nx_demo.sh
├── aslr_demo.sh
└── README.md
```

Each script copies `common/vuln.c` into its own working directory
(`canary_demo/`, `nx_demo/`, `aslr_demo/`) and builds its binaries there, so
runs don't interfere with each other.

## Running

```bash
tar -xzf stack_defense_demo.tar.gz
cd stack_defense_demo
chmod +x *.sh
./canary_demo.sh | tee canary_output.txt
./nx_demo.sh      | tee nx_output.txt
./aslr_demo.sh    | tee aslr_output.txt
```

Requires: `gcc`, `gdb`, `checksec` (optional, degrades gracefully if absent),
`python3`, `objdump`/`readelf` (binutils).

`aslr_demo.sh` and the back half of `nx_demo.sh` use `setarch -R` to disable
ASLR for a single process. If your container's seccomp profile blocks this
(`Operation not permitted`), relaunch it with:

```bash
docker run --security-opt seccomp=unconfined -it <your-image>
```

or set the sysctl at container launch instead:

```bash
docker run --sysctl kernel.randomize_va_space=0 -it <your-image>
```

## How this maps to the System & Threat Description

| Threat model element | Where it appears |
|---|---|
| Local execution via `argv[1]` | All three scripts invoke the binary directly with the payload as a command-line argument. |
| Known binary, locally compiled | Each script builds its own binaries in-script with explicit, printed compiler flags; `checksec`/`readelf`/`objdump` output is captured for each. |
| Debug-print leak (stand-in for a real info-leak vuln) | `common/vuln.c`'s `fprintf(stderr, "[debug leak] buf address: %p\n", ...)`, used by `nx_demo.sh` and `aslr_demo.sh` in place of a discovered leak vulnerability. |
| Single-shot process, no forking server | Every test invokes the binary once per run. The canary brute-force-against-a-forking-server bypass is discussed in the written analysis but not demonstrated here. |
| Isolated variables | Each script builds a "defense off" / "defense on" binary pair and compares them directly, rather than testing one binary with all three defenses enabled simultaneously. |

## What this baseline does NOT cover (by design)

Per the threat model's explicit exclusions:
- Remote delivery of the payload (everything here is local, via argv)
- An attacker without a local copy of the binary
- A real, independently-discovered information-leak vulnerability (the debug
  print stands in for one)
- Privilege escalation
- Heap corruption
- Any defense beyond the three studied (no CFI, shadow stack, or ARM PAC)
- A fully-hardened combined test (all three defenses enabled at once)
- The advanced circumvention chains (canary value leak + bypass, full
  ret2libc/ROP, and the non-PIE GOT-leak ASLR bypass) -- these are described
  in the report's failure-case analysis and are natural next scripts to add
  on top of this baseline, not part of it.

## Status

This is the baseline requested: mechanism + working case + disabled case for
each defense, built on a shared vulnerable program. Flag any changes you want
(different payload sizes, additional output formatting for slides, etc.) and
the advanced-bypass scripts can be added as a second pass once the baseline
is confirmed working on your container.
