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
