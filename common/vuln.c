/*
 * vuln.c
 *
 * Shared vulnerable program for the stack-canary / NX / ASLR demonstrations.
 *
 * Threat model (see System & Threat Description):
 *   - Attacker supplies input via argv[1] (local execution, not remote).
 *   - Attacker has a local, known copy of this exact binary.
 *   - The DEBUG_LEAK print below stands in for a real information-leak
 *     vulnerability (e.g. a format-string bug) that the attacker would
 *     otherwise have to find independently. It is compiled in by default
 *     for reproducibility; build with -UDEBUG_LEAK to remove it.
 *   - Each invocation is a single-shot process, not a forking server.
 */

#include <stdio.h>
#include <string.h>

#ifndef DEBUG_LEAK
#define DEBUG_LEAK 1
#endif

void vulnerable(char *input) {
    char buf[64];

#if DEBUG_LEAK
    fprintf(stderr, "[debug leak] buf address: %p\n", (void *)buf);
#endif

    strcpy(buf, input);   // unbounded copy -- the root-cause bug under study
    printf("Function returned normally.\n");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vulnerable(argv[1]);
    } else {
        printf("Usage: %s <input>\n", argv[0]);
    }
    return 0;
}
