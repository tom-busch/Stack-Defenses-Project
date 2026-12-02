/* vuln_stdin.c -- reads payload via read() instead of argv/strcpy, so a
 * payload containing a null byte (a canary's low byte, a fixed address's
 * high bytes) can be delivered without argv's null-termination problem. */

#include <stdio.h>
#include <unistd.h>

void vulnerable(void) {
    char buf[64];
    ssize_t n = read(0, buf, 200);   // explicit length, not null-terminated
    (void)n;
    printf("Function returned normally.\n");
}

int main(void) {
    vulnerable();
    return 0;
}
