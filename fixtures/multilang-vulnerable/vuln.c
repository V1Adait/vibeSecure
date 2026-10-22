#include <stdio.h>
#include <string.h>

void greet(char *input) {
    char buf[16];
    strcpy(buf, input);
    printf("hello %s\n", buf);
}
