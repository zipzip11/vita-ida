/* A small homebrew program for the tests: built with VitaSDK into an FSELF whose
 * unconverted ELF (linked with -Wl,-q) keeps the linker's standard relocations. */
#include <psp2/kernel/processmgr.h>
#include <stdio.h>

static const char *message = "hello";
int (*print)(const char *, ...) = printf;  /* takes the address of an imported function */

int main(void)
{
    print("%s\n", message);
    sceKernelExitProcess(0);
    return 0;
}
