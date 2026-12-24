#include <stdint.h>
#include <stdio.h>
#include <string.h>

static unsigned field16(const unsigned char *bytes, int little)
{
    return ((unsigned)bytes[little] << 8) | bytes[!little];
}

static const char *machine_name(unsigned machine)
{
    switch (machine) {
    case 3: return "x86";
    case 40: return "ARM";
    case 62: return "x86-64";
    case 183: return "AArch64";
    case 243: return "RISC-V";
    default: return "unknown";
    }
}

int main(int argc, char **argv)
{
    unsigned char header[64];
    if (argc != 2) {
        fputs("Usage: elf-probe FILE\n", stderr);
        return 2;
    }
    FILE *file = fopen(argv[1], "rb");
    if (file == NULL) {
        fputs("Unable to open ELF sample\n", stderr);
        return 1;
    }
    size_t size = fread(header, 1, sizeof header, file);
    int failed = ferror(file);
    fclose(file);
    if (failed || size < 52 || memcmp(header, "\177ELF", 4) != 0
        || (header[4] != 1 && header[4] != 2)
        || (header[5] != 1 && header[5] != 2) || header[6] != 1) {
        fputs("Invalid ELF header\n", stderr);
        return 1;
    }
    const int little = header[5] == 1;
    const size_t expected_size = header[4] == 1 ? 52 : 64;
    if (size < expected_size
        || field16(header + (header[4] == 1 ? 40 : 52), little) != expected_size
        || header[little ? 20 : 23] != 1
        || header[little ? 23 : 20] != 0 || header[21] != 0 || header[22] != 0) {
        fputs("Invalid ELF header size or version\n", stderr);
        return 1;
    }
    const unsigned machine = field16(header + 18, little);
    printf("{\"magic\":\"7f454c46\",\"class\":\"ELF%u\",\"endian\":\"%s\","
           "\"type\":%u,\"machine\":%u,\"architecture\":\"%s\"}\n",
           header[4] == 1 ? 32 : 64, little ? "little" : "big",
           field16(header + 16, little), machine, machine_name(machine));
    return 0;
}
