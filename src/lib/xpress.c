#include "xpress.h"

#include <stdint.h>
#include <string.h>

#define XP_SYMBOLS 512
#define XP_MAX_BITS 15
#define XP_CHUNK 65536u

struct xp_table {
    /* Indexed by the next 15 bits: the symbol in the low bits, its length above bit 9. */
    uint16_t lookup[1u << XP_MAX_BITS];
};

/* Canonical codes: shorter codes first, and within one length the lower symbol first. */
static int build_table(const unsigned char *lengths_packed, struct xp_table *t)
{
    unsigned char len[XP_SYMBOLS];
    unsigned pos = 0;
    int bits;
    int i;

    for (i = 0; i < XP_SYMBOLS; i++)
        len[i] = (i & 1) ? (unsigned char)(lengths_packed[i / 2] >> 4) : (unsigned char)(lengths_packed[i / 2] & 15);
    for (bits = 1; bits <= XP_MAX_BITS; bits++) {
        unsigned span = 1u << (XP_MAX_BITS - bits);
        for (i = 0; i < XP_SYMBOLS; i++) {
            unsigned k;
            if (len[i] != bits)
                continue;
            if (pos + span > (1u << XP_MAX_BITS))
                return -1;
            for (k = 0; k < span; k++)
                t->lookup[pos + k] = (uint16_t)(i | (bits << 9));
            pos += span;
        }
    }
    /* A complete code fills the table. Anything left would decode to symbol 0 with length 0. */
    if (pos != (1u << XP_MAX_BITS))
        return -1;
    return 0;
}

size_t fv_xpress_huffman(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_len)
{
    static struct xp_table table;
    size_t ip = 0;
    size_t op = 0;

    while (op < out_len) {
        size_t block_end = op + XP_CHUNK < out_len ? op + XP_CHUNK : out_len;
        uint32_t next;
        int extra;

        if (ip + 256 + 4 > in_len || build_table(in + ip, &table) != 0)
            return op;
        ip += 256;
        next = ((uint32_t)(in[ip] | (in[ip + 1] << 8)) << 16) | (uint32_t)(in[ip + 2] | (in[ip + 3] << 8));
        ip += 4;
        extra = 16;

        while (op < block_end) {
            unsigned entry = table.lookup[next >> (32 - XP_MAX_BITS)];
            unsigned sym = entry & 511u;
            int bits = (int)(entry >> 9);

            next <<= bits;
            extra -= bits;
            if (extra < 0) {
                uint32_t more = ip + 1 < in_len ? (uint32_t)(in[ip] | (in[ip + 1] << 8)) : 0;
                ip += 2;
                next |= more << (-extra);
                extra += 16;
            }
            if (sym < 256) {
                out[op++] = (unsigned char)sym;
                continue;
            }
            {
                unsigned offset_bits = (sym - 256) / 16;
                size_t length = (sym - 256) % 16;
                size_t offset;

                if (length == 15) {
                    if (ip >= in_len)
                        return op;
                    length = in[ip++];
                    if (length == 255) {
                        if (ip + 2 > in_len)
                            return op;
                        length = (size_t)(in[ip] | (in[ip + 1] << 8));
                        ip += 2;
                        if (length == 0) {
                            if (ip + 4 > in_len)
                                return op;
                            length = (size_t)in[ip] | ((size_t)in[ip + 1] << 8) | ((size_t)in[ip + 2] << 16) |
                                     ((size_t)in[ip + 3] << 24);
                            ip += 4;
                        }
                        if (length < 15)
                            return op;
                        length -= 15;
                    }
                    length += 15;
                }
                length += 3;
                offset = offset_bits ? (size_t)(next >> (32 - offset_bits)) : 0;
                offset += (size_t)1 << offset_bits;
                next <<= offset_bits;
                extra -= (int)offset_bits;
                if (extra < 0) {
                    uint32_t more = ip + 1 < in_len ? (uint32_t)(in[ip] | (in[ip + 1] << 8)) : 0;
                    ip += 2;
                    next |= more << (-extra);
                    extra += 16;
                }
                if (offset > op)
                    return op;
                while (length-- && op < out_len) {
                    out[op] = out[op - offset];
                    op++;
                }
            }
        }
    }
    return op;
}
