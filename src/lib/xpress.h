#ifndef FV_XPRESS_H
#define FV_XPRESS_H

#include <stddef.h>

/*
 * LZ77 with Huffman coding as the published MS-XCA specification describes
 * it. Windows 8 and later store prefetch files this way. Returns the bytes
 * written, which is out_len when the whole stream was decoded.
 */
size_t fv_xpress_huffman(const unsigned char *in, size_t in_len, unsigned char *out, size_t out_len);

#endif
