/* GPU MD5, SHA-1, and SHA-256 for FallbackVisualizer.
 *
 *   fv-hash-gpu --probe
 *   fv-hash-gpu md5|sha1|sha256 FILE
 */
#include <cuda_runtime.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CUDA_OK(call)                                                                                                  \
    do {                                                                                                               \
        cudaError_t err__ = (call);                                                                                    \
        if (err__ != cudaSuccess) {                                                                                    \
            fprintf(stderr, "fv-hash-gpu: %s\n", cudaGetErrorString(err__));                                           \
            return -1;                                                                                                 \
        }                                                                                                              \
    } while (0)

__device__ static uint32_t rotr32(uint32_t v, int n)
{
    return (v >> n) | (v << (32 - n));
}

__device__ static uint32_t rotl32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

__device__ static uint32_t load_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

__device__ static uint32_t load_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

__host__ __device__ static void store_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

__host__ __device__ static void store_le32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

__constant__ static uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

__device__ static void sha256_block(uint32_t h[8], const unsigned char *p)
{
    uint32_t w[64];
    uint32_t s[8];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_be32(p + i * 4);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (i = 0; i < 8; i++)
        s[i] = h[i];
    for (i = 0; i < 64; i++) {
        uint32_t e1 = rotr32(s[4], 6) ^ rotr32(s[4], 11) ^ rotr32(s[4], 25);
        uint32_t ch = (s[4] & s[5]) ^ (~s[4] & s[6]);
        uint32_t t1 = s[7] + e1 + ch + K256[i] + w[i];
        uint32_t e0 = rotr32(s[0], 2) ^ rotr32(s[0], 13) ^ rotr32(s[0], 22);
        uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);
        uint32_t t2 = e0 + maj;
        s[7] = s[6];
        s[6] = s[5];
        s[5] = s[4];
        s[4] = s[3] + t1;
        s[3] = s[2];
        s[2] = s[1];
        s[1] = s[0];
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++)
        h[i] += s[i];
}

__device__ static void sha1_block(uint32_t h[5], const unsigned char *p)
{
    uint32_t w[80];
    uint32_t a, b, c, d, e;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_be32(p + i * 4);
    for (i = 16; i < 80; i++)
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    for (i = 0; i < 80; i++) {
        uint32_t f, k, t;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        t = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

__device__ static void md5_block(uint32_t h[4], const unsigned char *p)
{
    const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    const unsigned s[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                            5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t w[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = load_le32(p + i * 4);
    for (i = 0; i < 64; i++) {
        uint32_t f, g, tmp;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = (uint32_t)i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5u * (uint32_t)i + 1u) % 16u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3u * (uint32_t)i + 5u) % 16u;
        } else {
            f = c ^ (b | ~d);
            g = (7u * (uint32_t)i) % 16u;
        }
        tmp = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + k[i] + w[g], (int)s[i]);
        a = tmp;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

__global__ static void hash_blocks(int algo, uint32_t *state, const unsigned char *data, unsigned long long nblocks)
{
    unsigned long long i;
    if (threadIdx.x != 0 || blockIdx.x != 0)
        return;
    for (i = 0; i < nblocks; i++) {
        if (algo == 256)
            sha256_block(state, data + i * 64);
        else if (algo == 1)
            sha1_block(state, data + i * 64);
        else
            md5_block(state, data + i * 64);
    }
}

__global__ static void probe_kernel(int *out)
{
    if (threadIdx.x == 0 && blockIdx.x == 0)
        *out = 1;
}

static void hex(const unsigned char *data, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 15];
    }
    out[n * 2] = '\0';
}

static int gpu_ready(void)
{
    int count = 0;
    int *flag = NULL;
    int host = 0;
    cudaError_t err = cudaGetDeviceCount(&count);
    if (err != cudaSuccess || count < 1) {
        fprintf(stderr, "fv-hash-gpu: no CUDA device\n");
        return -1;
    }
    if (cudaSetDevice(0) != cudaSuccess)
        return -1;
    if (cudaMalloc(&flag, sizeof(int)) != cudaSuccess)
        return -1;
    probe_kernel<<<1, 1>>>(flag);
    if (cudaDeviceSynchronize() != cudaSuccess || cudaMemcpy(&host, flag, sizeof(int), cudaMemcpyDeviceToHost) != cudaSuccess ||
        host != 1) {
        cudaFree(flag);
        fprintf(stderr, "fv-hash-gpu: CUDA probe failed\n");
        return -1;
    }
    cudaFree(flag);
    return 0;
}

static int hash_file(int algo, const char *path, char *out, size_t outlen)
{
    FILE *fp;
    unsigned char *host = NULL;
    unsigned char *dev = NULL;
    uint32_t *state = NULL;
    uint32_t h[8];
    unsigned char digest[32];
    unsigned char block[64];
    unsigned char tail[64];
    size_t used = 0;
    unsigned long long total = 0;
    int nstate = algo == 256 ? 8 : algo == 1 ? 5 : 4;
    int i;

    if (algo == 256) {
        h[0] = 0x6a09e667u;
        h[1] = 0xbb67ae85u;
        h[2] = 0x3c6ef372u;
        h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu;
        h[5] = 0x9b05688cu;
        h[6] = 0x1f83d9abu;
        h[7] = 0x5be0cd19u;
    } else if (algo == 1) {
        h[0] = 0x67452301u;
        h[1] = 0xefcdab89u;
        h[2] = 0x98badcfeu;
        h[3] = 0x10325476u;
        h[4] = 0xc3d2e1f0u;
    } else {
        h[0] = 0x67452301u;
        h[1] = 0xefcdab89u;
        h[2] = 0x98badcfeu;
        h[3] = 0x10325476u;
    }

    fp = fopen(path, "rb");
    if (!fp) {
        perror(path);
        return -1;
    }
    CUDA_OK(cudaMalloc(&state, (size_t)nstate * sizeof(uint32_t)));
    CUDA_OK(cudaMemcpy(state, h, (size_t)nstate * sizeof(uint32_t), cudaMemcpyHostToDevice));
    host = (unsigned char *)malloc(1 << 20);
    if (!host) {
        fclose(fp);
        cudaFree(state);
        return -1;
    }
    CUDA_OK(cudaMalloc(&dev, 1 << 20));

    for (;;) {
        size_t got = fread(host + used, 1, (1 << 20) - used, fp);
        size_t have = used + got;
        size_t blocks = have / 64;
        total += got;
        if (blocks) {
            CUDA_OK(cudaMemcpy(dev, host, blocks * 64, cudaMemcpyHostToDevice));
            hash_blocks<<<1, 1>>>(algo, state, dev, blocks);
            CUDA_OK(cudaDeviceSynchronize());
        }
        used = have - blocks * 64;
        if (used) {
            memmove(host, host + blocks * 64, used);
            memcpy(tail, host, used);
        }
        if (got == 0)
            break;
    }
    fclose(fp);
    free(host);
    cudaFree(dev);

    memset(block, 0, sizeof block);
    if (used)
        memcpy(block, tail, used);
    block[used++] = 0x80;
    if (used > 56) {
        unsigned char *one = NULL;
        CUDA_OK(cudaMalloc(&one, 64));
        CUDA_OK(cudaMemcpy(one, block, 64, cudaMemcpyHostToDevice));
        hash_blocks<<<1, 1>>>(algo, state, one, 1);
        CUDA_OK(cudaDeviceSynchronize());
        cudaFree(one);
        memset(block, 0, 64);
    } else {
        memset(block + used, 0, 56 - used);
    }
    if (algo == 16) {
        uint64_t bits = total * 8u;
        for (i = 0; i < 8; i++)
            block[56 + i] = (unsigned char)(bits >> (8 * i));
    } else {
        uint64_t bits = total * 8u;
        for (i = 0; i < 8; i++)
            block[63 - i] = (unsigned char)(bits >> (8 * i));
    }
    {
        unsigned char *one = NULL;
        CUDA_OK(cudaMalloc(&one, 64));
        CUDA_OK(cudaMemcpy(one, block, 64, cudaMemcpyHostToDevice));
        hash_blocks<<<1, 1>>>(algo, state, one, 1);
        CUDA_OK(cudaDeviceSynchronize());
        cudaFree(one);
    }
    CUDA_OK(cudaMemcpy(h, state, (size_t)nstate * sizeof(uint32_t), cudaMemcpyDeviceToHost));
    cudaFree(state);

    if (algo == 256) {
        for (i = 0; i < 8; i++)
            store_be32(digest + i * 4, h[i]);
        if (outlen < 65)
            return -1;
        hex(digest, 32, out);
    } else if (algo == 1) {
        for (i = 0; i < 5; i++)
            store_be32(digest + i * 4, h[i]);
        if (outlen < 41)
            return -1;
        hex(digest, 20, out);
    } else {
        for (i = 0; i < 4; i++)
            store_le32(digest + i * 4, h[i]);
        if (outlen < 33)
            return -1;
        hex(digest, 16, out);
    }
    return 0;
}

int main(int argc, char **argv)
{
    char hash[80];
    int algo = 0;
    cudaDeviceProp prop;

    if (argc == 2 && strcmp(argv[1], "--probe") == 0) {
        if (gpu_ready() != 0)
            return 1;
        if (cudaGetDeviceProperties(&prop, 0) != cudaSuccess)
            return 1;
        printf("%s\n", prop.name);
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: fv-hash-gpu --probe | md5|sha1|sha256 FILE\n");
        return 2;
    }
    if (strcmp(argv[1], "sha256") == 0)
        algo = 256;
    else if (strcmp(argv[1], "sha1") == 0)
        algo = 1;
    else if (strcmp(argv[1], "md5") == 0)
        algo = 16;
    else {
        fprintf(stderr, "fv-hash-gpu: unknown algorithm %s\n", argv[1]);
        return 2;
    }
    if (gpu_ready() != 0)
        return 1;
    if (hash_file(algo, argv[2], hash, sizeof hash) != 0)
        return 1;
    printf("%s  %s\n", hash, argv[2]);
    return 0;
}
